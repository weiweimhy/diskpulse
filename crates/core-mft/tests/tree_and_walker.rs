use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use core_mft::{
    build_tree_from_mft, encode_usa_fixup, get_compressed_file_size, scan_from_volume_reader,
    scan_volume, walk_directory_tree, FileNameAttr, FileNameNamespace, FileReference, MftError,
    MftRecord, NodeId, ScanOptions, SliceVolumeReader, WalkOptions, ATTR_DATA, ATTR_END_MARKER,
    ATTR_FILE_NAME, ATTR_FLAG_SPARSE, ATTR_REPARSE_POINT, ATTR_STANDARD_INFORMATION,
    FILE_ATTR_DIRECTORY, FILE_ATTR_OFFLINE, FILE_ATTR_PINNED, FILE_ATTR_RECALL_ON_DATA_ACCESS,
    FILE_ATTR_REPARSE_POINT, FILE_RECORD_FLAG_IN_USE, FILE_RECORD_FLAG_IS_DIRECTORY,
    FILE_RECORD_MAGIC, FRN_EXTEND, FRN_ROOT_DIR, IO_REPARSE_TAG_CLOUD, IO_REPARSE_TAG_MOUNT_POINT,
    IO_REPARSE_TAG_WOF, NTFS_OEM_ID,
};
use core_protocol::{compute_path_hash, ScanMode};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// RAII temporary sandbox directory that removes any test junctions safely before deleting itself.
struct TestSandbox {
    root: PathBuf,
    junctions: Vec<PathBuf>,
}

impl TestSandbox {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "diskpulse_core_mft_{prefix}_{}_{}_{}",
            std::process::id(),
            nanos,
            seq
        ));
        fs::create_dir_all(&root).expect("create sandbox directory");
        Self {
            root,
            junctions: Vec::new(),
        }
    }

    fn path(&self) -> &Path {
        &self.root
    }

    #[cfg(windows)]
    fn create_junction(&mut self, link_rel: &str, target: &Path) -> PathBuf {
        let link_path = self.root.join(link_rel);
        if let Some(parent) = link_path.parent() {
            fs::create_dir_all(parent).expect("create junction parent");
        }
        let status = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link_path.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .output()
            .expect("invoke cmd mklink /J");
        assert!(
            status.status.success(),
            "mklink /J failed: stdout={} stderr={}",
            String::from_utf8_lossy(&status.stdout),
            String::from_utf8_lossy(&status.stderr)
        );
        self.junctions.push(link_path.clone());
        link_path
    }
}

impl Drop for TestSandbox {
    fn drop(&mut self) {
        // Remove junctions first so `remove_dir_all` never trips over circular reparse points.
        for junc in self.junctions.drain(..).rev() {
            let _ = fs::remove_dir(&junc);
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

// ---------------------------------------------------------------------------
// Minimal synthetic NTFS binary image helpers for end-to-end MFT -> Arena test
// ---------------------------------------------------------------------------

struct MiniNtfsImage {
    bytes_per_cluster: usize,
    mft_record_size: usize,
    image: Vec<u8>,
}

impl MiniNtfsImage {
    fn new(total_clusters: usize, mft_lcn: u64) -> Self {
        let bytes_per_sector = 512u16;
        let sectors_per_cluster = 8u8;
        let bytes_per_cluster = 4096usize;
        let mft_record_size = 1024usize;
        let mut image = vec![0u8; total_clusters * bytes_per_cluster];

        image[0x03..0x0B].copy_from_slice(NTFS_OEM_ID);
        image[0x0B..0x0D].copy_from_slice(&bytes_per_sector.to_le_bytes());
        image[0x0D] = sectors_per_cluster;
        let total_sectors = (total_clusters * usize::from(sectors_per_cluster)) as u64;
        image[0x28..0x30].copy_from_slice(&total_sectors.to_le_bytes());
        image[0x30..0x38].copy_from_slice(&mft_lcn.to_le_bytes());
        image[0x38..0x40].copy_from_slice(&(mft_lcn + 1).to_le_bytes());
        image[0x40] = (-10i8) as u8; // 1024B MFT record
        image[0x44] = 1;
        image[0x1FE] = 0x55;
        image[0x1FF] = 0xAA;

        Self {
            bytes_per_cluster,
            mft_record_size,
            image,
        }
    }

    fn write_mft_record(&mut self, mft_lcn: u64, frn: usize, record: &[u8]) {
        assert_eq!(record.len(), self.mft_record_size);
        let offset = (mft_lcn as usize) * self.bytes_per_cluster + frn * self.mft_record_size;
        self.image[offset..offset + self.mft_record_size].copy_from_slice(record);
    }
}

struct RecBuilder {
    buf: Vec<u8>,
    cursor: usize,
    next_attr_id: u16,
}

impl RecBuilder {
    fn new(frn: u32, seq: u16, flags: u16, hard_links: u16) -> Self {
        let record_size = 1024usize;
        let mut buf = vec![0u8; record_size];
        let usa_offset = 0x30u16;
        let usa_count = 3u16;
        let first_attr = 0x38usize;

        buf[0..4].copy_from_slice(&FILE_RECORD_MAGIC);
        buf[0x04..0x06].copy_from_slice(&usa_offset.to_le_bytes());
        buf[0x06..0x08].copy_from_slice(&usa_count.to_le_bytes());
        buf[0x10..0x12].copy_from_slice(&seq.to_le_bytes());
        buf[0x12..0x14].copy_from_slice(&hard_links.to_le_bytes());
        buf[0x14..0x16].copy_from_slice(&(first_attr as u16).to_le_bytes());
        buf[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
        buf[0x1C..0x20].copy_from_slice(&(record_size as u32).to_le_bytes());
        buf[0x2C..0x30].copy_from_slice(&frn.to_le_bytes());

        Self {
            buf,
            cursor: first_attr,
            next_attr_id: 1,
        }
    }

    fn add_standard_info(&mut self, file_attributes: u32) -> &mut Self {
        let mut payload = [0u8; 48];
        payload[0x20..0x24].copy_from_slice(&file_attributes.to_le_bytes());
        self.add_resident(ATTR_STANDARD_INFORMATION, "", &payload)
    }

    fn add_file_name(
        &mut self,
        parent: FileReference,
        ns: u8,
        name: &str,
        flags: u32,
    ) -> &mut Self {
        let utf16: Vec<u16> = name.encode_utf16().collect();
        let mut payload = vec![0u8; 66 + utf16.len() * 2];
        payload[0x00..0x08].copy_from_slice(&parent.raw().to_le_bytes());
        payload[0x38..0x3C].copy_from_slice(&flags.to_le_bytes());
        payload[0x40] = utf16.len() as u8;
        payload[0x41] = ns;
        for (idx, unit) in utf16.iter().enumerate() {
            let pos = 0x42 + idx * 2;
            payload[pos..pos + 2].copy_from_slice(&unit.to_le_bytes());
        }
        self.add_resident(ATTR_FILE_NAME, "", &payload)
    }

    fn add_reparse_tag(&mut self, tag: u32) -> &mut Self {
        let mut payload = [0u8; 16];
        payload[0..4].copy_from_slice(&tag.to_le_bytes());
        self.add_resident(ATTR_REPARSE_POINT, "", &payload)
    }

    fn add_resident(&mut self, attr_type: u32, name: &str, value: &[u8]) -> &mut Self {
        let name_u16: Vec<u16> = name.encode_utf16().collect();
        let name_bytes = name_u16.len() * 2;
        let name_offset = 24usize;
        let value_offset = (name_offset + name_bytes).next_multiple_of(8);
        let attr_len = (value_offset + value.len()).next_multiple_of(8);

        let attr = &mut self.buf[self.cursor..self.cursor + attr_len];
        attr[0..4].copy_from_slice(&attr_type.to_le_bytes());
        attr[4..8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        attr[8] = 0;
        attr[9] = name_u16.len() as u8;
        attr[10..12].copy_from_slice(&(name_offset as u16).to_le_bytes());
        attr[14..16].copy_from_slice(&self.next_attr_id.to_le_bytes());
        attr[16..20].copy_from_slice(&(value.len() as u32).to_le_bytes());
        attr[20..22].copy_from_slice(&(value_offset as u16).to_le_bytes());

        for (i, u) in name_u16.iter().enumerate() {
            let p = name_offset + i * 2;
            attr[p..p + 2].copy_from_slice(&u.to_le_bytes());
        }
        attr[value_offset..value_offset + value.len()].copy_from_slice(value);

        self.cursor += attr_len;
        self.next_attr_id += 1;
        self
    }

    fn add_non_resident_data(
        &mut self,
        name: &str,
        flags: u16,
        logical_size: u64,
        compressed_size: Option<u64>,
        data_runs: &[u8],
    ) -> &mut Self {
        let allocated_size = logical_size;
        let data_size = logical_size;
        let name_u16: Vec<u16> = name.encode_utf16().collect();
        let name_bytes = name_u16.len() * 2;
        let header_base = if compressed_size.is_some() {
            0x48
        } else {
            0x40
        };
        let name_offset = header_base;
        let runs_offset = (name_offset + name_bytes).next_multiple_of(8);
        let attr_len = (runs_offset + data_runs.len()).next_multiple_of(8);

        let attr = &mut self.buf[self.cursor..self.cursor + attr_len];
        attr[0..4].copy_from_slice(&ATTR_DATA.to_le_bytes());
        attr[4..8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        attr[8] = 1;
        attr[9] = name_u16.len() as u8;
        attr[10..12].copy_from_slice(&(name_offset as u16).to_le_bytes());
        attr[12..14].copy_from_slice(&flags.to_le_bytes());
        attr[14..16].copy_from_slice(&self.next_attr_id.to_le_bytes());
        attr[0x10..0x18].copy_from_slice(&0u64.to_le_bytes());
        attr[0x18..0x20].copy_from_slice(&15u64.to_le_bytes());
        attr[0x20..0x22].copy_from_slice(&(runs_offset as u16).to_le_bytes());
        if compressed_size.is_some() {
            attr[0x22..0x24].copy_from_slice(&4u16.to_le_bytes());
        }
        attr[0x28..0x30].copy_from_slice(&allocated_size.to_le_bytes());
        attr[0x30..0x38].copy_from_slice(&data_size.to_le_bytes());
        attr[0x38..0x40].copy_from_slice(&data_size.to_le_bytes());
        if let Some(cs) = compressed_size {
            attr[0x40..0x48].copy_from_slice(&cs.to_le_bytes());
        }
        for (i, u) in name_u16.iter().enumerate() {
            let p = name_offset + i * 2;
            attr[p..p + 2].copy_from_slice(&u.to_le_bytes());
        }
        attr[runs_offset..runs_offset + data_runs.len()].copy_from_slice(data_runs);

        self.cursor += attr_len;
        self.next_attr_id += 1;
        self
    }

    fn finish(mut self, usn: u16) -> Vec<u8> {
        self.buf[self.cursor..self.cursor + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());
        let used = (self.cursor + 8) as u32;
        self.buf[0x18..0x1C].copy_from_slice(&used.to_le_bytes());
        self.buf[0x28..0x2A].copy_from_slice(&self.next_attr_id.to_le_bytes());
        encode_usa_fixup(&mut self.buf, usn).expect("encode USA fixup");
        self.buf
    }
}

fn simple_run(clusters: u8, lcn: u8) -> [u8; 4] {
    [0x11, clusters, lcn, 0x00]
}

#[test]
fn end_to_end_binary_mft_volume_builds_deduplicated_arena_tree_with_nested_meta() {
    let mft_lcn = 4u64;
    let mft_clusters = 8u8; // 8 * 4096 = 32768 bytes = 32 MFT record slots
    let mft_bytes = u64::from(mft_clusters) * 4096;
    let mut img = MiniNtfsImage::new(64, mft_lcn);

    // FRN 0: $MFT itself (32 KiB meta)
    let mut rec0 = RecBuilder::new(0, 1, FILE_RECORD_FLAG_IN_USE, 1);
    rec0.add_standard_info(0)
        .add_file_name(FileReference::from_parts(FRN_ROOT_DIR, 5), 3, "$MFT", 0)
        .add_non_resident_data(
            "",
            0,
            mft_bytes,
            None,
            &simple_run(mft_clusters, mft_lcn as u8),
        );
    img.write_mft_record(mft_lcn, 0, &rec0.finish(1));

    // FRN 5: Root "."
    let mut rec5 = RecBuilder::new(
        5,
        5,
        FILE_RECORD_FLAG_IN_USE | FILE_RECORD_FLAG_IS_DIRECTORY,
        1,
    );
    rec5.add_standard_info(FILE_ATTR_DIRECTORY).add_file_name(
        FileReference::from_parts(FRN_ROOT_DIR, 5),
        3,
        ".",
        FILE_ATTR_DIRECTORY,
    );
    img.write_mft_record(mft_lcn, 5, &rec5.finish(2));

    // FRN 11: $Extend (meta directory)
    let mut rec11 = RecBuilder::new(
        11,
        1,
        FILE_RECORD_FLAG_IN_USE | FILE_RECORD_FLAG_IS_DIRECTORY,
        1,
    );
    rec11.add_standard_info(FILE_ATTR_DIRECTORY).add_file_name(
        FileReference::from_parts(FRN_ROOT_DIR, 5),
        3,
        "$Extend",
        FILE_ATTR_DIRECTORY,
    );
    img.write_mft_record(mft_lcn, 11, &rec11.finish(3));

    // FRN 16: $Extend\$RmMetadata (nested meta directory -> must inherit is_meta!)
    let mut rec16 = RecBuilder::new(
        16,
        1,
        FILE_RECORD_FLAG_IN_USE | FILE_RECORD_FLAG_IS_DIRECTORY,
        1,
    );
    rec16.add_standard_info(FILE_ATTR_DIRECTORY).add_file_name(
        FileReference::from_parts(FRN_EXTEND, 1),
        1,
        "$RmMetadata",
        FILE_ATTR_DIRECTORY,
    );
    img.write_mft_record(mft_lcn, 16, &rec16.finish(4));

    // FRN 17: $Extend\$RmMetadata\$TxfLog (64 KiB nested meta file -> must inherit is_meta!)
    let mut rec17 = RecBuilder::new(17, 1, FILE_RECORD_FLAG_IN_USE, 1);
    rec17
        .add_standard_info(0)
        .add_file_name(FileReference::from_parts(16, 1), 1, "$TxfLog", 0)
        .add_non_resident_data("", 0, 65_536, None, &simple_run(16, 20));
    img.write_mft_record(mft_lcn, 17, &rec17.finish(5));

    // FRN 18: Windows, FRN 19: System32, FRN 20: WinSxS
    let mut rec18 = RecBuilder::new(
        18,
        1,
        FILE_RECORD_FLAG_IN_USE | FILE_RECORD_FLAG_IS_DIRECTORY,
        1,
    );
    rec18.add_standard_info(FILE_ATTR_DIRECTORY).add_file_name(
        FileReference::from_parts(FRN_ROOT_DIR, 5),
        1,
        "Windows",
        FILE_ATTR_DIRECTORY,
    );
    img.write_mft_record(mft_lcn, 18, &rec18.finish(6));

    let mut rec19 = RecBuilder::new(
        19,
        1,
        FILE_RECORD_FLAG_IN_USE | FILE_RECORD_FLAG_IS_DIRECTORY,
        1,
    );
    rec19.add_standard_info(FILE_ATTR_DIRECTORY).add_file_name(
        FileReference::from_parts(18, 1),
        1,
        "System32",
        FILE_ATTR_DIRECTORY,
    );
    img.write_mft_record(mft_lcn, 19, &rec19.finish(7));

    let mut rec20 = RecBuilder::new(
        20,
        1,
        FILE_RECORD_FLAG_IN_USE | FILE_RECORD_FLAG_IS_DIRECTORY,
        1,
    );
    rec20.add_standard_info(FILE_ATTR_DIRECTORY).add_file_name(
        FileReference::from_parts(18, 1),
        1,
        "WinSxS",
        FILE_ATTR_DIRECTORY,
    );
    img.write_mft_record(mft_lcn, 20, &rec20.finish(8));

    // FRN 21: Hard-linked DLL (1 MiB) in System32 + WinSxS + DOS short name
    let mut rec21 = RecBuilder::new(21, 1, FILE_RECORD_FLAG_IN_USE, 2);
    rec21
        .add_standard_info(0)
        .add_file_name(FileReference::from_parts(19, 1), 1, "ntdll.dll", 0)
        .add_file_name(FileReference::from_parts(19, 1), 2, "NTDLL~1.DLL", 0)
        .add_file_name(FileReference::from_parts(20, 1), 1, "ntdll.dll", 0)
        .add_non_resident_data("", 0, 1_048_576, None, &simple_run(16, 25));
    img.write_mft_record(mft_lcn, 21, &rec21.finish(9));

    // FRN 22: Sparse .vhdx under root (64 MiB logical, 8 MiB CompressedSize)
    let mut rec22 = RecBuilder::new(22, 1, FILE_RECORD_FLAG_IN_USE, 1);
    rec22
        .add_standard_info(0)
        .add_file_name(
            FileReference::from_parts(FRN_ROOT_DIR, 5),
            1,
            "ext4.vhdx",
            0,
        )
        .add_non_resident_data(
            "",
            ATTR_FLAG_SPARSE,
            64 * 1024 * 1024,
            Some(8 * 1024 * 1024),
            &simple_run(16, 30),
        );
    img.write_mft_record(mft_lcn, 22, &rec22.finish(10));

    // FRN 23: OneDrive Cloud folder (non-surrogate reparse point)
    let mut rec23 = RecBuilder::new(
        23,
        1,
        FILE_RECORD_FLAG_IN_USE | FILE_RECORD_FLAG_IS_DIRECTORY,
        1,
    );
    rec23
        .add_standard_info(FILE_ATTR_DIRECTORY | FILE_ATTR_REPARSE_POINT)
        .add_file_name(
            FileReference::from_parts(FRN_ROOT_DIR, 5),
            1,
            "OneDrive",
            FILE_ATTR_DIRECTORY,
        )
        .add_reparse_tag(IO_REPARSE_TAG_CLOUD);
    img.write_mft_record(mft_lcn, 23, &rec23.finish(11));

    // FRN 24: OneDrive cloud placeholder (100 MiB logical, physical MUST be 0)
    let mut rec24 = RecBuilder::new(24, 1, FILE_RECORD_FLAG_IN_USE, 1);
    rec24
        .add_standard_info(
            FILE_ATTR_REPARSE_POINT | FILE_ATTR_RECALL_ON_DATA_ACCESS | FILE_ATTR_OFFLINE,
        )
        .add_file_name(FileReference::from_parts(23, 1), 1, "archive.zip", 0)
        .add_reparse_tag(IO_REPARSE_TAG_CLOUD)
        .add_non_resident_data("", 0, 100 * 1024 * 1024, None, &simple_run(8, 35));
    img.write_mft_record(mft_lcn, 24, &rec24.finish(12));

    // FRN 25: OneDrive hydrated pinned file (256 KiB physical)
    let mut rec25 = RecBuilder::new(25, 1, FILE_RECORD_FLAG_IN_USE, 1);
    rec25
        .add_standard_info(FILE_ATTR_REPARSE_POINT | FILE_ATTR_PINNED)
        .add_file_name(FileReference::from_parts(23, 1), 1, "pinned.docx", 0)
        .add_reparse_tag(IO_REPARSE_TAG_CLOUD)
        .add_non_resident_data("", 0, 262_144, None, &simple_run(8, 40));
    img.write_mft_record(mft_lcn, 25, &rec25.finish(13));

    // FRN 26: Junction directory (IO_REPARSE_TAG_MOUNT_POINT)
    let mut rec26 = RecBuilder::new(
        26,
        1,
        FILE_RECORD_FLAG_IN_USE | FILE_RECORD_FLAG_IS_DIRECTORY,
        1,
    );
    rec26
        .add_standard_info(FILE_ATTR_DIRECTORY | FILE_ATTR_REPARSE_POINT)
        .add_file_name(
            FileReference::from_parts(FRN_ROOT_DIR, 5),
            1,
            "MyJunction",
            FILE_ATTR_DIRECTORY,
        )
        .add_reparse_tag(IO_REPARSE_TAG_MOUNT_POINT);
    img.write_mft_record(mft_lcn, 26, &rec26.finish(14));

    // FRN 27: WOF compressed file in System32 (16 KiB physical, 64 KiB logical)
    let mut rec27 = RecBuilder::new(27, 1, FILE_RECORD_FLAG_IN_USE, 1);
    rec27
        .add_standard_info(FILE_ATTR_REPARSE_POINT)
        .add_file_name(FileReference::from_parts(19, 1), 1, "cmd.exe", 0)
        .add_reparse_tag(IO_REPARSE_TAG_WOF)
        .add_non_resident_data("", ATTR_FLAG_SPARSE, 65_536, Some(0), &simple_run(1, 45))
        .add_non_resident_data("WofCompressedData", 0, 16_384, None, &simple_run(4, 46));
    img.write_mft_record(mft_lcn, 27, &rec27.finish(15));

    let mut reader = SliceVolumeReader::new(&img.image);
    let scan = scan_from_volume_reader("c:\\", &mut reader, true).unwrap();

    assert_eq!(scan.volume, "C:");
    assert_eq!(scan.scan_mode, ScanMode::MftRaw);
    assert!(scan.mft_stats.is_some());

    let tree = &scan.tree;
    let expected_meta = mft_bytes + 65_536; // $MFT + nested $Extend\$RmMetadata\$TxfLog
    let expected_total = expected_meta
        + 1_048_576          // ntdll.dll counted ONCE
        + 8 * 1024 * 1024    // ext4.vhdx CompressedSize
        // archive.zip cloud placeholder contributes 0 physical bytes
        + 262_144            // pinned.docx hydrated
        + 16_384; // cmd.exe WOF

    assert_eq!(tree.stats().meta_file_bytes, expected_meta);
    assert_eq!(tree.stats().file_allocated, expected_total);
    assert_eq!(tree.root().allocated_bytes, expected_total);
    assert_eq!(tree.stats().hardlink_duplicate_entries, 1);
    assert_eq!(tree.stats().hardlink_deduped_bytes, 1_048_576);
    assert_eq!(tree.stats().cloud_placeholder_files, 1);
    assert_eq!(tree.stats().skipped_reparse_dirs, 1);

    // Nested meta file inherited is_meta = true
    let txf_id = tree
        .find_by_path(r"C:\$Extend\$RmMetadata\$TxfLog")
        .unwrap();
    assert!(tree.get(txf_id).unwrap().is_meta);

    // Canonical path_hash parity
    let vhdx_id = tree.find_by_path(r"C:\ext4.vhdx").unwrap();
    assert!(tree.get(vhdx_id).unwrap().is_compressed_or_sparse);
    assert_eq!(tree.path_hash(vhdx_id), compute_path_hash("c:/ext4.vhdx"));
}

#[cfg(windows)]
#[test]
fn real_windows_fallback_walk_dedups_hardlinks_skips_circular_junctions_and_reads_sparse_size() {
    let mut sandbox = TestSandbox::new("walk_ntfs");
    let root = sandbox.path().to_path_buf();

    // Regular + hidden directories
    let dir_a = root.join("dir_a");
    let dir_b = root.join("dir_b");
    let hidden_cache = root.join(".cache");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();
    fs::create_dir_all(&hidden_cache).unwrap();

    // 1. 128 KiB file + real NTFS hard link in dir_b
    let payload_128k = vec![0xABu8; 128 * 1024];
    let file_a = dir_a.join("shared_blob.bin");
    fs::write(&file_a, &payload_128k).unwrap();
    let file_b = dir_b.join("shared_blob_link.bin");
    fs::hard_link(&file_a, &file_b).unwrap();

    // 2. Hidden file inside `.cache` (64 KiB) to verify `skip_hidden(false)`
    let hidden_file = hidden_cache.join("uv_wheel.bin");
    fs::write(&hidden_file, vec![0xCDu8; 64 * 1024]).unwrap();

    // 3. Real NTFS Junction to sibling `dir_a` AND circular Junction back to `root`!
    sandbox.create_junction("junction_to_a", &dir_a);
    sandbox.create_junction("dir_a\\loop_to_root", &root);

    // 4. Real NTFS Sparse file (8 MiB logical, 0 bytes physically allocated)
    let sparse_path = root.join("sparse_disk.vhdx");
    {
        let mut f = File::create(&sparse_path).unwrap();
        f.write_all(&[]).unwrap();
    }
    let sparse_set = Command::new("fsutil")
        .args(["sparse", "setflag", &sparse_path.to_string_lossy()])
        .output();
    let sparse_supported = match sparse_set {
        Ok(out) if out.status.success() => {
            let f = fs::OpenOptions::new()
                .write(true)
                .open(&sparse_path)
                .unwrap();
            f.set_len(8 * 1024 * 1024).unwrap();
            true
        }
        _ => false,
    };

    let phys_shared = get_compressed_file_size(&file_a).unwrap();
    let phys_hidden = get_compressed_file_size(&hidden_file).unwrap();
    let phys_sparse = get_compressed_file_size(&sparse_path).unwrap();
    if sparse_supported {
        assert!(
            phys_sparse < 8 * 1024 * 1024,
            "expected GetCompressedFileSizeW on sparse file < 8 MiB, got {phys_sparse}"
        );
    }

    // Walk with hard-link dedup ENABLED
    let opts = WalkOptions {
        parallelism: Some(2),
        dedup_hardlinks: true,
        sort_by_allocated_desc: true,
    };
    let root_label = root.to_string_lossy().into_owned();
    let tree = walk_directory_tree(&root, &root_label, &opts).unwrap();

    let expected_alloc = phys_shared + phys_hidden + phys_sparse;
    assert_eq!(tree.scan_mode(), ScanMode::WalkFallback);
    assert_eq!(tree.stats().file_allocated, expected_alloc);
    assert_eq!(tree.root().allocated_bytes, expected_alloc);
    assert_eq!(tree.stats().hardlink_duplicate_entries, 1);
    assert_eq!(tree.stats().hardlink_deduped_bytes, phys_shared);
    assert_eq!(tree.stats().skipped_reparse_dirs, 2);
    assert_eq!(tree.stats().total_files, 3); // shared_blob (1 unique) + uv_wheel + sparse_disk

    // Both junctions must be marked as MOUNT_POINT reparse points with zero children
    let junc_sibling = tree
        .find_by_path(&format!(r"{root_label}\junction_to_a"))
        .unwrap();
    let junc_loop = tree
        .find_by_path(&format!(r"{root_label}\dir_a\loop_to_root"))
        .unwrap();
    for jid in [junc_sibling, junc_loop] {
        let node = tree.get(jid).unwrap();
        assert!(node.is_dir);
        assert!(node.is_reparse_point);
        assert_eq!(node.reparse_tag, Some(IO_REPARSE_TAG_MOUNT_POINT));
        assert_eq!(tree.children(jid).count(), 0);
        assert_eq!(node.allocated_bytes, 0);
    }

    // Hidden `.cache` file must be present
    let hidden_id = tree
        .find_by_path(&format!(r"{root_label}\.cache\uv_wheel.bin"))
        .unwrap();
    assert_eq!(tree.get(hidden_id).unwrap().allocated_bytes, phys_hidden);

    // Sparse file must be flagged compressed/sparse when sparse succeeded
    if sparse_supported {
        let sparse_id = tree
            .find_by_path(&format!(r"{root_label}\sparse_disk.vhdx"))
            .unwrap();
        let snode = tree.get(sparse_id).unwrap();
        assert!(snode.is_compressed_or_sparse);
        assert_eq!(snode.allocated_bytes, phys_sparse);
        assert_eq!(snode.logical_bytes, 8 * 1024 * 1024);
    }

    // Compare against dedup_hardlinks = false: physical total should double-count `shared_blob`
    let no_dedup = WalkOptions {
        parallelism: Some(2),
        dedup_hardlinks: false,
        sort_by_allocated_desc: false,
    };
    let tree_no_dedup = walk_directory_tree(&root, &root_label, &no_dedup).unwrap();
    assert_eq!(tree_no_dedup.stats().hardlink_duplicate_entries, 0);
    assert_eq!(
        tree_no_dedup.stats().file_allocated,
        expected_alloc + phys_shared
    );
}

#[test]
fn rejects_invalid_volume_and_missing_walk_root() {
    let err = scan_volume("NOT_A_VOLUME", &ScanOptions::default()).unwrap_err();
    assert!(matches!(err, MftError::InvalidVolume { .. }));

    let missing = std::env::temp_dir().join("diskpulse_definitely_missing_path_987654321");
    let err = walk_directory_tree(&missing, "Z:", &WalkOptions::default()).unwrap_err();
    assert!(matches!(err, MftError::Io(_)));
}

#[test]
fn arena_handles_50k_records_with_exact_conservation_and_fast_sort() {
    let dir_count = 1_000u64;
    let files_per_dir = 50u64;
    let mut records = Vec::with_capacity((dir_count * (files_per_dir + 1)) as usize + 1);

    let make_fn = |parent_frn: u64, name: String| FileNameAttr {
        parent_ref: FileReference::from_parts(parent_frn, 1),
        created_time: 0,
        modified_time: 0,
        mft_modified_time: 0,
        accessed_time: 0,
        allocated_size: 0,
        real_size: 0,
        flags: 0,
        reparse_value: 0,
        namespace: FileNameNamespace::Win32,
        name,
    };

    for d in 0..dir_count {
        let frn = 100 + d;
        let parent = if d < 20 { FRN_ROOT_DIR } else { 100 + (d % 20) };
        records.push(MftRecord {
            frn,
            sequence_number: 1,
            is_directory: true,
            is_meta: false,
            file_attributes: FILE_ATTR_DIRECTORY,
            created_time: 0,
            modified_time: 0,
            hard_link_count: 1,
            reparse_tag: None,
            names: vec![make_fn(parent, format!("dir_{d:04}"))],
            streams: vec![],
            allocated_size: 0,
            logical_size: 0,
            is_compressed_or_sparse: false,
            merged_extension_count: 0,
        });
    }

    let mut next_frn = 10_000u64;
    let mut expected_total = 0u64;
    for d in 0..dir_count {
        let parent = 100 + d;
        for f in 0..files_per_dir {
            let size = (f + 1) * 4096;
            expected_total += size;
            records.push(MftRecord {
                frn: next_frn,
                sequence_number: 1,
                is_directory: false,
                is_meta: false,
                file_attributes: 0,
                created_time: 0,
                modified_time: 0,
                hard_link_count: 1,
                reparse_tag: None,
                names: vec![make_fn(parent, format!("file_{f:02}.dat"))],
                streams: vec![],
                allocated_size: size,
                logical_size: size,
                is_compressed_or_sparse: false,
                merged_extension_count: 0,
            });
            next_frn += 1;
        }
    }

    let mut tree = build_tree_from_mft("C:", &records).unwrap();
    tree.sort_children_by_allocated_desc();

    assert_eq!(tree.stats().total_dirs, dir_count);
    assert_eq!(tree.stats().total_files, dir_count * files_per_dir);
    assert_eq!(tree.stats().file_allocated, expected_total);
    assert_eq!(tree.root().allocated_bytes, expected_total);
    assert_eq!(tree.iter_preorder().count(), tree.len());

    // Verify top-level children are sorted non-increasing by allocated_bytes.
    let top_sizes: Vec<u64> = tree
        .children(NodeId::ROOT)
        .map(|id| tree.get(id).unwrap().allocated_bytes)
        .collect();
    assert!(top_sizes.windows(2).all(|w| w[0] >= w[1]));
}

#[test]
fn deep_nested_and_multi_hop_junction_cycles_terminate_cleanly_without_amplification() {
    let mut sandbox = TestSandbox::new("deep_cycles");
    let root = sandbox.path().to_path_buf();

    // 1. Build a 25-level deep nested directory chain with a payload file at every 5th level.
    //    Use compact segment names (`d0`..`d24`) so `cmd.exe /C mklink /J` stays within MAX_PATH
    //    regardless of host `%TEMP%` prefix length.
    let mut deep_rel = String::new();
    let mut deep_abs = root.clone();
    let mut expected_files = 0u64;
    let mut expected_alloc = 0u64;
    for level in 0..25usize {
        if !deep_rel.is_empty() {
            deep_rel.push('\\');
        }
        let seg = format!("d{level}");
        deep_rel.push_str(&seg);
        deep_abs = deep_abs.join(&seg);
        fs::create_dir_all(&deep_abs).unwrap();
        if level % 5 == 0 {
            let f = deep_abs.join(format!("p{level}.bin"));
            fs::write(&f, vec![0x5Au8; 16 * 1024]).unwrap();
            expected_alloc += get_compressed_file_size(&f).unwrap();
            expected_files += 1;
        }
    }

    // 2. Mutual 2-hop cycle: cycle_x/to_y -> cycle_y AND cycle_y/to_x -> cycle_x
    let cycle_x = root.join("cycle_x");
    let cycle_y = root.join("cycle_y");
    fs::create_dir_all(&cycle_x).unwrap();
    fs::create_dir_all(&cycle_y).unwrap();
    let fx = cycle_x.join("x.bin");
    let fy = cycle_y.join("y.bin");
    fs::write(&fx, vec![0x11u8; 32 * 1024]).unwrap();
    fs::write(&fy, vec![0x22u8; 32 * 1024]).unwrap();
    expected_alloc +=
        get_compressed_file_size(&fx).unwrap() + get_compressed_file_size(&fy).unwrap();
    expected_files += 2;

    sandbox.create_junction(r"cycle_x\to_y", &cycle_y);
    sandbox.create_junction(r"cycle_y\to_x", &cycle_x);

    // 3. Self-referential and deep-to-root Junction loops inside the 25-level chain
    sandbox.create_junction(&format!(r"{deep_rel}\loop_self"), &deep_abs);
    sandbox.create_junction(&format!(r"{deep_rel}\loop_root"), &root);

    // 4. Dangling Junction (target removed after creation)
    let ephemeral_target = root.join("ephemeral_target");
    fs::create_dir_all(&ephemeral_target).unwrap();
    sandbox.create_junction("dangling_link", &ephemeral_target);
    fs::remove_dir(&ephemeral_target).unwrap();

    let started = std::time::Instant::now();
    let tree = walk_directory_tree(
        &root,
        "C:",
        &WalkOptions {
            parallelism: Some(2),
            dedup_hardlinks: true,
            sort_by_allocated_desc: true,
        },
    )
    .expect("deep nested tree with 5 cyclic/dangling junctions must terminate cleanly");
    let elapsed = started.elapsed();

    assert!(
        elapsed.as_secs() < 10,
        "cyclic junction walk unexpectedly slow: {elapsed:?}"
    );
    assert_eq!(
        tree.stats().total_files,
        expected_files,
        "cyclic junctions must never double-count or amplify files"
    );
    assert_eq!(
        tree.stats().file_allocated,
        expected_alloc,
        "cyclic junctions must never double-count allocated bytes"
    );
    assert_eq!(tree.root().allocated_bytes, expected_alloc);
    assert!(
        tree.stats().skipped_reparse_dirs >= 5,
        "expected >= 5 skipped reparse directories (2 mutual + self + root + dangling), got {}",
        tree.stats().skipped_reparse_dirs
    );
    assert_eq!(tree.iter_preorder().count(), tree.len());
}

#[test]
fn from_snapshot_nodes_breaks_multi_node_parent_cycles_cleanly() {
    use core_mft::DirectoryTree;
    use core_protocol::{compute_path_hash, SnapshotNode, ROOT_PARENT_HASH};

    let root_hash = compute_path_hash("C:");
    let h_a = compute_path_hash(r"C:\CycleA");
    let h_b = compute_path_hash(r"C:\CycleB");
    let h_c = compute_path_hash(r"C:\CycleC");
    let h_ok = compute_path_hash(r"C:\NormalDir");

    // Corrupted snapshot rows with a 3-node parent cycle: A -> B -> C -> A
    let rows = vec![
        SnapshotNode {
            path_hash: root_hash,
            parent_hash: ROOT_PARENT_HASH,
            name: "C:".to_string(),
            allocated_bytes: 12_288,
            logical_bytes: 12_288,
            file_count: 3,
            is_dir: true,
        },
        SnapshotNode {
            path_hash: h_a,
            parent_hash: h_c,
            name: "CycleA".to_string(),
            allocated_bytes: 4096,
            logical_bytes: 4096,
            file_count: 1,
            is_dir: true,
        },
        SnapshotNode {
            path_hash: h_b,
            parent_hash: h_a,
            name: "CycleB".to_string(),
            allocated_bytes: 4096,
            logical_bytes: 4096,
            file_count: 1,
            is_dir: true,
        },
        SnapshotNode {
            path_hash: h_c,
            parent_hash: h_b,
            name: "CycleC".to_string(),
            allocated_bytes: 4096,
            logical_bytes: 4096,
            file_count: 1,
            is_dir: true,
        },
        SnapshotNode {
            path_hash: h_ok,
            parent_hash: root_hash,
            name: "NormalDir".to_string(),
            allocated_bytes: 0,
            logical_bytes: 0,
            file_count: 0,
            is_dir: true,
        },
    ];

    let tree = DirectoryTree::from_snapshot_nodes("C:", &rows)
        .expect("corrupted cyclic snapshot must still reconstruct acyclic DirectoryTree");
    assert_eq!(tree.stats().cycles_broken, 1);
    assert_eq!(tree.stats().total_dirs, 4);
    assert_eq!(
        tree.root().dir_count,
        4,
        "root dir_count must equal total_dirs even when children precede parents or cycles are broken"
    );
    assert_eq!(tree.iter_preorder().count(), tree.len());
    for (id, _) in tree.iter_preorder() {
        let p = tree.full_path(id);
        assert!(!p.is_empty());
    }

    // Also verify out-of-order (child-before-parent) valid snapshot rows accumulate exact dir_count
    // up through all ancestors including ROOT.
    let h_p = compute_path_hash(r"C:\Parent");
    let h_mid = compute_path_hash(r"C:\Parent\Mid");
    let h_leaf = compute_path_hash(r"C:\Parent\Mid\Leaf");
    let reversed_rows = vec![
        SnapshotNode {
            path_hash: root_hash,
            parent_hash: ROOT_PARENT_HASH,
            name: "C:".to_string(),
            allocated_bytes: 0,
            logical_bytes: 0,
            file_count: 0,
            is_dir: true,
        },
        SnapshotNode {
            path_hash: h_leaf,
            parent_hash: h_mid,
            name: "Leaf".to_string(),
            allocated_bytes: 0,
            logical_bytes: 0,
            file_count: 0,
            is_dir: true,
        },
        SnapshotNode {
            path_hash: h_mid,
            parent_hash: h_p,
            name: "Mid".to_string(),
            allocated_bytes: 0,
            logical_bytes: 0,
            file_count: 0,
            is_dir: true,
        },
        SnapshotNode {
            path_hash: h_p,
            parent_hash: root_hash,
            name: "Parent".to_string(),
            allocated_bytes: 0,
            logical_bytes: 0,
            file_count: 0,
            is_dir: true,
        },
    ];
    let ordered_tree = DirectoryTree::from_snapshot_nodes("C:", &reversed_rows).unwrap();
    assert_eq!(ordered_tree.stats().cycles_broken, 0);
    assert_eq!(ordered_tree.stats().total_dirs, 3);
    assert_eq!(ordered_tree.root().dir_count, 3);
    let p_id = ordered_tree.find_by_path(r"C:\Parent").unwrap();
    let mid_id = ordered_tree.find_by_path(r"C:\Parent\Mid").unwrap();
    assert_eq!(ordered_tree.get(p_id).unwrap().dir_count, 2);
    assert_eq!(ordered_tree.get(mid_id).unwrap().dir_count, 1);
}

#[test]
fn benchmark_large_tree_build_sort_and_lookup_throughput() {
    // 100,000+ nodes with heavy equal-size ties to stress zero-allocation ASCII case-insensitive sorting.
    let dir_count = 200u64;
    let files_per_dir = 500u64;
    let mut records = Vec::with_capacity((dir_count * (files_per_dir + 1)) as usize);

    let make_fn = |parent_frn: u64, name: String| FileNameAttr {
        parent_ref: FileReference::from_parts(parent_frn, 1),
        created_time: 0,
        modified_time: 0,
        mft_modified_time: 0,
        accessed_time: 0,
        allocated_size: 0,
        real_size: 0,
        flags: 0,
        reparse_value: 0,
        namespace: FileNameNamespace::Win32,
        name,
    };

    for d in 0..dir_count {
        let frn = 100 + d;
        let parent = if d < 20 { FRN_ROOT_DIR } else { 100 + (d % 20) };
        records.push(MftRecord {
            frn,
            sequence_number: 1,
            is_directory: true,
            is_meta: false,
            file_attributes: FILE_ATTR_DIRECTORY,
            created_time: 0,
            modified_time: 0,
            hard_link_count: 1,
            reparse_tag: None,
            names: vec![make_fn(parent, format!("Module_{d:03}"))],
            streams: vec![],
            allocated_size: 0,
            logical_size: 0,
            is_compressed_or_sparse: false,
            merged_extension_count: 0,
        });
    }

    let mut next_frn = 10_000u64;
    let mut expected_total = 0u64;
    for d in 0..dir_count {
        let parent = 100 + d;
        for f in 0..files_per_dir {
            // Deliberately create 100-way equal-size ties (`4096`..`20480`) to stress tie-breaking sort!
            let size = ((f % 5) + 1) * 4096;
            expected_total += size;
            let prefix = if f % 2 == 0 { "Asset" } else { "asset" };
            records.push(MftRecord {
                frn: next_frn,
                sequence_number: 1,
                is_directory: false,
                is_meta: false,
                file_attributes: 0,
                created_time: 0,
                modified_time: 0,
                hard_link_count: 1,
                reparse_tag: None,
                names: vec![make_fn(
                    parent,
                    format!("{prefix}_{:04}.dat", files_per_dir - f),
                )],
                streams: vec![],
                allocated_size: size,
                logical_size: size,
                is_compressed_or_sparse: false,
                merged_extension_count: 0,
            });
            next_frn += 1;
        }
    }

    let t_build = std::time::Instant::now();
    let mut tree = build_tree_from_mft("C:", &records).unwrap();
    let build_ms = t_build.elapsed().as_secs_f64() * 1000.0;

    let t_sort = std::time::Instant::now();
    tree.sort_children_by_allocated_desc();
    let sort_ms = t_sort.elapsed().as_secs_f64() * 1000.0;

    let t_lookup = std::time::Instant::now();
    let mut found = 0usize;
    for d in 0..20u64 {
        let target = format!(r"C:\Module_{d:03}\asset_0250.dat");
        if tree.find_by_path(&target).is_some() {
            found += 1;
        }
    }
    let lookup_ms = t_lookup.elapsed().as_secs_f64() * 1000.0;

    eprintln!(
        "[bench core-mft] nodes={} build={:.1}ms sort(tie-heavy)={:.1}ms lookup(20x)={:.2}ms",
        tree.len(),
        build_ms,
        sort_ms,
        lookup_ms
    );

    assert_eq!(found, 20);
    assert_eq!(tree.stats().total_files, dir_count * files_per_dir);
    assert_eq!(tree.stats().file_allocated, expected_total);
    assert!(
        sort_ms < 5_000.0,
        "100k tie-heavy sort regressed to {sort_ms:.1}ms"
    );
}
