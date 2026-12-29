use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use core_mft::{
    build_tree_from_mft, encode_usa_fixup, query_volume_space, query_vss_shadow_storage,
    reconcile_scan_result_with_space, reconcile_volume_summary, scan_from_volume_reader,
    walk_directory_tree, FileNameAttr, FileNameNamespace, FileReference, MftRecord, ReconcileInput,
    ReconcileOptions, SliceVolumeReader, VolumeSpaceInfo, WalkOptions, ATTR_DATA, ATTR_END_MARKER,
    ATTR_FILE_NAME, ATTR_FLAG_SPARSE, ATTR_STANDARD_INFORMATION, FILE_ATTR_DIRECTORY,
    FILE_RECORD_FLAG_IN_USE, FILE_RECORD_FLAG_IS_DIRECTORY, FILE_RECORD_MAGIC, FRN_ROOT_DIR,
    NTFS_OEM_ID,
};
use core_protocol::{ScanMode, SystemHighlightKind};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TestSandbox {
    root: PathBuf,
}

impl TestSandbox {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "diskpulse_ghost_acct_{prefix}_{}_{}_{}",
            std::process::id(),
            nanos,
            seq
        ));
        fs::create_dir_all(&root).expect("create sandbox directory");
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for TestSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

// ---------------------------------------------------------------------------
// Minimal synthetic NTFS binary image builder for end-to-end MFT -> Summary test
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
        image[0x40] = (-10i8) as u8;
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
fn end_to_end_binary_mft_reconciliation_enforces_conservation_and_anti_double_count() {
    let mft_lcn = 4u64;
    let mft_clusters = 8u8; // 32 KiB = 32 records
    let mft_bytes = u64::from(mft_clusters) * 4096;
    let mut img = MiniNtfsImage::new(64, mft_lcn);

    // FRN 0: $MFT (32 KiB meta)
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

    // FRN 16: hiberfil.sys (16 MiB)
    let mut rec16 = RecBuilder::new(16, 1, FILE_RECORD_FLAG_IN_USE, 1);
    rec16
        .add_standard_info(0)
        .add_file_name(
            FileReference::from_parts(FRN_ROOT_DIR, 5),
            1,
            "hiberfil.sys",
            0,
        )
        .add_non_resident_data("", 0, 16 * 1024 * 1024, None, &simple_run(16, 14));
    img.write_mft_record(mft_lcn, 16, &rec16.finish(3));

    // FRN 17: pagefile.sys (24 MiB)
    let mut rec17 = RecBuilder::new(17, 1, FILE_RECORD_FLAG_IN_USE, 1);
    rec17
        .add_standard_info(0)
        .add_file_name(
            FileReference::from_parts(FRN_ROOT_DIR, 5),
            1,
            "pagefile.sys",
            0,
        )
        .add_non_resident_data("", 0, 24 * 1024 * 1024, None, &simple_run(16, 15));
    img.write_mft_record(mft_lcn, 17, &rec17.finish(4));

    // FRN 18..22: Windows\System32\DriverStore\FileRepository\gpu.bin (10 MiB)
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
    img.write_mft_record(mft_lcn, 18, &rec18.finish(5));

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
    img.write_mft_record(mft_lcn, 19, &rec19.finish(6));

    let mut rec20 = RecBuilder::new(
        20,
        1,
        FILE_RECORD_FLAG_IN_USE | FILE_RECORD_FLAG_IS_DIRECTORY,
        1,
    );
    rec20.add_standard_info(FILE_ATTR_DIRECTORY).add_file_name(
        FileReference::from_parts(19, 1),
        1,
        "DriverStore",
        FILE_ATTR_DIRECTORY,
    );
    img.write_mft_record(mft_lcn, 20, &rec20.finish(7));

    let mut rec21 = RecBuilder::new(
        21,
        1,
        FILE_RECORD_FLAG_IN_USE | FILE_RECORD_FLAG_IS_DIRECTORY,
        1,
    );
    rec21.add_standard_info(FILE_ATTR_DIRECTORY).add_file_name(
        FileReference::from_parts(20, 1),
        1,
        "FileRepository",
        FILE_ATTR_DIRECTORY,
    );
    img.write_mft_record(mft_lcn, 21, &rec21.finish(8));

    let mut rec22 = RecBuilder::new(22, 1, FILE_RECORD_FLAG_IN_USE, 1);
    rec22
        .add_standard_info(0)
        .add_file_name(FileReference::from_parts(21, 1), 1, "gpu.bin", 0)
        .add_non_resident_data("", 0, 10 * 1024 * 1024, None, &simple_run(16, 20));
    img.write_mft_record(mft_lcn, 22, &rec22.finish(9));

    // FRN 23: Sparse WSL2 ext4.vhdx under root (64 MiB logical, 12 MiB physical -> 52 MiB hole)
    let mut rec23 = RecBuilder::new(23, 1, FILE_RECORD_FLAG_IN_USE, 1);
    rec23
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
            Some(12 * 1024 * 1024),
            &simple_run(16, 25),
        );
    img.write_mft_record(mft_lcn, 23, &rec23.finish(10));

    let mut reader = SliceVolumeReader::new(&img.image);
    let scan = scan_from_volume_reader("c:", &mut reader, true).unwrap();

    let mib = 1024 * 1024;
    let expected_file_alloc = mft_bytes + (16 + 24 + 10 + 12) * mib;
    assert_eq!(scan.tree.stats().file_allocated, expected_file_alloc);

    let ghost_gap = 20 * mib;
    let total_used = expected_file_alloc + ghost_gap;
    let total_capacity = 256 * mib;
    let space = VolumeSpaceInfo {
        total_capacity,
        free_bytes: total_capacity - total_used,
        available_to_caller: total_capacity - total_used,
    };

    // Case A: Elevated VSS available (14 MiB VSS + 6 MiB unaccounted volume reserved)
    let summary_vss = reconcile_scan_result_with_space(
        &scan,
        space,
        Some(14 * mib),
        1_765_200_000_000,
        &ReconcileOptions::default(),
    );
    assert!(summary_vss.is_accounting_consistent());
    assert_eq!(summary_vss.scan_mode, ScanMode::MftRaw);
    assert_eq!(summary_vss.ghost_bytes, ghost_gap);
    assert!(summary_vss.ghost_breakdown.vss_available);
    assert_eq!(summary_vss.ghost_breakdown.vss_bytes, 14 * mib);
    assert_eq!(summary_vss.ghost_breakdown.unaccounted_meta_bytes, 6 * mib);
    assert_eq!(summary_vss.meta_file_bytes, mft_bytes);
    assert_eq!(
        summary_vss.total_system_highlights_bytes(),
        expected_file_alloc
    );

    // Highlights must be sorted descending by allocated_bytes
    let allocs: Vec<u64> = summary_vss
        .system_highlights
        .iter()
        .map(|h| h.allocated_bytes)
        .collect();
    assert!(allocs.windows(2).all(|w| w[0] >= w[1]));

    // Verify sparse `.vhdx` hole annotation
    let vhdx = summary_vss
        .system_highlights
        .iter()
        .find(|h| h.kind == SystemHighlightKind::VirtualDiskVhdx)
        .expect("ext4.vhdx highlight missing");
    assert_eq!(vhdx.allocated_bytes, 12 * mib);
    assert_eq!(vhdx.logical_bytes, 64 * mib);
    assert_eq!(vhdx.compactable_hole_bytes, Some(52 * mib));
    assert!(vhdx.included_in_file_allocated);

    // Case B: Unprivileged VSS unavailable (`None`) -> ghost_bytes stays conserved, vss_available = false
    let summary_no_vss = reconcile_scan_result_with_space(
        &scan,
        space,
        None,
        1_765_200_000_000,
        &ReconcileOptions::default(),
    );
    assert!(summary_no_vss.is_accounting_consistent());
    assert!(!summary_no_vss.ghost_breakdown.vss_available);
    assert_eq!(summary_no_vss.ghost_breakdown.vss_bytes, 0);
    assert_eq!(
        summary_no_vss.ghost_breakdown.unaccounted_meta_bytes,
        ghost_gap
    );
}

#[test]
fn non_system_volume_and_reconcile_options_filter_correctly() {
    let make_fn = |parent: u64, name: &str| FileNameAttr {
        parent_ref: FileReference::from_parts(parent, 1),
        created_time: 0,
        modified_time: 0,
        mft_modified_time: 0,
        accessed_time: 0,
        allocated_size: 0,
        real_size: 0,
        flags: 0,
        reparse_value: 0,
        namespace: FileNameNamespace::Win32,
        name: name.to_string(),
    };
    let dir = |frn: u64, parent: u64, name: &str| MftRecord {
        frn,
        sequence_number: 1,
        is_directory: true,
        is_meta: false,
        file_attributes: FILE_ATTR_DIRECTORY,
        created_time: 0,
        modified_time: 0,
        hard_link_count: 1,
        reparse_tag: None,
        names: vec![make_fn(parent, name)],
        streams: vec![],
        allocated_size: 0,
        logical_size: 0,
        is_compressed_or_sparse: false,
        merged_extension_count: 0,
    };
    let file =
        |frn: u64, parent: u64, name: &str, alloc: u64, logical: u64, is_meta: bool| MftRecord {
            frn,
            sequence_number: 1,
            is_directory: false,
            is_meta,
            file_attributes: 0,
            created_time: 0,
            modified_time: 0,
            hard_link_count: 1,
            reparse_tag: None,
            names: vec![make_fn(parent, name)],
            streams: vec![],
            allocated_size: alloc,
            logical_size: logical,
            is_compressed_or_sparse: alloc < logical,
            merged_extension_count: 0,
        };

    let mib = 1024 * 1024;
    let records = vec![
        file(0, FRN_ROOT_DIR, "$MFT", 4 * mib, 4 * mib, true),
        file(
            20,
            FRN_ROOT_DIR,
            "pagefile.sys",
            512 * mib,
            512 * mib,
            false,
        ),
        dir(21, FRN_ROOT_DIR, "WSL"),
        dir(22, 21, "Arch"),
        file(23, 22, "ext4.vhdx", 2048 * mib, 4096 * mib, false),
        file(24, 21, "tiny_test.vhdx", 64 * 1024, 64 * 1024, false),
    ];

    let tree = build_tree_from_mft("d:\\", &records).unwrap();
    let opts = ReconcileOptions {
        include_ntfs_meta_highlight: false,
        min_vhdx_bytes: mib,
        max_vhdx_highlights: 1,
        query_vss: false,
    };

    let summary = reconcile_volume_summary(
        &tree,
        ReconcileInput {
            volume: "d:".to_string(),
            label: Some("Data".to_string()),
            filesystem: Some("NTFS".to_string()),
            scan_mode: ScanMode::MftRaw,
            space: VolumeSpaceInfo {
                total_capacity: 10_000 * mib,
                free_bytes: 7_000 * mib,
                available_to_caller: 7_000 * mib,
            },
            vss_bytes: Some(0), // Confirmed 0 VSS bytes (vss_available = true)
            scanned_at: 42,
            scan_duration_ms: 12,
        },
        &opts,
    );

    assert!(summary.is_accounting_consistent());
    assert_eq!(summary.volume, "D:");
    assert!(summary.ghost_breakdown.vss_available);
    assert_eq!(summary.ghost_breakdown.vss_bytes, 0);
    assert_eq!(
        summary.ghost_breakdown.unaccounted_meta_bytes,
        summary.ghost_bytes
    );

    // Only pagefile.sys + WSL2 Arch ext4.vhdx should be surfaced (NtfsMeta disabled, tiny_test.vhdx filtered)
    assert_eq!(summary.system_highlights.len(), 2);
    assert_eq!(summary.system_highlights[0].name, "WSL2 Arch (ext4.vhdx)");
    assert_eq!(summary.system_highlights[0].path, r"D:\WSL\Arch\ext4.vhdx");
    assert_eq!(
        summary.system_highlights[0].compactable_hole_bytes,
        Some(2048 * mib)
    );
    assert_eq!(
        summary.system_highlights[1].kind,
        SystemHighlightKind::Pagefile
    );
    assert_eq!(summary.system_highlights[1].path, r"D:\pagefile.sys");
}

#[cfg(windows)]
#[test]
fn real_windows_fallback_sandbox_reconciles_with_live_disk_space_and_vss_probe() {
    let sandbox = TestSandbox::new("live_reconcile");
    let root = sandbox.path();

    // Synthetic Windows layout inside sandbox
    fs::write(root.join("hiberfil.sys"), vec![0x11u8; 256 * 1024]).unwrap();
    let driver_repo = root.join(r"Windows\System32\DriverStore\FileRepository");
    fs::create_dir_all(&driver_repo).unwrap();
    fs::write(driver_repo.join("net.sys"), vec![0x22u8; 128 * 1024]).unwrap();

    let search_dir = root.join(r"ProgramData\Microsoft\Search\Data\Applications\Windows");
    fs::create_dir_all(&search_dir).unwrap();
    fs::write(search_dir.join("Windows.db"), vec![0x33u8; 64 * 1024]).unwrap();

    // Real sparse .vhdx (4 MiB logical, 0 bytes physical when sparse succeeds)
    let vhdx_dir = root.join(r"Users\dev\AppData\Local\Docker\wsl\disk");
    fs::create_dir_all(&vhdx_dir).unwrap();
    let vhdx_path = vhdx_dir.join("docker_data.vhdx");
    {
        let mut f = File::create(&vhdx_path).unwrap();
        f.write_all(&[]).unwrap();
    }
    let sparse_ok = Command::new("fsutil")
        .args(["sparse", "setflag", &vhdx_path.to_string_lossy()])
        .output()
        .is_ok_and(|out| out.status.success());
    if sparse_ok {
        let f = fs::OpenOptions::new().write(true).open(&vhdx_path).unwrap();
        f.set_len(4 * 1024 * 1024).unwrap();
    } else {
        fs::write(&vhdx_path, vec![0x44u8; 128 * 1024]).unwrap();
    }

    let tree = walk_directory_tree(root, "C:", &WalkOptions::default()).unwrap();
    let live_space = query_volume_space("C:").expect("C: GetDiskFreeSpaceExW must succeed");
    let live_vss = query_vss_shadow_storage("C:").map(|r| r.effective_bytes());

    let summary = reconcile_volume_summary(
        &tree,
        ReconcileInput {
            volume: "C:".to_string(),
            label: None,
            filesystem: Some("NTFS".to_string()),
            scan_mode: ScanMode::WalkFallback,
            space: live_space,
            vss_bytes: live_vss,
            scanned_at: 1_765_200_000_000,
            scan_duration_ms: 50,
        },
        &ReconcileOptions::default(),
    );

    assert!(summary.is_accounting_consistent());
    assert_eq!(summary.total_capacity, live_space.total_capacity);
    assert_eq!(summary.free_bytes, live_space.free_bytes);
    assert_eq!(summary.total_used, live_space.total_used());
    assert!(summary.total_system_highlights_bytes() <= summary.file_allocated);

    assert!(summary
        .system_highlights
        .iter()
        .any(|h| h.kind == SystemHighlightKind::Hiberfil));
    assert!(summary
        .system_highlights
        .iter()
        .any(|h| h.kind == SystemHighlightKind::DriverStore));
    assert!(summary
        .system_highlights
        .iter()
        .any(|h| h.kind == SystemHighlightKind::WindowsSearchIndex && h.name == "Windows.db"));

    let docker_vhdx = summary
        .system_highlights
        .iter()
        .find(|h| h.kind == SystemHighlightKind::VirtualDiskVhdx)
        .expect("Docker .vhdx should be discovered in fallback walk");
    assert_eq!(docker_vhdx.name, "Docker Desktop (docker_data.vhdx)");
    if sparse_ok {
        assert_eq!(
            docker_vhdx.compactable_hole_bytes,
            Some(docker_vhdx.logical_bytes - docker_vhdx.allocated_bytes)
        );
        assert!(docker_vhdx.compactable_hole_bytes.unwrap() > 0);
    }
}
