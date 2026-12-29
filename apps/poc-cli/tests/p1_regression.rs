use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use core_mft::{
    encode_usa_fixup, reconcile_scan_result_with_space, scan_from_volume_reader, ReconcileOptions,
    SliceVolumeReader, VolumeSpaceInfo, ATTR_DATA, ATTR_END_MARKER, ATTR_FILE_NAME,
    ATTR_FLAG_SPARSE, ATTR_STANDARD_INFORMATION, FILE_ATTR_DIRECTORY, FILE_ATTR_OFFLINE,
    FILE_ATTR_RECALL_ON_DATA_ACCESS, FILE_RECORD_FLAG_IN_USE, FILE_RECORD_FLAG_IS_DIRECTORY,
    FILE_RECORD_MAGIC, FRN_MFT, FRN_ROOT_DIR, NTFS_OEM_ID,
};
use core_protocol::{
    resolve_data_dir_with, DataDirMode, DiffKind, ScanMode, SnapshotTrigger, SystemHighlightKind,
    VolumeSummary,
};
use core_snapshot::{CreateSnapshotOptions, DiffOptions, PruneOptions, SnapshotStore};
use diskpulse_poc::{DiffReport, ScanReport, SelfTestReport, SnapshotsReport};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TestSandbox {
    root: PathBuf,
}

impl TestSandbox {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "diskpulse_p1_reg_{label}_{}_{}_{}",
            std::process::id(),
            nanos,
            seq
        ));
        fs::create_dir_all(&root).expect("create test sandbox");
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

fn poc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_diskpulse-poc")
}

fn write_bytes(path: &Path, len: usize, byte: u8) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, vec![byte; len]).unwrap();
}

#[test]
fn cli_binary_self_test_text_and_json_pass() {
    let text_out = Command::new(poc_bin())
        .arg("self-test")
        .output()
        .expect("run diskpulse-poc self-test");
    assert!(
        text_out.status.success(),
        "self-test text failed: stderr={}",
        String::from_utf8_lossy(&text_out.stderr)
    );
    let stdout_text = String::from_utf8(text_out.stdout).unwrap();
    assert!(stdout_text.contains("总体结论 : PASS"));
    assert!(stdout_text.contains("DiskPulse 快照 Diff 报告"));

    let json_out = Command::new(poc_bin())
        .args(["self-test", "--json"])
        .output()
        .expect("run diskpulse-poc self-test --json");
    assert!(
        json_out.status.success(),
        "self-test --json failed: stderr={}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let report: SelfTestReport =
        serde_json::from_slice(&json_out.stdout).expect("parse SelfTestReport JSON");
    assert!(
        report.passed,
        "expected all self-test checks to pass: {:#?}",
        report.checks
    );
    assert!(report.checks.len() >= 5);
    assert!(report.checks.iter().all(|c| c.passed));
    assert!(report.baseline_scan.accounting_consistent);
    assert!(report.target_scan.accounting_consistent);
    assert!(!report.kept_sandbox);
    assert!(
        !report.sandbox_dir.exists(),
        "sandbox should be removed automatically when --keep is false"
    );
}

#[test]
fn cli_binary_offline_walk_snapshot_and_diff_workflow() {
    let sandbox = TestSandbox::new("cli_workflow");
    let target_dir = sandbox.path().join("vol_root");
    let db_path = sandbox.path().join("data").join("diskpulse.db");

    write_bytes(&target_dir.join("hiberfil.sys"), 200 * 1024, 0x10);
    write_bytes(
        &target_dir.join("Apps").join("cache").join("pack_a.bin"),
        256 * 1024,
        0x20,
    );
    write_bytes(
        &target_dir.join("Apps").join("cache").join("tiny.txt"),
        512,
        0x21,
    );
    write_bytes(
        &target_dir.join("Temp").join("drop_me.bin"),
        192 * 1024,
        0x30,
    );

    // Measure actual allocated bytes first via a plain walk --json
    let probe = Command::new(poc_bin())
        .args([
            "walk",
            target_dir.to_str().unwrap(),
            "--volume",
            "Y:",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(probe.status.success());
    let probe_report: ScanReport = serde_json::from_slice(&probe.stdout).unwrap();
    let ghost_sim = 1_500_000u64;
    let vss_sim = 900_000u64;
    let used_sim = probe_report.summary.file_allocated + ghost_sim;

    // 1. Save pinned baseline snapshot
    let base_out = Command::new(poc_bin())
        .args([
            "walk",
            target_dir.to_str().unwrap(),
            "--volume",
            "Y:",
            "--db",
            db_path.to_str().unwrap(),
            "--simulated-used-bytes",
            &used_sim.to_string(),
            "--simulated-vss-bytes",
            &vss_sim.to_string(),
            "--min-file-bytes",
            "131072",
            "--save",
            "--pin",
            "--label",
            "CLI Baseline",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        base_out.status.success(),
        "baseline walk failed: {}",
        String::from_utf8_lossy(&base_out.stderr)
    );
    let base_report: ScanReport = serde_json::from_slice(&base_out.stdout).unwrap();
    assert!(base_report.accounting_consistent);
    assert_eq!(base_report.summary.volume, "Y:");
    assert_eq!(base_report.summary.scan_mode, ScanMode::WalkFallback);
    assert_eq!(base_report.summary.ghost_bytes, ghost_sim);
    assert_eq!(base_report.summary.ghost_breakdown.vss_bytes, vss_sim);
    assert_eq!(
        base_report.summary.ghost_breakdown.unaccounted_meta_bytes,
        ghost_sim - vss_sim
    );
    assert!(base_report
        .summary
        .system_highlights
        .iter()
        .any(|h| h.kind == SystemHighlightKind::Hiberfil && h.included_in_file_allocated));
    let base_saved = base_report.saved_snapshot.as_ref().unwrap();
    assert!(base_saved.report.meta.is_pinned);
    assert_eq!(base_saved.report.pruned_file_count, 1);
    let base_id = base_saved.report.meta.id.clone();

    // 2. Mutate directory
    write_bytes(
        &target_dir.join("Apps").join("cache").join("pack_a.bin"),
        640 * 1024,
        0x22,
    );
    write_bytes(
        &target_dir.join("Apps").join("ai").join("weights.bin"),
        512 * 1024,
        0x23,
    );
    fs::remove_file(target_dir.join("Temp").join("drop_me.bin")).unwrap();

    // 3. Walk with --diff-latest --save
    let target_out = Command::new(poc_bin())
        .args([
            "walk",
            target_dir.to_str().unwrap(),
            "--volume",
            "Y:",
            "--db",
            db_path.to_str().unwrap(),
            "--min-file-bytes",
            "131072",
            "--diff-latest",
            "--noise-bytes",
            "32768",
            "--save",
            "--label",
            "CLI After",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        target_out.status.success(),
        "target walk failed: {}",
        String::from_utf8_lossy(&target_out.stderr)
    );
    let target_report: ScanReport = serde_json::from_slice(&target_out.stdout).unwrap();
    let target_id = target_report
        .saved_snapshot
        .as_ref()
        .unwrap()
        .report
        .meta
        .id
        .clone();
    let live_diff = target_report.live_diff.as_ref().unwrap();
    assert_eq!(live_diff.summary.base_snapshot_id, base_id);
    assert!(live_diff.summary.target_snapshot_id.is_none());

    // 4. List snapshots
    let list_out = Command::new(poc_bin())
        .args([
            "snapshots",
            "--db",
            db_path.to_str().unwrap(),
            "--volume",
            "Y:",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_report: SnapshotsReport = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_report.snapshots.len(), 2);
    assert!(list_report.snapshots.iter().all(|e| e.node_count > 0));

    // 5. Persisted snapshot diff
    let diff_out = Command::new(poc_bin())
        .args([
            "diff",
            &base_id,
            &target_id,
            "--db",
            db_path.to_str().unwrap(),
            "--noise-bytes",
            "32768",
            "--top",
            "50",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        diff_out.status.success(),
        "diff command failed: {}",
        String::from_utf8_lossy(&diff_out.stderr)
    );
    let stored_diff: DiffReport = serde_json::from_slice(&diff_out.stdout).unwrap();
    assert_eq!(stored_diff.summary.base_snapshot_id, base_id);
    assert_eq!(
        stored_diff.summary.target_snapshot_id.as_deref(),
        Some(target_id.as_str())
    );
    assert_eq!(
        stored_diff.summary.delta_file_allocated,
        live_diff.summary.delta_file_allocated
    );
    assert!(stored_diff.summary.nodes.iter().any(|n| {
        n.kind == DiffKind::Added
            && n.full_path
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(r"Y:\Apps\ai\weights.bin"))
    }));
    assert!(stored_diff.summary.nodes.iter().any(|n| {
        n.kind == DiffKind::Grown
            && n.full_path
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(r"Y:\Apps\cache\pack_a.bin"))
    }));
    assert!(stored_diff.summary.nodes.iter().any(|n| {
        n.kind == DiffKind::Removed
            && n.full_path
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(r"Y:\Temp\drop_me.bin"))
    }));
}

#[test]
fn cli_binary_help_and_error_exit_codes() {
    let help = Command::new(poc_bin()).arg("--help").output().unwrap();
    assert!(help.status.success());
    let help_str = String::from_utf8(help.stdout).unwrap();
    assert!(help_str.contains("DiskPulse P1 命令行 POC"));
    assert!(help_str.contains("M-P1 实机核验示例"));

    let bad_cmd = Command::new(poc_bin())
        .arg("nonexistent-subcmd")
        .output()
        .unwrap();
    assert!(!bad_cmd.status.success());
    assert!(!bad_cmd.stderr.is_empty());

    let missing_dir = Command::new(poc_bin())
        .args(["walk", r"Z:\definitely_does_not_exist_diskpulse_p1_dir"])
        .output()
        .unwrap();
    assert!(!missing_dir.status.success());

    let sandbox = TestSandbox::new("missing_snap");
    let db_path = sandbox.path().join("empty.db");
    let missing_diff = Command::new(poc_bin())
        .args([
            "diff",
            "missing-a",
            "missing-b",
            "--db",
            db_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!missing_diff.status.success());
}

#[test]
fn portable_data_dir_resolution_integrates_with_snapshot_store() {
    let sandbox = TestSandbox::new("portable_probe");
    let exe_dir = sandbox.path().join("bin");
    let local_app_data = sandbox.path().join("localappdata");
    fs::create_dir_all(&exe_dir).unwrap();
    fs::create_dir_all(&local_app_data).unwrap();

    let resolved = resolve_data_dir_with(&exe_dir, Some(&local_app_data)).unwrap();
    assert_eq!(resolved.mode, DataDirMode::Portable);

    let store = SnapshotStore::open_in_data_dir(&resolved).unwrap();
    assert!(resolved.db_path().exists());
    assert!(store.list_snapshots(None).unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// Synthetic NTFS $MFT binary image helper for full P1 cross-crate regression
// (core-protocol + core-mft MftRaw + ghost reconciliation + core-snapshot)
// ---------------------------------------------------------------------------

struct MiniNtfsBuilder {
    bytes_per_cluster: usize,
    mft_record_size: usize,
    image: Vec<u8>,
}

impl MiniNtfsBuilder {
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
        image[0x40] = (-10i8) as u8; // 1024 bytes per MFT record
        image[0x44] = 1;
        image[0x1FE] = 0x55;
        image[0x1FF] = 0xAA;

        Self {
            bytes_per_cluster,
            mft_record_size,
            image,
        }
    }

    fn write_record(&mut self, mft_lcn: u64, frn: usize, rec: &[u8]) {
        assert_eq!(rec.len(), self.mft_record_size);
        let offset = (mft_lcn as usize) * self.bytes_per_cluster + frn * self.mft_record_size;
        self.image[offset..offset + self.mft_record_size].copy_from_slice(rec);
    }
}

struct MftRec {
    buf: Vec<u8>,
    cursor: usize,
    next_id: u16,
}

impl MftRec {
    fn new(frn: u32, seq: u16, flags: u16, links: u16) -> Self {
        let mut buf = vec![0u8; 1024];
        buf[0..4].copy_from_slice(&FILE_RECORD_MAGIC);
        buf[0x04..0x06].copy_from_slice(&0x30u16.to_le_bytes());
        buf[0x06..0x08].copy_from_slice(&3u16.to_le_bytes());
        buf[0x10..0x12].copy_from_slice(&seq.to_le_bytes());
        buf[0x12..0x14].copy_from_slice(&links.to_le_bytes());
        buf[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes());
        buf[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
        buf[0x1C..0x20].copy_from_slice(&1024u32.to_le_bytes());
        buf[0x2C..0x30].copy_from_slice(&frn.to_le_bytes());
        Self {
            buf,
            cursor: 0x38,
            next_id: 1,
        }
    }

    fn add_standard_info(&mut self, file_attrs: u32) {
        let mut body = vec![0u8; 48];
        body[32..36].copy_from_slice(&file_attrs.to_le_bytes());
        self.add_resident(ATTR_STANDARD_INFORMATION, &body);
    }

    fn add_file_name(&mut self, parent_frn: u64, name: &str, namespace: u8, file_attrs: u32) {
        let utf16: Vec<u16> = name.encode_utf16().collect();
        let mut body = vec![0u8; 66 + utf16.len() * 2];
        let parent_ref = (1u64 << 48) | (parent_frn & 0x0000_FFFF_FFFF_FFFF);
        body[0..8].copy_from_slice(&parent_ref.to_le_bytes());
        body[56..60].copy_from_slice(&file_attrs.to_le_bytes());
        body[64] = utf16.len() as u8;
        body[65] = namespace;
        for (i, unit) in utf16.iter().enumerate() {
            let off = 66 + i * 2;
            body[off..off + 2].copy_from_slice(&unit.to_le_bytes());
        }
        self.add_resident(ATTR_FILE_NAME, &body);
    }

    fn add_resident(&mut self, attr_type: u32, value: &[u8]) {
        let header_len = 24usize;
        let total = (header_len + value.len() + 7) & !7;
        let off = self.cursor;
        self.buf[off..off + 4].copy_from_slice(&attr_type.to_le_bytes());
        self.buf[off + 4..off + 8].copy_from_slice(&(total as u32).to_le_bytes());
        self.buf[off + 8] = 0; // resident
        self.buf[off + 14..off + 16].copy_from_slice(&self.next_id.to_le_bytes());
        self.buf[off + 16..off + 20].copy_from_slice(&(value.len() as u32).to_le_bytes());
        self.buf[off + 20..off + 22].copy_from_slice(&(header_len as u16).to_le_bytes());
        self.buf[off + header_len..off + header_len + value.len()].copy_from_slice(value);
        self.cursor += total;
        self.next_id += 1;
    }

    fn add_non_resident_data(
        &mut self,
        flags: u16,
        alloc_size: u64,
        real_size: u64,
        compressed_size: Option<u64>,
        data_runs: &[u8],
    ) {
        let has_comp = compressed_size.is_some();
        let runs_offset = if has_comp { 0x48usize } else { 0x40usize };
        let total = (runs_offset + data_runs.len() + 7) & !7;
        let off = self.cursor;
        let last_vcn = if alloc_size == 0 {
            0
        } else {
            (alloc_size / 4096).saturating_sub(1)
        };
        self.buf[off..off + 4].copy_from_slice(&ATTR_DATA.to_le_bytes());
        self.buf[off + 4..off + 8].copy_from_slice(&(total as u32).to_le_bytes());
        self.buf[off + 8] = 1; // non-resident
        self.buf[off + 12..off + 14].copy_from_slice(&flags.to_le_bytes());
        self.buf[off + 14..off + 16].copy_from_slice(&self.next_id.to_le_bytes());
        self.buf[off + 16..off + 24].copy_from_slice(&0u64.to_le_bytes());
        self.buf[off + 24..off + 32].copy_from_slice(&last_vcn.to_le_bytes());
        self.buf[off + 32..off + 34].copy_from_slice(&(runs_offset as u16).to_le_bytes());
        if has_comp {
            self.buf[off + 34..off + 36].copy_from_slice(&4u16.to_le_bytes());
        }
        self.buf[off + 40..off + 48].copy_from_slice(&alloc_size.to_le_bytes());
        self.buf[off + 48..off + 56].copy_from_slice(&real_size.to_le_bytes());
        self.buf[off + 56..off + 64].copy_from_slice(&real_size.to_le_bytes());
        if let Some(comp) = compressed_size {
            self.buf[off + 64..off + 72].copy_from_slice(&comp.to_le_bytes());
        }
        self.buf[off + runs_offset..off + runs_offset + data_runs.len()].copy_from_slice(data_runs);
        self.cursor += total;
        self.next_id += 1;
    }

    fn finish(mut self, usn: u16) -> Vec<u8> {
        self.buf[self.cursor..self.cursor + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());
        self.cursor += 4;
        self.buf[0x18..0x1C].copy_from_slice(&(self.cursor as u32).to_le_bytes());
        encode_usa_fixup(&mut self.buf, usn).unwrap();
        self.buf
    }
}

fn build_synthetic_mft_volume(include_growth_delta: bool) -> Vec<u8> {
    let mft_lcn = 4u64;
    let mft_clusters = 16u64; // 64 records
    let mft_bytes = mft_clusters * 4096;
    let mut img = MiniNtfsBuilder::new(64, mft_lcn);

    // FRN 0: $MFT itself (Data Run: 16 clusters at LCN 4)
    let mut r0 = MftRec::new(FRN_MFT as u32, 1, FILE_RECORD_FLAG_IN_USE, 1);
    r0.add_standard_info(0x06);
    r0.add_file_name(FRN_ROOT_DIR, "$MFT", 3, 0x06);
    r0.add_non_resident_data(
        0,
        mft_bytes,
        mft_bytes,
        None,
        &[0x11, mft_clusters as u8, mft_lcn as u8, 0x00],
    );
    img.write_record(mft_lcn, 0, &r0.finish(1));

    // FRN 5: Root directory "."
    let mut r5 = MftRec::new(
        FRN_ROOT_DIR as u32,
        1,
        FILE_RECORD_FLAG_IN_USE | FILE_RECORD_FLAG_IS_DIRECTORY,
        1,
    );
    r5.add_standard_info(FILE_ATTR_DIRECTORY);
    r5.add_file_name(FRN_ROOT_DIR, ".", 3, FILE_ATTR_DIRECTORY);
    img.write_record(mft_lcn, 5, &r5.finish(2));

    // FRN 30: C:\hiberfil.sys (20 MiB)
    let mut r30 = MftRec::new(30, 1, FILE_RECORD_FLAG_IN_USE, 1);
    r30.add_standard_info(0x06);
    r30.add_file_name(FRN_ROOT_DIR, "hiberfil.sys", 3, 0x06);
    r30.add_non_resident_data(0, 20 * 1024 * 1024, 20 * 1024 * 1024, None, &[0x00]);
    img.write_record(mft_lcn, 30, &r30.finish(3));

    // FRN 31: C:\Users
    let mut r31 = MftRec::new(
        31,
        1,
        FILE_RECORD_FLAG_IN_USE | FILE_RECORD_FLAG_IS_DIRECTORY,
        1,
    );
    r31.add_standard_info(FILE_ATTR_DIRECTORY);
    r31.add_file_name(FRN_ROOT_DIR, "Users", 3, FILE_ATTR_DIRECTORY);
    img.write_record(mft_lcn, 31, &r31.finish(4));

    // FRN 32: C:\Users\ext4.vhdx (sparse: logical 64 MiB, allocated 64 MiB, compressed 24 MiB -> 40 MiB hole)
    let vhdx_comp = if include_growth_delta {
        36 * 1024 * 1024
    } else {
        24 * 1024 * 1024
    };
    let mut r32 = MftRec::new(32, 1, FILE_RECORD_FLAG_IN_USE, 1);
    r32.add_standard_info(0x200);
    r32.add_file_name(31, "ext4.vhdx", 3, 0x200);
    r32.add_non_resident_data(
        ATTR_FLAG_SPARSE,
        64 * 1024 * 1024,
        64 * 1024 * 1024,
        Some(vhdx_comp),
        &[0x00],
    );
    img.write_record(mft_lcn, 32, &r32.finish(5));

    // FRN 33: Hard-linked 15 MiB file referenced twice under C:\Users (must NOT be double-counted)
    let mut r33 = MftRec::new(33, 1, FILE_RECORD_FLAG_IN_USE, 2);
    r33.add_standard_info(0x20);
    r33.add_file_name(31, "shared_a.dll", 3, 0x20);
    r33.add_file_name(31, "shared_b.dll", 3, 0x20);
    r33.add_non_resident_data(0, 15 * 1024 * 1024, 15 * 1024 * 1024, None, &[0x00]);
    img.write_record(mft_lcn, 33, &r33.finish(6));

    // FRN 34: OneDrive cloud placeholder (50 MiB logical, MUST count as 0 physical)
    let cloud_attrs = FILE_ATTR_OFFLINE | FILE_ATTR_RECALL_ON_DATA_ACCESS;
    let mut r34 = MftRec::new(34, 1, FILE_RECORD_FLAG_IN_USE, 1);
    r34.add_standard_info(cloud_attrs);
    r34.add_file_name(31, "cloud_video.mp4", 3, cloud_attrs);
    r34.add_non_resident_data(0, 50 * 1024 * 1024, 50 * 1024 * 1024, None, &[0x00]);
    img.write_record(mft_lcn, 34, &r34.finish(7));

    // FRN 35: Small resident file (should be pruned when min_file_bytes == 10 MiB)
    let mut r35 = MftRec::new(35, 1, FILE_RECORD_FLAG_IN_USE, 1);
    r35.add_standard_info(0x20);
    r35.add_file_name(31, "notes.txt", 3, 0x20);
    r35.add_resident(ATTR_DATA, b"small resident content");
    img.write_record(mft_lcn, 35, &r35.finish(8));

    // FRN 36: Added 18 MiB AI model file only present in V2
    if include_growth_delta {
        let mut r36 = MftRec::new(36, 1, FILE_RECORD_FLAG_IN_USE, 1);
        r36.add_standard_info(0x20);
        r36.add_file_name(31, "qwen.gguf", 3, 0x20);
        r36.add_non_resident_data(0, 18 * 1024 * 1024, 18 * 1024 * 1024, None, &[0x00]);
        img.write_record(mft_lcn, 36, &r36.finish(9));
    }

    img.image
}

#[test]
fn p1_end_to_end_mft_to_reconcile_to_snapshot_and_diff() {
    let raw_v1 = build_synthetic_mft_volume(false);
    let mut reader_v1 = SliceVolumeReader::new(&raw_v1);
    let scan_v1 = scan_from_volume_reader("C:", &mut reader_v1, true).unwrap();
    assert_eq!(scan_v1.scan_mode, ScanMode::MftRaw);

    // Expected file_allocated = $MFT (64 KiB) + hiberfil (20 MiB) + vhdx_comp (24 MiB) + shared (15 MiB once!) + cloud (0)
    let expected_v1_files = 64 * 1024 + (20 + 24 + 15) * 1024 * 1024;
    assert_eq!(scan_v1.tree.stats().file_allocated, expected_v1_files);
    assert_eq!(scan_v1.tree.stats().hardlink_duplicate_entries, 1);
    assert_eq!(
        scan_v1.tree.stats().hardlink_deduped_bytes,
        15 * 1024 * 1024
    );
    assert_eq!(scan_v1.tree.stats().cloud_placeholder_files, 1);

    let v1_ghost = 10 * 1024 * 1024;
    let v1_vss = 6 * 1024 * 1024;
    let summary_v1 = reconcile_scan_result_with_space(
        &scan_v1,
        VolumeSpaceInfo {
            total_capacity: 500 * 1024 * 1024,
            free_bytes: 500 * 1024 * 1024 - (expected_v1_files + v1_ghost),
            available_to_caller: 500 * 1024 * 1024 - (expected_v1_files + v1_ghost),
        },
        Some(v1_vss),
        1_765_100_000_000,
        &ReconcileOptions::default(),
    );
    assert!(summary_v1.is_accounting_consistent());
    assert_eq!(summary_v1.ghost_bytes, v1_ghost);
    assert_eq!(summary_v1.ghost_breakdown.vss_bytes, v1_vss);
    assert_eq!(
        summary_v1.ghost_breakdown.unaccounted_meta_bytes,
        v1_ghost - v1_vss
    );
    assert_eq!(summary_v1.meta_file_bytes, 64 * 1024);

    let vhdx_hi = summary_v1
        .system_highlights
        .iter()
        .find(|h| h.kind == SystemHighlightKind::VirtualDiskVhdx)
        .expect("vhdx highlight present");
    assert_eq!(vhdx_hi.allocated_bytes, 24 * 1024 * 1024);
    assert_eq!(vhdx_hi.compactable_hole_bytes, Some(40 * 1024 * 1024));
    assert!(vhdx_hi.included_in_file_allocated);

    let mut store = SnapshotStore::open_in_memory().unwrap();
    let rec_v1 = core_mft::ReconciledVolumeScan {
        scan: scan_v1,
        summary: summary_v1,
    };
    let save_v1 = store
        .save_reconciled_scan(
            &rec_v1,
            &CreateSnapshotOptions {
                id: Some("mft-v1".to_string()),
                trigger_type: SnapshotTrigger::Manual,
                label: "MFT V1".to_string(),
                is_pinned: true,
                prune: PruneOptions::default(),
            },
        )
        .unwrap();
    assert!(save_v1.collisions.is_empty());

    // Build V2: vhdx grew +12 MiB, qwen.gguf added +18 MiB (+30 MiB total file growth)
    let raw_v2 = build_synthetic_mft_volume(true);
    let mut reader_v2 = SliceVolumeReader::new(&raw_v2);
    let scan_v2 = scan_from_volume_reader("C:", &mut reader_v2, true).unwrap();
    let expected_v2_files = expected_v1_files + 30 * 1024 * 1024;
    assert_eq!(scan_v2.tree.stats().file_allocated, expected_v2_files);

    let summary_v2 = reconcile_scan_result_with_space(
        &scan_v2,
        VolumeSpaceInfo {
            total_capacity: 500 * 1024 * 1024,
            free_bytes: 500 * 1024 * 1024 - (expected_v2_files + v1_ghost),
            available_to_caller: 500 * 1024 * 1024 - (expected_v2_files + v1_ghost),
        },
        Some(v1_vss),
        1_765_100_060_000,
        &ReconcileOptions::default(),
    );
    assert!(summary_v2.is_accounting_consistent());
    assert_eq!(
        summary_v2.ghost_bytes,
        VolumeSummary::compute_ghost_bytes(summary_v2.total_used, summary_v2.file_allocated)
    );

    let rec_v2 = core_mft::ReconciledVolumeScan {
        scan: scan_v2,
        summary: summary_v2,
    };
    let live_diff = store
        .diff_snapshot_with_live(
            "mft-v1",
            &rec_v2,
            &PruneOptions::default(),
            &DiffOptions::default(),
        )
        .unwrap();

    store
        .save_reconciled_scan(
            &rec_v2,
            &CreateSnapshotOptions {
                id: Some("mft-v2".to_string()),
                trigger_type: SnapshotTrigger::AutoScan,
                label: "MFT V2".to_string(),
                is_pinned: false,
                prune: PruneOptions::default(),
            },
        )
        .unwrap();

    let stored_diff = store
        .diff_snapshots("mft-v1", "mft-v2", &DiffOptions::default())
        .unwrap();

    assert_eq!(live_diff.nodes, stored_diff.nodes);
    assert_eq!(stored_diff.delta_file_allocated, 30 * 1024 * 1024);
    assert_eq!(stored_diff.delta_ghost_bytes, 0);
    assert!(stored_diff.nodes.iter().any(|n| {
        n.kind == DiffKind::Added
            && n.delta_bytes == 18 * 1024 * 1024
            && n.full_path
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(r"C:\Users\qwen.gguf"))
    }));
    assert!(stored_diff.nodes.iter().any(|n| {
        n.kind == DiffKind::Grown
            && n.delta_bytes == 12 * 1024 * 1024
            && n.full_path
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(r"C:\Users\ext4.vhdx"))
    }));
}
