//! M-P3 real-machine cross-volume Windows sandbox verification suite.
//!
//! All tests are `#[ignore]` so routine `cargo test --workspace` never touches `C:\Temp` or
//! `D:\Temp`. Run explicitly via:
//! - Non-elevated (Tests 1-3):
//!   `cargo test -p core-actions --test m_p3_real_sandbox -- --ignored --nocapture --test-threads=1 m_p3_1 m_p3_2 m_p3_3`
//! - Elevated (Test 4, `virtdisk.dll` compaction on a real dynamic `.vhdx`):
//!   `cargo test -p core-actions --test m_p3_real_sandbox -- --ignored --nocapture m_p3_4_virtdisk_real_vhdx_compaction`

#![cfg(windows)]

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use core_actions::{
    compute_sha256_tree, compute_sha256_tree_following_root, is_junction, AuditLogFilter,
    AuditLogStore, CommandExecutor, CommandTemplate, JunctionConfig, JunctionHookAction,
    JunctionHookPoint, JunctionManager, JunctionMigrateOptions, JunctionRecoveryOutcome,
    JunctionRestoreOptions, JunctionState, JunctionStore, LockCheckOptions, LockInspector,
    ManualPurgeConfirmation, PathGuard, QuarantineConfig, QuarantineItemStatus,
    QuarantineLocationMode, QuarantineManager, QuarantineModePolicy, QuarantineMoveOptions,
    QuarantinePurgeOptions, QuarantineRestoreOptions, QuarantineStore, RecoveryStrategy,
    VhdxCompactionEngine, WindowsRestartManager, WindowsVolumeProbe,
};

struct SandboxRoots {
    c_root: PathBuf,
    d_root: PathBuf,
}

impl SandboxRoots {
    fn create(label: &str) -> Self {
        assert!(
            Path::new(r"C:\").exists() && Path::new(r"D:\").exists(),
            "M-P3 cross-volume sandbox requires both C:\\ and D:\\ volumes"
        );
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let pid = std::process::id();
        let run_dir = format!("{label}_{pid}_{nonce}");
        let c_root = PathBuf::from(r"C:\Temp\DiskPulse-M3-Sandbox").join(&run_dir);
        let d_root = PathBuf::from(r"D:\Temp\DiskPulse-M3-Sandbox").join(&run_dir);
        fs::create_dir_all(&c_root).expect("failed to create C sandbox directory");
        fs::create_dir_all(&d_root).expect("failed to create D sandbox directory");
        Self { c_root, d_root }
    }
}

impl Drop for SandboxRoots {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.c_root);
        let _ = fs::remove_dir_all(&self.d_root);
    }
}

struct ChildGuard(Child);

impl ChildGuard {
    fn kill_and_wait(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

fn populate_sample_tree(root: &Path, seed: u8) {
    fs::create_dir_all(root.join("nested").join("deep")).expect("create nested dirs");
    fs::create_dir_all(root.join("empty_dir")).expect("create empty dir");

    let mut payload = vec![0u8; 256 * 1024];
    for (idx, byte) in payload.iter_mut().enumerate() {
        *byte = ((idx as u32).wrapping_mul(31).wrapping_add(seed as u32) & 0xFF) as u8;
    }

    fs::write(root.join("root.txt"), format!("diskpulse-m3-seed-{seed}\n"))
        .expect("write root.txt");
    fs::write(root.join("nested").join("blob.bin"), &payload).expect("write blob.bin");
    fs::write(
        root.join("nested").join("deep").join("中文配置.json"),
        format!("{{\"seed\":{seed},\"ok\":true}}"),
    )
    .expect("write unicode json");
}

fn spawn_file_locker(file_path: &Path) -> (ChildGuard, u32) {
    let escaped = file_path.display().to_string().replace('\'', "''");
    let script = format!(
        "$fs = [System.IO.File]::Open('{escaped}', [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None); \
         [Console]::Out.WriteLine('LOCKED'); \
         [Console]::Out.Flush(); \
         Start-Sleep -Seconds 60; \
         $fs.Dispose()"
    );

    let mut child = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn powershell file locker");

    let pid = child.id();
    let stdout = child.stdout.take().expect("locker stdout piped");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let read = reader.read_line(&mut line).expect("read LOCKED handshake");
    assert!(
        read > 0 && line.trim() == "LOCKED",
        "expected LOCKED handshake from locker subprocess, got '{line}'"
    );

    (ChildGuard(child), pid)
}

#[test]
#[ignore = "M-P3 real-machine sandbox test (Restart Manager live subprocess lock)"]
fn m_p3_1_restart_manager_real_process_lock() {
    let sandbox = SandboxRoots::create("rm_lock");
    let target_dir = sandbox.c_root.join("locked_cache");
    populate_sample_tree(&target_dir, 1);
    let locked_file = target_dir.join("nested").join("blob.bin");

    let (mut locker, locker_pid) = spawn_file_locker(&locked_file);

    let rm = WindowsRestartManager;
    let report = rm
        .inspect_path(&target_dir, &LockCheckOptions::default())
        .expect("WindowsRestartManager::inspect_path failed");
    assert!(
        report.is_locked(),
        "expected Restart Manager to detect active lock on {}",
        locked_file.display()
    );
    assert!(
        report.processes.iter().any(|p| p.pid == locker_pid),
        "expected locker PID {locker_pid} in Restart Manager report, got {:?}",
        report.processes
    );
    println!(
        "[M-P3.1] Detected live lock PID={} ({:?}) across {} scanned files",
        locker_pid,
        report
            .processes
            .iter()
            .map(|p| format!("{}:{}", p.app_name, p.pid))
            .collect::<Vec<_>>(),
        report.scanned_file_count
    );

    let guard = PathGuard::from_current_process();
    let probe = WindowsVolumeProbe;
    let db_path = sandbox.c_root.join("rm_test.db");

    // QuarantineManager must block while file is locked.
    let mut q_store = QuarantineStore::open(&db_path).expect("open quarantine store");
    let q_config = QuarantineConfig {
        cross_drive_root_override: Some(sandbox.d_root.join(".DiskPulseQuarantine")),
        same_drive_root_override: Some(sandbox.c_root.join("same_q")),
        ..QuarantineConfig::default()
    };
    let q_mgr = QuarantineManager::new(&guard, &rm, &probe, q_config);
    let q_err = q_mgr
        .quarantine(&mut q_store, &target_dir, &QuarantineMoveOptions::default())
        .expect_err("quarantine must be blocked while subprocess holds exclusive file handle");
    assert_eq!(q_err.code(), "locked_by_processes");

    // JunctionManager must also block while file is locked.
    let mut j_store = JunctionStore::open(&db_path).expect("open junction store");
    let j_mgr = JunctionManager::new(&guard, &rm, &probe, JunctionConfig::default());
    let j_target = sandbox.d_root.join("junction_dst");
    let j_err = j_mgr
        .migrate(
            &mut j_store,
            &target_dir,
            &j_target,
            &JunctionMigrateOptions::default(),
        )
        .expect_err(
            "junction migrate must be blocked while subprocess holds exclusive file handle",
        );
    assert_eq!(j_err.code(), "locked_by_processes");
    assert!(target_dir.exists() && !j_target.exists());

    // Release lock and retry quarantine: must succeed cleanly.
    locker.kill_and_wait();
    std::thread::sleep(Duration::from_millis(150));

    let unlocked_report = rm
        .inspect_path(&target_dir, &LockCheckOptions::default())
        .expect("inspect after unlock");
    assert!(
        !unlocked_report.is_locked(),
        "expected no locks after terminating locker subprocess, got {:?}",
        unlocked_report.processes
    );

    let moved = q_mgr
        .quarantine(&mut q_store, &target_dir, &QuarantineMoveOptions::default())
        .expect("quarantine should succeed once lock is released");
    assert!(!target_dir.exists());
    assert_eq!(moved.item.location_mode, QuarantineLocationMode::CrossDrive);
    println!(
        "[M-P3.1] Lock released -> quarantine succeeded (id={}, reclaimed={} bytes)",
        moved.item.id, moved.immediate_reclaim_bytes
    );
}

#[test]
#[ignore = "M-P3 real-machine sandbox test (dual-mode honest quarantine cross/same volume)"]
fn m_p3_2_dual_mode_honest_quarantine_real_cross_volume() {
    let sandbox = SandboxRoots::create("quarantine");
    let guard = PathGuard::from_current_process();
    let rm = WindowsRestartManager;
    let probe = WindowsVolumeProbe;
    let db_path = sandbox.c_root.join("quarantine.db");

    let mut q_store = QuarantineStore::open(&db_path).expect("open quarantine store");

    // --- Part A: Cross-drive immediate reclamation (C: -> D:) ---
    let cross_src = sandbox.c_root.join("cross_item");
    populate_sample_tree(&cross_src, 7);
    let baseline = compute_sha256_tree(&cross_src).expect("baseline sha256");

    let cross_mgr = QuarantineManager::new(
        &guard,
        &rm,
        &probe,
        QuarantineConfig {
            cross_drive_root_override: Some(sandbox.d_root.join(".DiskPulseQuarantine")),
            same_drive_root_override: Some(sandbox.c_root.join("same_quarantine")),
            mode_policy: QuarantineModePolicy::Auto,
            ..QuarantineConfig::default()
        },
    );

    let moved = cross_mgr
        .quarantine(&mut q_store, &cross_src, &QuarantineMoveOptions::default())
        .expect("cross-drive quarantine failed");
    assert_eq!(moved.item.location_mode, QuarantineLocationMode::CrossDrive);
    assert!(moved.immediate_reclaim_bytes > 0);
    assert_eq!(moved.staged_pending_bytes, 0);
    assert!(
        !cross_src.exists(),
        "source must be removed after cross-drive move"
    );
    assert!(Path::new(&moved.item.staged_path).exists());

    // Target-collision guard on restore: create conflicting file at orig_path -> restore must fail.
    fs::write(&cross_src, b"collision").expect("write collision placeholder");
    let collision_err = cross_mgr
        .restore(
            &mut q_store,
            &moved.item.id,
            &QuarantineRestoreOptions::default(),
        )
        .expect_err("restore must refuse to overwrite existing path");
    assert_eq!(collision_err.code(), "restore_target_occupied");
    fs::remove_file(&cross_src).expect("remove collision placeholder");

    // In-place restore succeeds with identical SHA-256 tree.
    let restored = cross_mgr
        .restore(
            &mut q_store,
            &moved.item.id,
            &QuarantineRestoreOptions::default(),
        )
        .expect("in-place restore failed");
    assert_eq!(restored.item.status, QuarantineItemStatus::Restored);
    let restored_tree = compute_sha256_tree(&cross_src).expect("restored sha256");
    assert_eq!(restored_tree.sha256_root, baseline.sha256_root);

    // Re-quarantine and test explicit confirmation gate + manual purge.
    let moved_again = cross_mgr
        .quarantine(&mut q_store, &cross_src, &QuarantineMoveOptions::default())
        .expect("second cross-drive quarantine failed");
    let unconfirmed = ManualPurgeConfirmation {
        user_confirmed: false,
        confirmed_by: None,
    };
    let reject = cross_mgr
        .purge_item(
            &mut q_store,
            &moved_again.item.id,
            &unconfirmed,
            &QuarantinePurgeOptions::default(),
        )
        .expect_err("purge without explicit user confirmation must fail");
    assert_eq!(reject.code(), "purge_confirmation_required");

    let purged = cross_mgr
        .purge_item(
            &mut q_store,
            &moved_again.item.id,
            &ManualPurgeConfirmation::confirmed("m-p3-auto"),
            &QuarantinePurgeOptions::default(),
        )
        .expect("confirmed purge failed");
    assert_eq!(purged.item.status, QuarantineItemStatus::Purged);
    assert!(!Path::new(&moved_again.item.staged_path).exists());
    println!(
        "[M-P3.2A] Cross-drive C:->D: verified (immediate_reclaim={} bytes, collision-guard OK, restore SHA-256 OK, confirmed purge OK)",
        moved.immediate_reclaim_bytes
    );

    // --- Part B: Same-drive honest staging (C: -> C:) ---
    let same_src = sandbox.c_root.join("same_item");
    populate_sample_tree(&same_src, 9);
    let same_baseline = compute_sha256_tree(&same_src).expect("same baseline sha256");

    let same_mgr = QuarantineManager::new(
        &guard,
        &rm,
        &probe,
        QuarantineConfig {
            cross_drive_root_override: Some(sandbox.d_root.join(".DiskPulseQuarantine")),
            same_drive_root_override: Some(sandbox.c_root.join("same_quarantine")),
            mode_policy: QuarantineModePolicy::ForceSameDrive,
            ..QuarantineConfig::default()
        },
    );

    let same_moved = same_mgr
        .quarantine(&mut q_store, &same_src, &QuarantineMoveOptions::default())
        .expect("same-drive quarantine failed");
    assert_eq!(
        same_moved.item.location_mode,
        QuarantineLocationMode::SameDrive
    );
    assert_eq!(
        same_moved.immediate_reclaim_bytes, 0,
        "same-drive staging must NEVER report immediate reclaimed bytes"
    );
    assert!(same_moved.staged_pending_bytes > 0);

    let summary_before = q_store.summary(None).expect("quarantine summary");
    assert_eq!(summary_before.same_drive_active_count, 1);
    assert!(summary_before.same_drive_staged_bytes > 0);
    assert_eq!(summary_before.cross_drive_active_count, 0);

    // Verify 7-day expiry reminder is strictly read-only (does not delete files).
    let future_ms = same_moved.item.expire_at + 1000;
    let reminder = q_store
        .list_expired_reminders(Some(future_ms))
        .expect("expired reminder query");
    assert_eq!(reminder.total_expired_count, 1);
    assert!(Path::new(&same_moved.item.staged_path).exists());

    // Restore same-drive item and verify SHA-256.
    same_mgr
        .restore(
            &mut q_store,
            &same_moved.item.id,
            &QuarantineRestoreOptions::default(),
        )
        .expect("same-drive restore failed");
    let same_restored = compute_sha256_tree(&same_src).expect("same restored sha256");
    assert_eq!(same_restored.sha256_root, same_baseline.sha256_root);

    // Check immutable audit ledger recorded all actions.
    let audit_store = AuditLogStore::open(&db_path).expect("open audit store");
    let logs = audit_store
        .list(&AuditLogFilter::default())
        .expect("query audit logs");
    assert!(
        logs.len() >= 5,
        "expected >= 5 immutable audit rows, got {}",
        logs.len()
    );
    println!(
        "[M-P3.2B] Same-drive C:->C: verified (immediate_reclaim=0, staged_pending={} bytes, 7-day reminder read-only OK, restore SHA-256 OK, audit_rows={})",
        same_moved.staged_pending_bytes,
        logs.len()
    );
}

#[test]
#[ignore = "M-P3 real-machine sandbox test (10x cross-volume Junction cycles + crash recovery)"]
fn m_p3_3_junction_10_cycles_and_interrupted_recovery() {
    let sandbox = SandboxRoots::create("junction_10x");
    let guard = PathGuard::from_current_process();
    let rm = WindowsRestartManager;
    let probe = WindowsVolumeProbe;
    let db_path = sandbox.c_root.join("junction.db");
    let mut store = JunctionStore::open(&db_path).expect("open junction store");
    let mgr = JunctionManager::new(&guard, &rm, &probe, JunctionConfig::default());

    let source = sandbox.c_root.join("app_cache_src");
    let target = sandbox.d_root.join("app_cache_dst");
    populate_sample_tree(&source, 42);
    let baseline = compute_sha256_tree(&source).expect("baseline sha256");

    let start_all = Instant::now();
    for cycle in 1..=10u32 {
        let cycle_start = Instant::now();
        let migrated = mgr
            .migrate(
                &mut store,
                &source,
                &target,
                &JunctionMigrateOptions::default(),
            )
            .unwrap_or_else(|e| panic!("cycle {cycle} migrate failed: {e}"));
        assert_eq!(migrated.entry.state, JunctionState::Active);
        assert_eq!(migrated.sha256_root, baseline.sha256_root);
        assert!(migrated.reclaimed_source_volume_bytes > 0);
        assert!(is_junction(&source).expect("is_junction check"));
        assert!(target.is_dir());

        // Read through the live NTFS Junction on C: and verify full tree SHA-256.
        let through_junction =
            compute_sha256_tree_following_root(&source).expect("read through junction");
        assert_eq!(through_junction.sha256_root, baseline.sha256_root);

        // One-click migrate back to C:.
        let restored = mgr
            .restore(
                &mut store,
                &migrated.entry.id,
                &JunctionRestoreOptions::default(),
            )
            .unwrap_or_else(|e| panic!("cycle {cycle} restore failed: {e}"));
        assert_eq!(restored.entry.state, JunctionState::Restored);
        assert_eq!(restored.sha256_root, baseline.sha256_root);
        assert!(!is_junction(&source).expect("not junction after restore"));
        assert!(source.is_dir());
        assert!(!target.exists(), "target should be removed after restore");

        let back_tree = compute_sha256_tree(&source).expect("sha256 after restore");
        assert_eq!(back_tree.sha256_root, baseline.sha256_root);

        println!(
            "[M-P3.3] Cycle {cycle:02}/10 migrate+restore OK in {} ms (sha256={}...)",
            cycle_start.elapsed().as_millis(),
            &baseline.sha256_root[..12]
        );
    }
    println!(
        "[M-P3.3] All 10/10 cross-volume C:<->D: Junction cycles passed in {} ms with zero data loss",
        start_all.elapsed().as_millis()
    );

    // --- Crash / power-loss simulation #1: crash right after Copying -> Rollback ---
    let crash_target_1 = sandbox.d_root.join("crash_after_copy");
    let err_copy = mgr
        .migrate_with_hook(
            &mut store,
            &source,
            &crash_target_1,
            &JunctionMigrateOptions::default(),
            |point| {
                if point == JunctionHookPoint::AfterCopying {
                    JunctionHookAction::SimulateCrash("simulated power loss after copy".into())
                } else {
                    JunctionHookAction::Continue
                }
            },
        )
        .expect_err("expected simulated crash after copying");
    assert!(
        err_copy.to_string().contains("simulated power loss"),
        "unexpected error: {err_copy}"
    );

    let interrupted_1 = mgr
        .inspect_interrupted(&store)
        .expect("inspect interrupted #1");
    assert_eq!(interrupted_1.len(), 1);
    assert_eq!(interrupted_1[0].entry.state, JunctionState::Copying);
    assert!(interrupted_1[0].can_rollback);

    let outcome_1 = mgr
        .recover_interrupted(
            &mut store,
            &interrupted_1[0].entry.id,
            RecoveryStrategy::Rollback,
            &JunctionMigrateOptions::default(),
        )
        .expect("rollback after copying crash failed");
    assert!(matches!(outcome_1, JunctionRecoveryOutcome::RolledBack(_)));
    assert!(!is_junction(&source).expect("source real dir after rollback"));
    assert_eq!(
        compute_sha256_tree(&source)
            .expect("sha256 after rollback")
            .sha256_root,
        baseline.sha256_root
    );
    println!("[M-P3.3] Power-loss simulation #1 (AfterCopying -> Rollback) verified OK");

    // --- Crash / power-loss simulation #2: crash after SwappedPersisted -> Resume -> Restore ---
    let crash_target_2 = sandbox.d_root.join("crash_after_swapped");
    let err_swap = mgr
        .migrate_with_hook(
            &mut store,
            &source,
            &crash_target_2,
            &JunctionMigrateOptions::default(),
            |point| {
                if point == JunctionHookPoint::AfterSwappedPersisted {
                    JunctionHookAction::SimulateCrash("simulated power loss after swap".into())
                } else {
                    JunctionHookAction::Continue
                }
            },
        )
        .expect_err("expected simulated crash after swap");
    assert!(
        err_swap.to_string().contains("simulated power loss"),
        "unexpected error: {err_swap}"
    );

    let interrupted_2 = mgr
        .inspect_interrupted(&store)
        .expect("inspect interrupted #2");
    assert_eq!(interrupted_2.len(), 1);
    assert_eq!(interrupted_2[0].entry.state, JunctionState::Swapped);
    assert!(interrupted_2[0].can_resume);

    let outcome_2 = mgr
        .recover_interrupted(
            &mut store,
            &interrupted_2[0].entry.id,
            RecoveryStrategy::Resume,
            &JunctionMigrateOptions::default(),
        )
        .expect("resume after swapped crash failed");
    let resumed_id = match outcome_2 {
        JunctionRecoveryOutcome::Resumed(rep) => {
            assert_eq!(rep.entry.state, JunctionState::Active);
            rep.entry.id
        }
        other => panic!("expected Resumed outcome, got {other:?}"),
    };
    assert!(is_junction(&source).expect("source is junction after resume"));
    assert_eq!(
        compute_sha256_tree_following_root(&source)
            .expect("sha256 through resumed junction")
            .sha256_root,
        baseline.sha256_root
    );

    // Final one-click restore back to C:.
    mgr.restore(&mut store, &resumed_id, &JunctionRestoreOptions::default())
        .expect("final restore after resume failed");
    assert!(!is_junction(&source).expect("source real dir after final restore"));
    assert_eq!(
        compute_sha256_tree(&source)
            .expect("final sha256")
            .sha256_root,
        baseline.sha256_root
    );
    println!("[M-P3.3] Power-loss simulation #2 (AfterSwapped -> Resume -> Restore) verified OK");
}

fn find_free_drive_letter() -> char {
    for letter in ('Q'..='Z').rev() {
        let root = format!("{letter}:\\");
        if !Path::new(&root).exists() {
            return letter;
        }
    }
    panic!("no free drive letter available in Q..=Z for temporary VHDX mount");
}

fn run_diskpart_script(script_path: &Path, content: &str) -> Result<String, String> {
    fs::write(script_path, content).map_err(|e| format!("write diskpart script failed: {e}"))?;
    let output = Command::new("diskpart.exe")
        .args(["/s", &script_path.display().to_string()])
        .output()
        .map_err(|e| format!("spawn diskpart.exe failed: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    if !output.status.success() {
        return Err(format!(
            "diskpart exited with {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status.code()
        ));
    }
    Ok(stdout)
}

fn compact_vhdx_detached_only(vhdx_path: &Path) -> Result<(u64, u64), String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE};
    use windows::Win32::Storage::Vhd::{
        CompactVirtualDisk, OpenVirtualDisk, COMPACT_VIRTUAL_DISK_FLAG_NONE,
        COMPACT_VIRTUAL_DISK_PARAMETERS, COMPACT_VIRTUAL_DISK_PARAMETERS_0,
        COMPACT_VIRTUAL_DISK_PARAMETERS_0_0, COMPACT_VIRTUAL_DISK_VERSION_1,
        OPEN_VIRTUAL_DISK_FLAG_NONE, OPEN_VIRTUAL_DISK_PARAMETERS, OPEN_VIRTUAL_DISK_PARAMETERS_0,
        OPEN_VIRTUAL_DISK_PARAMETERS_0_0, OPEN_VIRTUAL_DISK_RW_DEPTH_DEFAULT,
        OPEN_VIRTUAL_DISK_VERSION_1, VIRTUAL_DISK_ACCESS_METAOPS, VIRTUAL_STORAGE_TYPE,
        VIRTUAL_STORAGE_TYPE_DEVICE_VHDX, VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
    };

    let before = fs::metadata(vhdx_path).map_err(|e| e.to_string())?.len();
    let storage_type = VIRTUAL_STORAGE_TYPE {
        DeviceId: VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
        VendorId: VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
    };
    let open_params = OPEN_VIRTUAL_DISK_PARAMETERS {
        Version: OPEN_VIRTUAL_DISK_VERSION_1,
        Anonymous: OPEN_VIRTUAL_DISK_PARAMETERS_0 {
            Version1: OPEN_VIRTUAL_DISK_PARAMETERS_0_0 {
                RWDepth: OPEN_VIRTUAL_DISK_RW_DEPTH_DEFAULT,
            },
        },
    };
    let wide_path: Vec<u16> = OsStr::new(vhdx_path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut handle = HANDLE::default();
    let open_err = unsafe {
        OpenVirtualDisk(
            &storage_type,
            PCWSTR(wide_path.as_ptr()),
            VIRTUAL_DISK_ACCESS_METAOPS,
            OPEN_VIRTUAL_DISK_FLAG_NONE,
            Some(&open_params),
            &mut handle,
        )
    };
    if open_err != ERROR_SUCCESS {
        return Err(format!("OpenVirtualDisk(METAOPS) failed: {}", open_err.0));
    }

    let compact_params = COMPACT_VIRTUAL_DISK_PARAMETERS {
        Version: COMPACT_VIRTUAL_DISK_VERSION_1,
        Anonymous: COMPACT_VIRTUAL_DISK_PARAMETERS_0 {
            Version1: COMPACT_VIRTUAL_DISK_PARAMETERS_0_0 { Reserved: 0 },
        },
    };
    let compact_err = unsafe {
        CompactVirtualDisk(
            handle,
            COMPACT_VIRTUAL_DISK_FLAG_NONE,
            Some(&compact_params),
            None,
        )
    };
    unsafe {
        let _ = CloseHandle(handle);
    }
    if compact_err != ERROR_SUCCESS {
        return Err(format!(
            "CompactVirtualDisk(detached) failed: {}",
            compact_err.0
        ));
    }

    let after = fs::metadata(vhdx_path).map_err(|e| e.to_string())?.len();
    Ok((before, after))
}

#[test]
#[ignore = "M-P3 real-machine elevated test (virtdisk.dll CompactVirtualDisk on clean dynamic VHDX)"]
fn m_p3_4_virtdisk_real_vhdx_compaction() {
    let sandbox = SandboxRoots::create("vhdx_compact");
    let mount_letter = find_free_drive_letter();

    // --- Experiment A: Clean 256 MiB VHDX, write 128 MiB random, overwrite IN-PLACE with 128 MiB zeros ---
    let base_zeroed = sandbox.d_root.join("base_zeroed.vhdx");
    let create_a_script = sandbox.d_root.join("create_a.txt");
    let detach_a_script = sandbox.d_root.join("detach_a.txt");

    let create_a_cmds = format!(
        "create vdisk file=\"{}\" maximum=256 type=expandable\r\n\
         select vdisk file=\"{}\"\r\n\
         attach vdisk\r\n\
         create partition primary\r\n\
         format fs=ntfs quick label=DP_M3_ZERO\r\n\
         assign letter={mount_letter}\r\n",
        base_zeroed.display(),
        base_zeroed.display()
    );
    run_diskpart_script(&create_a_script, &create_a_cmds).expect(
        "failed to create/attach temporary VHDX via diskpart (NOTE: m_p3_4 requires an elevated Administrator shell)",
    );

    let mount_file = PathBuf::from(format!("{mount_letter}:\\fill_128mb.bin"));
    let prep_a_res = (|| -> Result<(), String> {
        let mut f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&mount_file)
            .map_err(|e| format!("create fill file: {e}"))?;
        let mut chunk = vec![0u8; 1024 * 1024];
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for _mb in 0..128 {
            for b in &mut chunk {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *b = (state & 0xFF) as u8;
            }
            f.write_all(&chunk)
                .map_err(|e| format!("write random: {e}"))?;
        }
        f.sync_all().map_err(|e| format!("sync random: {e}"))?;

        // Seek back to 0 on the exact same handle and overwrite the exact same NTFS clusters with zeros.
        f.seek(SeekFrom::Start(0))
            .map_err(|e| format!("seek 0: {e}"))?;
        let zeros = vec![0u8; 1024 * 1024];
        for _mb in 0..128 {
            f.write_all(&zeros)
                .map_err(|e| format!("write zeros: {e}"))?;
        }
        f.sync_all().map_err(|e| format!("sync zeros: {e}"))?;
        drop(f);
        fs::remove_file(&mount_file).map_err(|e| format!("delete zeroed file: {e}"))?;
        Ok(())
    })();

    let detach_a_cmds = format!(
        "select vdisk file=\"{}\"\r\ndetach vdisk\r\n",
        base_zeroed.display()
    );
    run_diskpart_script(&detach_a_script, &detach_a_cmds).expect("detach base_zeroed failed");
    prep_a_res.expect("preparing base_zeroed failed");

    // Clone exact bit-identical image into 3 independent targets for A/B/C comparison.
    let copy_a1 = sandbox.d_root.join("a1_executor_attached.vhdx");
    let copy_a2 = sandbox.d_root.join("a2_virtdisk_detached.vhdx");
    let copy_a3 = sandbox.d_root.join("a3_diskpart.vhdx");
    fs::copy(&base_zeroed, &copy_a1).expect("copy a1");
    fs::copy(&base_zeroed, &copy_a2).expect("copy a2");
    fs::copy(&base_zeroed, &copy_a3).expect("copy a3");

    let executor = CommandExecutor::new_windows(PathGuard::from_current_process());
    let db_path = sandbox.c_root.join("vhdx_audit.db");
    let mut audit = AuditLogStore::open(&db_path).expect("open audit store");

    // A1: Current CommandExecutor (Attach RO + CompactVirtualDisk)
    let t_a1 = Instant::now();
    let rep_a1 = executor
        .execute(
            &CommandTemplate::CompactVhdx {
                vhdx_path: copy_a1.clone(),
                shutdown_wsl_first: false,
                allow_diskpart_fallback: true,
            },
            Some(&mut audit),
        )
        .expect("A1 CommandExecutor::CompactVhdx failed");
    let st_a1 = rep_a1.vhdx_stats.as_ref().expect("A1 stats");
    println!(
        "[M-P3.4 A1] CommandExecutor (RO attach + virtdisk) in {} ms | engine={:?} | {:.2} MiB -> {:.2} MiB | reclaimed={:.2} MiB",
        t_a1.elapsed().as_millis(),
        st_a1.engine,
        st_a1.bytes_before as f64 / (1024.0 * 1024.0),
        st_a1.bytes_after as f64 / (1024.0 * 1024.0),
        rep_a1.reclaimed_bytes as f64 / (1024.0 * 1024.0),
    );

    // A2: Detached-only OpenVirtualDisk(METAOPS) + CompactVirtualDisk
    let t_a2 = Instant::now();
    let (a2_before, a2_after) =
        compact_vhdx_detached_only(&copy_a2).expect("A2 detached CompactVirtualDisk failed");
    let a2_reclaimed = a2_before.saturating_sub(a2_after);
    println!(
        "[M-P3.4 A2] virtdisk.dll (DETACHED zero-scan only) in {} ms | {:.2} MiB -> {:.2} MiB | reclaimed={:.2} MiB",
        t_a2.elapsed().as_millis(),
        a2_before as f64 / (1024.0 * 1024.0),
        a2_after as f64 / (1024.0 * 1024.0),
        a2_reclaimed as f64 / (1024.0 * 1024.0),
    );

    // A3: Native Windows diskpart (`attach vdisk readonly` + `compact vdisk`)
    let t_a3 = Instant::now();
    let a3_before = fs::metadata(&copy_a3).expect("stat a3 before").len();
    let dp_a3_script = sandbox.d_root.join("a3_diskpart.txt");
    let dp_a3_cmds = format!(
        "select vdisk file=\"{}\"\r\nattach vdisk readonly\r\ncompact vdisk\r\ndetach vdisk\r\n",
        copy_a3.display()
    );
    run_diskpart_script(&dp_a3_script, &dp_a3_cmds).expect("A3 diskpart compact failed");
    let a3_after = fs::metadata(&copy_a3).expect("stat a3 after").len();
    let a3_reclaimed = a3_before.saturating_sub(a3_after);
    println!(
        "[M-P3.4 A3] diskpart (attach readonly + compact)   in {} ms | {:.2} MiB -> {:.2} MiB | reclaimed={:.2} MiB",
        t_a3.elapsed().as_millis(),
        a3_before as f64 / (1024.0 * 1024.0),
        a3_after as f64 / (1024.0 * 1024.0),
        a3_reclaimed as f64 / (1024.0 * 1024.0),
    );

    // --- Experiment B: Clean 256 MiB VHDX, write 128 MiB random, delete + Optimize-Volume -ReTrim ---
    let base_retrim = sandbox.d_root.join("base_retrim.vhdx");
    let create_b_script = sandbox.d_root.join("create_b.txt");
    let detach_b_script = sandbox.d_root.join("detach_b.txt");
    let create_b_cmds = format!(
        "create vdisk file=\"{}\" maximum=256 type=expandable\r\n\
         select vdisk file=\"{}\"\r\n\
         attach vdisk\r\n\
         create partition primary\r\n\
         format fs=ntfs quick label=DP_M3_TRIM\r\n\
         assign letter={mount_letter}\r\n",
        base_retrim.display(),
        base_retrim.display()
    );
    run_diskpart_script(&create_b_script, &create_b_cmds).expect("create_b failed");

    let prep_b_res = (|| -> Result<(), String> {
        let mut f = File::create(&mount_file).map_err(|e| format!("create b file: {e}"))?;
        let mut chunk = vec![0u8; 1024 * 1024];
        let mut state: u64 = 0xA5A5_5A5A_1234_5678;
        for _mb in 0..128 {
            for b in &mut chunk {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *b = (state & 0xFF) as u8;
            }
            f.write_all(&chunk).map_err(|e| format!("write b: {e}"))?;
        }
        f.sync_all().map_err(|e| format!("sync b: {e}"))?;
        drop(f);
        fs::remove_file(&mount_file).map_err(|e| format!("remove b: {e}"))?;

        let _ = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!("Optimize-Volume -DriveLetter {mount_letter} -ReTrim"),
            ])
            .output();
        Ok(())
    })();

    let detach_b_cmds = format!(
        "select vdisk file=\"{}\"\r\ndetach vdisk\r\n",
        base_retrim.display()
    );
    run_diskpart_script(&detach_b_script, &detach_b_cmds).expect("detach_b failed");
    prep_b_res.expect("prep_b failed");

    let t_b1 = Instant::now();
    let rep_b1 = executor
        .execute(
            &CommandTemplate::CompactVhdx {
                vhdx_path: base_retrim.clone(),
                shutdown_wsl_first: false,
                allow_diskpart_fallback: true,
            },
            Some(&mut audit),
        )
        .expect("B1 CommandExecutor::CompactVhdx failed");
    let st_b1 = rep_b1.vhdx_stats.as_ref().expect("B1 stats");
    println!(
        "[M-P3.4 B1] ReTrim + CommandExecutor (virtdisk)    in {} ms | engine={:?} | {:.2} MiB -> {:.2} MiB | reclaimed={:.2} MiB",
        t_b1.elapsed().as_millis(),
        st_b1.engine,
        st_b1.bytes_before as f64 / (1024.0 * 1024.0),
        st_b1.bytes_after as f64 / (1024.0 * 1024.0),
        rep_b1.reclaimed_bytes as f64 / (1024.0 * 1024.0),
    );

    assert_eq!(st_a1.engine, VhdxCompactionEngine::VirtDiskApi);
    assert_eq!(st_b1.engine, VhdxCompactionEngine::VirtDiskApi);
    assert!(
        rep_a1.reclaimed_bytes >= 64 * 1024 * 1024,
        "expected A1 (two-pass CommandExecutor on zeroed VHDX) to reclaim >= 64 MiB, got A1={} B, A2={} B, A3={} B, B1={} B",
        rep_a1.reclaimed_bytes,
        a2_reclaimed,
        a3_reclaimed,
        rep_b1.reclaimed_bytes
    );
    assert!(
        rep_b1.reclaimed_bytes >= 64 * 1024 * 1024,
        "expected B1 (two-pass CommandExecutor on ReTrim VHDX) to reclaim >= 64 MiB, got B1={} B",
        rep_b1.reclaimed_bytes
    );
}
