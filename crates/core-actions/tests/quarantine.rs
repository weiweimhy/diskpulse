use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use core_actions::{
    ActionError, AuditActionType, AuditLogFilter, AuditLogStore, LockCheckMode, LockCheckOptions,
    LockCheckReport, LockInspector, ManualPurgeConfirmation, MockLockInspector, MockVolumeProbe,
    PathGuard, QuarantineConfig, QuarantineFilter, QuarantineItemStatus, QuarantineLocationMode,
    QuarantineManager, QuarantineModePolicy, QuarantineMoveOptions, QuarantinePurgeOptions,
    QuarantineRestoreOptions, QuarantineStore, VolumeCandidate, VolumeProbe, WindowsRestartManager,
    WindowsVolumeProbe, DEFAULT_FREE_SPACE_MARGIN_PERCENT, DEFAULT_QUARANTINE_RETENTION_MS,
    MILLIS_PER_DAY,
};

static Q_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempSandbox {
    path: PathBuf,
}

impl TempSandbox {
    fn in_temp(prefix: &str) -> Self {
        Self::under(&std::env::temp_dir(), prefix)
    }

    fn under(base: &Path, prefix: &str) -> Self {
        let seq = Q_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = base.join(format!("diskpulse-qtest-{prefix}-{pid}-{nanos}-{seq}"));
        let _ = remove_tree_readonly_safe(&path);
        fs::create_dir_all(&path).expect("create sandbox dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempSandbox {
    fn drop(&mut self) {
        let _ = remove_tree_readonly_safe(&self.path);
    }
}

#[allow(clippy::permissions_set_readonly_false)]
fn remove_tree_readonly_safe(path: &Path) -> std::io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if core_actions::is_reparse_point(path).unwrap_or(false) {
        let is_dir_reparse = {
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
                (meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY) != 0
            }
            #[cfg(not(windows))]
            {
                meta.is_dir()
            }
        };
        return if is_dir_reparse || core_actions::is_junction(path).unwrap_or(false) {
            fs::remove_dir(path)
        } else {
            fs::remove_file(path)
        };
    }
    let mut perms = meta.permissions();
    if perms.readonly() {
        perms.set_readonly(false);
        let _ = fs::set_permissions(path, perms);
    }
    if meta.is_dir() {
        for entry in fs::read_dir(path)? {
            remove_tree_readonly_safe(&entry?.path())?;
        }
        fs::remove_dir(path)
    } else {
        fs::remove_file(path)
    }
}

fn drive_letter_upper(path: &Path) -> Option<String> {
    let s = path.to_str()?;
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(s);
    let b = stripped.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        Some(format!("{}:", (b[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

#[test]
fn same_drive_quarantine_is_honest_supports_restore_collision_guard_and_manual_purge() {
    let sandbox = TempSandbox::in_temp("same-drive-lifecycle");
    let db_path = sandbox.path().join("diskpulse.db");
    let q_root = sandbox.path().join("same_drive_quarantine");

    // Create a nested cache directory containing a read-only file.
    let target_dir = sandbox.path().join("uv-cache");
    let nested = target_dir.join("wheels");
    fs::create_dir_all(&nested).unwrap();
    let f1 = target_dir.join("index.json");
    let f2 = nested.join("torch-mini.whl");
    fs::write(&f1, b"{\"version\":1}").unwrap();
    fs::write(&f2, vec![b'X'; 4096]).unwrap();

    // Mark f2 read-only to confirm restore & manual purge handle Windows read-only bits cleanly.
    let mut ro = fs::metadata(&f2).unwrap().permissions();
    ro.set_readonly(true);
    fs::set_permissions(&f2, ro).unwrap();

    let expected_size = 13u64 + 4096u64;
    let src_drive = drive_letter_upper(&target_dir).expect("temp dir has drive letter");

    let guard = PathGuard::from_current_process();
    let locks = MockLockInspector::unlocked();
    let probe = MockVolumeProbe::single_drive(&src_drive, 100_000_000_000);
    let cfg = QuarantineConfig {
        same_drive_root_override: Some(q_root.clone()),
        mode_policy: QuarantineModePolicy::Auto,
        ..QuarantineConfig::default()
    };
    let mgr = QuarantineManager::new(&guard, &locks, &probe, cfg);
    let mut store = QuarantineStore::open(&db_path).unwrap();

    // 1. Dry-run plan honestly reports 0 immediate reclaim and full staged_pending_bytes.
    let plan = mgr
        .plan_quarantine(&target_dir, &QuarantineMoveOptions::default())
        .unwrap();
    assert_eq!(
        plan.destination.location_mode,
        QuarantineLocationMode::SameDrive
    );
    assert_eq!(plan.size_bytes, expected_size);
    assert_eq!(plan.file_count, 2);
    assert_eq!(plan.dir_count, 2);
    assert_eq!(plan.immediate_reclaim_bytes, 0);
    assert_eq!(plan.staged_pending_bytes, expected_size);

    // 2. Execute same-drive quarantine.
    let t0 = 1_700_000_000_000i64;
    let move_rep = mgr
        .quarantine(
            &mut store,
            &target_dir,
            &QuarantineMoveOptions {
                now_ms: Some(t0),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        move_rep.item.location_mode,
        QuarantineLocationMode::SameDrive
    );
    assert_eq!(move_rep.item.status, QuarantineItemStatus::Active);
    assert_eq!(move_rep.item.moved_at, t0);
    assert_eq!(
        move_rep.item.expire_at,
        t0 + DEFAULT_QUARANTINE_RETENTION_MS
    );
    assert_eq!(move_rep.immediate_reclaim_bytes, 0);
    assert_eq!(move_rep.staged_pending_bytes, expected_size);
    assert!(
        !target_dir.exists(),
        "source dir must be moved out of orig_path"
    );
    assert!(Path::new(&move_rep.item.staged_path).exists());

    // Summary must distinguish same-drive staged bytes from cross-drive reclaimed bytes.
    let summary_after_move = store.summary(Some(t0 + 1000)).unwrap();
    assert_eq!(summary_after_move.active_count, 1);
    assert_eq!(summary_after_move.same_drive_active_count, 1);
    assert_eq!(summary_after_move.same_drive_staged_bytes, expected_size);
    assert_eq!(summary_after_move.cross_drive_active_count, 0);
    assert_eq!(summary_after_move.cross_drive_reclaimed_bytes, 0);

    // Audit log recorded QuarantineMove with reclaimed = 0 (honest!).
    let audit = AuditLogStore::open(&db_path).unwrap();
    let move_audit = audit.get(move_rep.audit_log_id).unwrap().unwrap();
    assert_eq!(move_audit.action_type, AuditActionType::QuarantineMove);
    assert_eq!(move_audit.reclaimed, 0);
    assert!(move_audit.success);

    // 3. Collision guard on restore: if orig_path is recreated externally, restore MUST refuse!
    fs::create_dir_all(&target_dir).unwrap();
    fs::write(target_dir.join("new_user_file.txt"), b"do not clobber").unwrap();
    let occupied_err = mgr
        .restore(
            &mut store,
            &move_rep.item.id,
            &QuarantineRestoreOptions {
                now_ms: Some(t0 + 2000),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(occupied_err.code(), "restore_target_occupied");
    assert!(target_dir.join("new_user_file.txt").exists());
    assert!(Path::new(&move_rep.item.staged_path).exists());
    assert_eq!(
        store.get(&move_rep.item.id).unwrap().unwrap().status,
        QuarantineItemStatus::Active
    );

    // Remove conflicting dir, then restore succeeds cleanly.
    fs::remove_dir_all(&target_dir).unwrap();
    let restore_rep = mgr
        .restore(
            &mut store,
            &move_rep.item.id,
            &QuarantineRestoreOptions {
                now_ms: Some(t0 + 3000),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(restore_rep.item.status, QuarantineItemStatus::Restored);
    assert_eq!(fs::read(&f1).unwrap(), b"{\"version\":1}");
    assert_eq!(fs::read(&f2).unwrap().len(), 4096);
    assert!(!Path::new(&move_rep.item.staged_path).exists());
    // Wrapper directory `<q_root>/<item_id>` should also be cleaned up.
    assert!(!q_root.join(&move_rep.item.id).exists());

    // Restoring an already-restored item fails with invalid_quarantine_state.
    let repeat_restore = mgr
        .restore(
            &mut store,
            &move_rep.item.id,
            &QuarantineRestoreOptions::default(),
        )
        .unwrap_err();
    assert_eq!(repeat_restore.code(), "invalid_quarantine_state");

    // 4. Quarantine again and test manual purge confirmation gate.
    let move2 = mgr
        .quarantine(
            &mut store,
            &target_dir,
            &QuarantineMoveOptions {
                now_ms: Some(t0 + 4000),
                ..Default::default()
            },
        )
        .unwrap();

    let unconfirmed_err = mgr
        .purge_item(
            &mut store,
            &move2.item.id,
            &ManualPurgeConfirmation::unconfirmed(),
            &QuarantinePurgeOptions::default(),
        )
        .unwrap_err();
    assert_eq!(unconfirmed_err.code(), "purge_confirmation_required");
    assert!(Path::new(&move2.item.staged_path).exists());

    // Confirmed manual purge deletes read-only files and NOW genuinely reclaims `expected_size`.
    let purge_rep = mgr
        .purge_item(
            &mut store,
            &move2.item.id,
            &ManualPurgeConfirmation::confirmed("user_clicked_purge"),
            &QuarantinePurgeOptions {
                now_ms: Some(t0 + 5000),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(purge_rep.item.status, QuarantineItemStatus::Purged);
    assert!(!purge_rep.already_missing_on_disk);
    assert_eq!(purge_rep.source_volume_reclaimed_bytes, expected_size);
    assert_eq!(purge_rep.quarantine_volume_freed_bytes, expected_size);
    assert!(!Path::new(&move2.item.staged_path).exists());
    assert!(!q_root.join(&move2.item.id).exists());

    // Audit summary counts the reclaimed bytes EXACTLY ONCE across the entire lifecycle.
    let audit_after = AuditLogStore::open(&db_path).unwrap();
    let audit_sum = audit_after.summary().unwrap();
    assert_eq!(audit_sum.total_reclaimed_bytes, expected_size);

    let final_summary = store.summary(Some(t0 + 6000)).unwrap();
    assert_eq!(final_summary.active_count, 0);
    assert_eq!(final_summary.restored_count, 1);
    assert_eq!(final_summary.purged_count, 1);
    assert_eq!(final_summary.total_purged_bytes, expected_size);
}

#[test]
fn expiry_reminders_never_auto_delete_and_batch_purge_only_purges_expired_when_confirmed() {
    let sandbox = TempSandbox::in_temp("expiry-reminder");
    let db_path = sandbox.path().join("diskpulse.db");
    let q_root = sandbox.path().join("qroot");

    let f_old_1 = sandbox.path().join("old_1.log");
    let f_old_2 = sandbox.path().join("old_2.dmp");
    let f_fresh = sandbox.path().join("fresh.tmp");
    fs::write(&f_old_1, vec![b'A'; 1000]).unwrap();
    fs::write(&f_old_2, vec![b'B'; 2500]).unwrap();
    fs::write(&f_fresh, vec![b'C'; 500]).unwrap();

    let src_drive = drive_letter_upper(&f_old_1).unwrap();
    let guard = PathGuard::from_current_process();
    let locks = MockLockInspector::unlocked();
    let probe = MockVolumeProbe::single_drive(&src_drive, 100_000_000_000);
    let cfg = QuarantineConfig {
        same_drive_root_override: Some(q_root),
        retention_days: 7,
        ..QuarantineConfig::default()
    };
    let mgr = QuarantineManager::new(&guard, &locks, &probe, cfg);
    let mut store = QuarantineStore::open(&db_path).unwrap();

    let t0 = 1_700_000_000_000i64;
    let r1 = mgr
        .quarantine(
            &mut store,
            &f_old_1,
            &QuarantineMoveOptions {
                now_ms: Some(t0),
                ..Default::default()
            },
        )
        .unwrap();
    let r2 = mgr
        .quarantine(
            &mut store,
            &f_old_2,
            &QuarantineMoveOptions {
                now_ms: Some(t0 + 10_000),
                ..Default::default()
            },
        )
        .unwrap();
    let r3 = mgr
        .quarantine(
            &mut store,
            &f_fresh,
            &QuarantineMoveOptions {
                now_ms: Some(t0 + 5 * MILLIS_PER_DAY),
                ..Default::default()
            },
        )
        .unwrap();

    // At day 6: nothing has expired yet.
    let day6 = t0 + 6 * MILLIS_PER_DAY;
    let rem_day6 = store.list_expired_reminders(Some(day6)).unwrap();
    assert_eq!(rem_day6.total_expired_count, 0);
    assert_eq!(rem_day6.total_expired_bytes, 0);

    // At day 8: r1 and r2 are expired, r3 is still within its 7-day window.
    let day8 = t0 + 8 * MILLIS_PER_DAY;
    let rem_day8 = store.list_expired_reminders(Some(day8)).unwrap();
    assert_eq!(rem_day8.total_expired_count, 2);
    assert_eq!(rem_day8.total_expired_bytes, 3500);
    assert_eq!(rem_day8.same_drive_reclaimable_bytes, 3500);
    assert_eq!(rem_day8.cross_drive_quarantine_bytes, 0);
    assert_eq!(rem_day8.items[0].id, r1.item.id);
    assert_eq!(rem_day8.items[1].id, r2.item.id);

    // Calling list_expired_reminders MUST NOT delete any files or change DB status!
    assert!(Path::new(&r1.item.staged_path).exists());
    assert!(Path::new(&r2.item.staged_path).exists());
    assert!(Path::new(&r3.item.staged_path).exists());
    assert_eq!(store.summary(Some(day8)).unwrap().active_count, 3);
    assert_eq!(store.summary(Some(day8)).unwrap().expired_reminder_count, 2);

    // Unconfirmed batch purge is rejected.
    assert_eq!(
        mgr.purge_expired_confirmed(
            &mut store,
            &ManualPurgeConfirmation::unconfirmed(),
            &QuarantinePurgeOptions {
                now_ms: Some(day8),
                ..Default::default()
            },
        )
        .unwrap_err()
        .code(),
        "purge_confirmation_required"
    );

    // Explicitly confirmed batch purge deletes ONLY the 2 expired items; r3 remains intact!
    let batch = mgr
        .purge_expired_confirmed(
            &mut store,
            &ManualPurgeConfirmation::confirmed("ui_expired_banner_confirm"),
            &QuarantinePurgeOptions {
                now_ms: Some(day8),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(batch.purged.len(), 2);
    assert!(batch.failed.is_empty());
    assert_eq!(batch.total_source_volume_reclaimed_bytes, 3500);
    assert!(!Path::new(&r1.item.staged_path).exists());
    assert!(!Path::new(&r2.item.staged_path).exists());
    assert!(Path::new(&r3.item.staged_path).exists());

    let active_left = store
        .list(&QuarantineFilter {
            status: Some(QuarantineItemStatus::Active),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(active_left.len(), 1);
    assert_eq!(active_left[0].id, r3.item.id);
}

#[cfg(windows)]
#[test]
fn quarantine_enforces_guardrails_restart_manager_locks_and_reparse_safety() {
    let sandbox = TempSandbox::in_temp("guard-and-locks");
    let db_path = sandbox.path().join("diskpulse.db");
    let q_root = sandbox.path().join("qroot");

    let locked_file = sandbox.path().join("in_use.db");
    {
        let mut f = fs::File::create(&locked_file).unwrap();
        f.write_all(b"active handle lock test").unwrap();
        f.flush().unwrap();
    }

    let real_target = sandbox.path().join("real_target");
    let dir_with_junction = sandbox.path().join("dir_with_nested_junction");
    let direct_junction = sandbox.path().join("direct_junction");
    let nested_junction = dir_with_junction.join("inner_link");
    fs::create_dir_all(&real_target).unwrap();
    fs::create_dir_all(&dir_with_junction).unwrap();
    fs::write(real_target.join("keep.txt"), b"must stay safe").unwrap();

    for (link, target) in [
        (&direct_junction, &real_target),
        (&nested_junction, &real_target),
    ] {
        core_actions::create_junction(link, target).expect("create local junction");
    }

    let src_drive = drive_letter_upper(sandbox.path()).unwrap();
    let guard = PathGuard::from_current_process();
    let rm = WindowsRestartManager::new();
    let probe = MockVolumeProbe::single_drive(&src_drive, 100_000_000_000);
    let cfg = QuarantineConfig {
        same_drive_root_override: Some(q_root.clone()),
        ..QuarantineConfig::default()
    };
    let mgr = QuarantineManager::new(&guard, &rm, &probe, cfg);
    let mut store = QuarantineStore::open(&db_path).unwrap();

    // 1. Protected OS path is blocked and audited as `guard_blocked`.
    let sys_err = mgr
        .quarantine(
            &mut store,
            Path::new(r"C:\Windows\System32"),
            &QuarantineMoveOptions::default(),
        )
        .unwrap_err();
    assert_eq!(sys_err.code(), "blacklist_blocked");

    // 2. Actively locked file is blocked by real Windows Restart Manager and audited as `lock_check_blocked`.
    let _open_handle = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&locked_file)
        .unwrap();
    let lock_err = mgr
        .quarantine(&mut store, &locked_file, &QuarantineMoveOptions::default())
        .unwrap_err();
    assert_eq!(lock_err.code(), "locked_by_processes");
    assert!(locked_file.exists());
    drop(_open_handle);

    // 3. Direct Junction and directory containing a nested Junction are rejected safely.
    let direct_j_err = mgr
        .quarantine(
            &mut store,
            &direct_junction,
            &QuarantineMoveOptions::default(),
        )
        .unwrap_err();
    assert_eq!(direct_j_err.code(), "unsupported_quarantine_target");

    let nested_j_err = mgr
        .quarantine(
            &mut store,
            &dir_with_junction,
            &QuarantineMoveOptions::default(),
        )
        .unwrap_err();
    assert_eq!(nested_j_err.code(), "unsupported_quarantine_target");
    assert!(real_target.join("keep.txt").exists());

    // 4. Attempting to quarantine the quarantine root itself is rejected.
    fs::create_dir_all(&q_root).unwrap();
    let self_err = mgr
        .quarantine(&mut store, &q_root, &QuarantineMoveOptions::default())
        .unwrap_err();
    assert_eq!(self_err.code(), "unsupported_quarantine_target");

    // Verify both guard_blocked and lock_check_blocked were recorded in immutable audit_logs.
    let audit = AuditLogStore::open(&db_path).unwrap();
    let logs = audit.list(&AuditLogFilter::default()).unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action_type == AuditActionType::GuardBlocked && !l.success));
    assert!(logs
        .iter()
        .any(|l| l.action_type == AuditActionType::LockCheckBlocked && !l.success));
}

#[test]
fn quarantine_store_persists_exact_schema_filters_and_handles_missing_staged_on_purge() {
    let sandbox = TempSandbox::in_temp("schema-and-missing");
    let db_path = sandbox.path().join("diskpulse.db");
    let q_root = sandbox.path().join("qroot");
    let file_a = sandbox.path().join("artifact.bin");
    fs::write(&file_a, vec![b'Z'; 2048]).unwrap();

    let src_drive = drive_letter_upper(&file_a).unwrap();
    let guard = PathGuard::from_current_process();
    let locks = MockLockInspector::unlocked();
    let probe = MockVolumeProbe::single_drive(&src_drive, 100_000_000_000);
    let cfg = QuarantineConfig {
        same_drive_root_override: Some(q_root),
        ..QuarantineConfig::default()
    };
    let mgr = QuarantineManager::new(&guard, &locks, &probe, cfg);

    let item_id = {
        let mut store = QuarantineStore::open(&db_path).unwrap();

        // Confirm exact V1 column names exist in `quarantine_items`.
        let cols: Vec<String> = {
            let mut stmt = store
                .connection()
                .prepare("PRAGMA table_info(quarantine_items)")
                .unwrap();
            stmt.query_map([], |row| row.get::<_, String>(1))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        assert_eq!(
            cols,
            vec![
                "id",
                "orig_path",
                "staged_path",
                "location_mode",
                "size_bytes",
                "moved_at",
                "expire_at",
                "status",
            ]
        );

        let rep = mgr
            .quarantine(&mut store, &file_a, &QuarantineMoveOptions::default())
            .unwrap();

        // Simulate user manually deleting staged file outside DiskPulse.
        fs::remove_file(&rep.item.staged_path).unwrap();
        rep.item.id
    };

    // Reopen DB from disk and verify filtering + graceful manual purge of already-missing payload.
    let mut reopened = QuarantineStore::open(&db_path).unwrap();
    let filtered = reopened
        .list(&QuarantineFilter {
            status: Some(QuarantineItemStatus::Active),
            location_mode: Some(QuarantineLocationMode::SameDrive),
            orig_volume: Some(src_drive.to_ascii_lowercase()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].id, item_id);

    let purge_missing = mgr
        .purge_item(
            &mut reopened,
            &item_id,
            &ManualPurgeConfirmation::confirmed("user_cleanup"),
            &QuarantinePurgeOptions::default(),
        )
        .unwrap();
    assert!(purge_missing.already_missing_on_disk);
    assert_eq!(purge_missing.source_volume_reclaimed_bytes, 0);
    assert_eq!(purge_missing.quarantine_volume_freed_bytes, 0);
    assert_eq!(purge_missing.item.status, QuarantineItemStatus::Purged);
}

#[cfg(windows)]
#[test]
fn real_cross_drive_quarantine_reclaims_immediately_restores_and_avoids_audit_double_count() {
    // Verify WindowsVolumeProbe enumerates real fixed volumes cleanly.
    let win_probe = WindowsVolumeProbe::new();
    let fixed = win_probe.list_fixed_volumes().unwrap();
    assert!(
        !fixed.is_empty(),
        "expected at least one fixed volume on Windows"
    );
    let temp_avail = win_probe.available_space(&std::env::temp_dir()).unwrap();
    assert!(temp_avail > 0);

    // Check if we have two distinct writable volumes (e.g. %TEMP% on C: and CARGO_TARGET_TMPDIR on D:).
    let temp_base = std::env::temp_dir();
    let alt_base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(|ws| ws.join("target").join("tmp"))
        .unwrap_or_else(|| temp_base.clone());

    let Some(temp_drive) = drive_letter_upper(&temp_base) else {
        return;
    };
    let Some(alt_drive) = drive_letter_upper(&alt_base) else {
        return;
    };
    if temp_drive.eq_ignore_ascii_case(&alt_drive) {
        // Single-volume test machine: still verify ForceCrossDrive space-check rejection via MockVolumeProbe.
        let guard = PathGuard::from_current_process();
        let locks = MockLockInspector::unlocked();
        let low_probe = MockVolumeProbe::new(vec![
            VolumeCandidate::fixed(&temp_drive, 100_000_000_000),
            VolumeCandidate::fixed("Z:", 100),
        ]);
        let mgr = QuarantineManager::new(
            &guard,
            &locks,
            &low_probe,
            QuarantineConfig {
                mode_policy: QuarantineModePolicy::ForceCrossDrive,
                ..QuarantineConfig::default()
            },
        );
        let err = mgr
            .resolve_destination(&format!(r"{temp_drive}\temp\big"), 10_000)
            .unwrap_err();
        assert_eq!(err.code(), "insufficient_space");
        return;
    }

    // Real cross-drive end-to-end test (`temp_drive` -> `alt_drive`) with full RAII cleanup on both!
    fs::create_dir_all(&alt_base).unwrap();
    let src_sandbox = TempSandbox::under(&temp_base, "xdrive-src");
    let dst_sandbox = TempSandbox::under(&alt_base, "xdrive-dst");
    let db_path = dst_sandbox.path().join("diskpulse.db");
    let cross_q_root = dst_sandbox.path().join(".DiskPulseQuarantine");

    let payload_dir = src_sandbox.path().join("model_cache");
    let sub_dir = payload_dir.join("shards");
    fs::create_dir_all(&sub_dir).unwrap();
    let f1 = payload_dir.join("config.json");
    let f2 = sub_dir.join("weights.bin");
    fs::write(&f1, b"{\"model\":\"tiny\"}").unwrap();
    let binary_data: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
    fs::write(&f2, &binary_data).unwrap();
    let expected_size = 16u64 + 8192u64;

    let guard = PathGuard::from_current_process();
    let locks = MockLockInspector::unlocked();
    let cfg = QuarantineConfig {
        cross_drive_root_override: Some(cross_q_root.clone()),
        mode_policy: QuarantineModePolicy::ForceCrossDrive,
        ..QuarantineConfig::default()
    };
    let mgr = QuarantineManager::new(&guard, &locks, &win_probe, cfg);
    let mut store = QuarantineStore::open(&db_path).unwrap();

    // 1. Cross-drive quarantine IMMEDIATELY reclaims source volume space.
    let t0 = 1_700_100_000_000i64;
    let move1 = mgr
        .quarantine(
            &mut store,
            &payload_dir,
            &QuarantineMoveOptions {
                now_ms: Some(t0),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(move1.item.location_mode, QuarantineLocationMode::CrossDrive);
    assert_eq!(move1.destination.source_volume, temp_drive);
    assert_eq!(move1.destination.destination_volume, alt_drive);
    assert_eq!(move1.immediate_reclaim_bytes, expected_size);
    assert_eq!(move1.staged_pending_bytes, 0);
    assert!(
        !payload_dir.exists(),
        "source must be deleted after verified cross-drive copy"
    );
    assert!(Path::new(&move1.item.staged_path).exists());

    let sum1 = store.summary(Some(t0 + 1000)).unwrap();
    assert_eq!(sum1.cross_drive_active_count, 1);
    assert_eq!(sum1.cross_drive_reclaimed_bytes, expected_size);
    assert_eq!(sum1.same_drive_staged_bytes, 0);

    // 2. Cross-drive restore brings every byte back identically to the original volume.
    let rest1 = mgr
        .restore(
            &mut store,
            &move1.item.id,
            &QuarantineRestoreOptions {
                now_ms: Some(t0 + 2000),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(rest1.item.status, QuarantineItemStatus::Restored);
    assert_eq!(fs::read(&f1).unwrap(), b"{\"model\":\"tiny\"}");
    assert_eq!(fs::read(&f2).unwrap(), binary_data);
    assert!(!Path::new(&move1.item.staged_path).exists());

    // 3. Move cross-drive again, then manually purge -> quarantine drive freed, audit NOT double-counted!
    let move2 = mgr
        .quarantine(
            &mut store,
            &payload_dir,
            &QuarantineMoveOptions {
                now_ms: Some(t0 + 3000),
                ..Default::default()
            },
        )
        .unwrap();
    let purge2 = mgr
        .purge_item(
            &mut store,
            &move2.item.id,
            &ManualPurgeConfirmation::confirmed("user_confirmed_cross_purge"),
            &QuarantinePurgeOptions {
                now_ms: Some(t0 + 4000),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(purge2.source_volume_reclaimed_bytes, 0);
    assert_eq!(purge2.quarantine_volume_freed_bytes, expected_size);
    assert!(!Path::new(&move2.item.staged_path).exists());

    // Audit log reclaimed total = move1 (expected_size) + move2 (expected_size) + purge2 (0) = 2 * expected_size.
    let audit = AuditLogStore::open(&db_path).unwrap();
    let audit_sum = audit.summary().unwrap();
    assert_eq!(audit_sum.total_reclaimed_bytes, expected_size * 2);
}

#[test]
fn children_only_quarantine_preserves_temp_root_skips_locked_and_restores_cleanly() {
    use core_actions::{
        ActionError, LockCheckOptions, LockCheckReport, LockInspector, LockingProcess,
    };

    struct SelectiveLockInspector {
        locked_name: String,
    }
    impl LockInspector for SelectiveLockInspector {
        fn inspect_path(
            &self,
            path: &Path,
            options: &LockCheckOptions,
        ) -> Result<LockCheckReport, ActionError> {
            self.inspect_files(path, &[path.to_path_buf()], options)
        }

        fn inspect_files(
            &self,
            target_path: &Path,
            files: &[PathBuf],
            _options: &LockCheckOptions,
        ) -> Result<LockCheckReport, ActionError> {
            let is_locked = target_path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(&self.locked_name))
                || files.iter().any(|f| {
                    f.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.eq_ignore_ascii_case(&self.locked_name))
                });
            if is_locked {
                Ok(LockCheckReport {
                    target_path: target_path.to_path_buf(),
                    scanned_file_count: files.len(),
                    truncated: false,
                    processes: vec![LockingProcess {
                        pid: 4242,
                        process_start_time_100ns: 0,
                        app_name: "active-installer.exe".to_string(),
                        service_short_name: None,
                        executable_path: None,
                        app_type: core_actions::LockingAppType::MainWindow,
                        session_id: 1,
                        restartable: true,
                    }],
                    reboot_reasons: 0,
                })
            } else {
                Ok(LockCheckReport {
                    target_path: target_path.to_path_buf(),
                    scanned_file_count: files.len(),
                    truncated: false,
                    processes: Vec::new(),
                    reboot_reasons: 0,
                })
            }
        }
    }

    let sandbox = TempSandbox::in_temp("children_only_temp");
    let temp_root = sandbox.path().join("Temp");
    let old_file = temp_root.join("stale.tmp");
    let old_dir = temp_root.join("extract_old");
    let old_nested = old_dir.join("payload.bin");
    let active_locked = temp_root.join("active.lock");

    fs::create_dir_all(&old_dir).unwrap();
    fs::write(&old_file, vec![0x11; 2048]).unwrap();
    fs::write(&old_nested, vec![0x22; 4096]).unwrap();
    fs::write(&active_locked, vec![0x33; 1024]).unwrap();

    let guard = PathGuard::from_user_profile(r"C:\Users\Alice");
    let inspector = SelectiveLockInspector {
        locked_name: "active.lock".to_string(),
    };
    let drive = sandbox
        .path()
        .to_string_lossy()
        .chars()
        .take(2)
        .collect::<String>()
        .to_ascii_uppercase();
    let probe = MockVolumeProbe::single_drive(&drive, 100 * 1024 * 1024);
    let q_root = sandbox.path().join("quarantine");
    let cfg = QuarantineConfig {
        same_drive_root_override: Some(q_root),
        mode_policy: QuarantineModePolicy::ForceSameDrive,
        ..Default::default()
    };
    let mgr = QuarantineManager::new(&guard, &inspector, &probe, cfg);
    let mut store = QuarantineStore::open(sandbox.path().join("diskpulse.db")).unwrap();

    let opts = QuarantineMoveOptions {
        now_ms: Some(1_700_000_000_000),
        children_only: true,
        ..Default::default()
    };

    let plan = mgr.plan_quarantine(&temp_root, &opts).unwrap();
    assert!(plan.children_only);
    assert_eq!(plan.skipped_children_count, 1);
    assert_eq!(plan.file_count, 2);
    assert!(!plan.warnings.is_empty());

    let rep = mgr.quarantine(&mut store, &temp_root, &opts).unwrap();
    assert!(rep.children_only);
    assert_eq!(rep.skipped_children_count, 1);
    assert!(temp_root.is_dir(), "root Temp dir MUST remain intact");
    assert!(
        active_locked.is_file(),
        "locked active file MUST be skipped"
    );
    assert!(
        !old_file.exists(),
        "unlocked child file should be quarantined"
    );
    assert!(
        !old_dir.exists(),
        "unlocked child dir should be quarantined"
    );

    // Restoring back into existing `temp_root` must succeed and bring back quarantined children.
    let restored = mgr
        .restore(
            &mut store,
            &rep.item.id,
            &QuarantineRestoreOptions {
                now_ms: Some(1_700_000_005_000),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(restored.item.status, QuarantineItemStatus::Restored);
    assert!(temp_root.is_dir());
    assert!(active_locked.is_file());
    assert_eq!(fs::read(&old_file).unwrap(), vec![0x11; 2048]);
    assert_eq!(fs::read(&old_nested).unwrap(), vec![0x22; 4096]);
}

#[test]
fn rev_r1_025_quarantine_manager_blocks_windows_installer_and_non_cache_subdirs() {
    use core_actions::ActionError;

    let sandbox = TempSandbox::in_temp("rev-r1-025-qm");
    let guard = PathGuard::from_current_process();
    let locks = MockLockInspector::unlocked();
    let drive = drive_letter_upper(sandbox.path()).unwrap();
    let probe = MockVolumeProbe::single_drive(&drive, 100 * 1024 * 1024);
    let mgr = QuarantineManager::new(
        &guard,
        &locks,
        &probe,
        QuarantineConfig {
            same_drive_root_override: Some(sandbox.path().join("q")),
            mode_policy: QuarantineModePolicy::ForceSameDrive,
            ..Default::default()
        },
    );
    let mut store = QuarantineStore::open(sandbox.path().join("diskpulse.db")).unwrap();

    // Real protected Windows subtrees outside the 7 narrow cache paths MUST be blocked before touching disk.
    for blocked in [
        Path::new(r"C:\Windows\Installer"),
        Path::new(r"C:\Windows\Microsoft.NET"),
        Path::new(r"C:\Windows\SoftwareDistribution\DataStore"),
        Path::new(r"C:\Windows\explorer.exe"),
    ] {
        assert!(
            matches!(
                mgr.plan_quarantine(blocked, &QuarantineMoveOptions::default()),
                Err(ActionError::BlacklistBlocked { .. })
            ),
            "plan_quarantine must block {}",
            blocked.display()
        );
        assert!(
            matches!(
                mgr.quarantine(&mut store, blocked, &QuarantineMoveOptions::default()),
                Err(ActionError::BlacklistBlocked { .. })
            ),
            "quarantine must block {}",
            blocked.display()
        );
    }
}

#[test]
fn rev_r1_028_purge_retry_after_failed_delete_cleans_purging_sibling_honestly() {
    use core_actions::{ActionError, LockingAppType, LockingProcess};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct ToggleLockInspector {
        locked: AtomicBool,
    }
    impl core_actions::LockInspector for ToggleLockInspector {
        fn inspect_path(
            &self,
            path: &Path,
            _options: &core_actions::LockCheckOptions,
        ) -> Result<core_actions::LockCheckReport, ActionError> {
            let processes = if self.locked.load(Ordering::SeqCst) {
                vec![LockingProcess {
                    pid: 8888,
                    process_start_time_100ns: 1,
                    app_name: "av.exe".to_string(),
                    service_short_name: None,
                    app_type: LockingAppType::Service,
                    session_id: 0,
                    restartable: false,
                    executable_path: None,
                }]
            } else {
                Vec::new()
            };
            Ok(core_actions::LockCheckReport {
                target_path: path.to_path_buf(),
                scanned_file_count: 1,
                truncated: false,
                processes,
                reboot_reasons: 0,
            })
        }
        fn inspect_files(
            &self,
            target_path: &Path,
            files: &[PathBuf],
            options: &core_actions::LockCheckOptions,
        ) -> Result<core_actions::LockCheckReport, ActionError> {
            let mut rep = self.inspect_path(target_path, options)?;
            rep.scanned_file_count = files.len();
            Ok(rep)
        }
    }

    let sandbox = TempSandbox::in_temp("rev-r1-028-purge-retry");
    let src_dir = sandbox.path().join("big_cache");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("blob.bin"), vec![0xAB; 16 * 1024]).unwrap();

    let guard = PathGuard::from_current_process();
    let locks = ToggleLockInspector {
        locked: AtomicBool::new(false),
    };
    let drive = drive_letter_upper(sandbox.path()).unwrap();
    let probe = MockVolumeProbe::single_drive(&drive, 100 * 1024 * 1024);
    let mgr = QuarantineManager::new(
        &guard,
        &locks,
        &probe,
        QuarantineConfig {
            same_drive_root_override: Some(sandbox.path().join("q")),
            mode_policy: QuarantineModePolicy::ForceSameDrive,
            ..Default::default()
        },
    );
    let mut store = QuarantineStore::open(sandbox.path().join("diskpulse.db")).unwrap();

    let moved = mgr
        .quarantine(&mut store, &src_dir, &QuarantineMoveOptions::default())
        .unwrap();
    let staged = PathBuf::from(&moved.item.staged_path);
    let sibling = staged.parent().unwrap().join(format!(
        "{}.diskpulse_purging_{}",
        staged.file_name().unwrap().to_str().unwrap(),
        moved.item.id
    ));

    // Simulate a previous interrupted purge where `staged_path` was already renamed to
    // `*.diskpulse_purging_<id>`, then recursive delete failed and DB remained `Active`.
    fs::rename(&staged, &sibling).unwrap();
    assert!(!staged.exists() && sibling.is_dir());

    // Retry while sibling is locked -> MUST fail with `locked_by_processes` (NOT claim missing!).
    locks.locked.store(true, Ordering::SeqCst);
    let err = mgr
        .purge_item(
            &mut store,
            &moved.item.id,
            &ManualPurgeConfirmation::confirmed("user"),
            &QuarantinePurgeOptions::default(),
        )
        .unwrap_err();
    assert_eq!(err.code(), "locked_by_processes");
    assert!(
        sibling.is_dir(),
        "locked sibling must remain until unlocked"
    );
    assert_eq!(
        store.get(&moved.item.id).unwrap().unwrap().status,
        QuarantineItemStatus::Active
    );

    // Retry after unlock -> MUST delete `sibling`, report honest reclaimed bytes, and commit `Purged`.
    locks.locked.store(false, Ordering::SeqCst);
    let purged = mgr
        .purge_item(
            &mut store,
            &moved.item.id,
            &ManualPurgeConfirmation::confirmed("user"),
            &QuarantinePurgeOptions::default(),
        )
        .unwrap();
    assert!(
        !purged.already_missing_on_disk,
        "leftover purging sibling was present and deleted; must not report already_missing_on_disk"
    );
    assert_eq!(purged.source_volume_reclaimed_bytes, moved.item.size_bytes);
    assert_eq!(purged.item.status, QuarantineItemStatus::Purged);
    assert!(
        !sibling.exists(),
        "leftover purging sibling must be completely removed"
    );
}

#[test]
fn rev_r1_032_children_only_batches_restart_manager_sessions_and_bisects_locks() {
    use core_actions::{ActionError, LockingAppType, LockingProcess};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingLockInspector {
        inspect_files_calls: AtomicUsize,
        locked_substr: Option<String>,
    }
    impl core_actions::LockInspector for CountingLockInspector {
        fn inspect_path(
            &self,
            path: &Path,
            options: &core_actions::LockCheckOptions,
        ) -> Result<core_actions::LockCheckReport, ActionError> {
            let (files, truncated) = core_actions::collect_files_for_lock_check(path, options)?;
            let mut rep = self.inspect_files(path, &files, options)?;
            rep.truncated = truncated;
            Ok(rep)
        }
        fn inspect_files(
            &self,
            target_path: &Path,
            files: &[PathBuf],
            _options: &core_actions::LockCheckOptions,
        ) -> Result<core_actions::LockCheckReport, ActionError> {
            self.inspect_files_calls.fetch_add(1, Ordering::SeqCst);
            let is_locked = self.locked_substr.as_deref().is_some_and(|needle| {
                files
                    .iter()
                    .any(|f| f.to_string_lossy().to_ascii_lowercase().contains(needle))
            });
            let processes = if is_locked {
                vec![LockingProcess {
                    pid: 7777,
                    process_start_time_100ns: 1,
                    app_name: "holder.exe".to_string(),
                    service_short_name: None,
                    app_type: LockingAppType::Console,
                    session_id: 1,
                    restartable: true,
                    executable_path: None,
                }]
            } else {
                Vec::new()
            };
            Ok(core_actions::LockCheckReport {
                target_path: target_path.to_path_buf(),
                scanned_file_count: files.len(),
                truncated: false,
                processes,
                reboot_reasons: 0,
            })
        }
    }

    let sandbox = TempSandbox::in_temp("rev-r1-032-batch-rm");
    let temp_root = sandbox.path().join("Temp");
    fs::create_dir_all(&temp_root).unwrap();
    for i in 0..32 {
        fs::write(temp_root.join(format!("item_{i:02}.tmp")), vec![0x33; 512]).unwrap();
    }

    let guard = PathGuard::from_current_process();
    let drive = drive_letter_upper(sandbox.path()).unwrap();
    let probe = MockVolumeProbe::single_drive(&drive, 100 * 1024 * 1024);
    let cfg = QuarantineConfig {
        same_drive_root_override: Some(sandbox.path().join("q")),
        mode_policy: QuarantineModePolicy::ForceSameDrive,
        ..Default::default()
    };
    let opts = QuarantineMoveOptions {
        children_only: true,
        ..Default::default()
    };

    // Fast path: 32 unlocked children -> EXACTLY 1 batched RM session!
    let inspector_fast = CountingLockInspector {
        inspect_files_calls: AtomicUsize::new(0),
        locked_substr: None,
    };
    let mgr_fast = QuarantineManager::new(&guard, &inspector_fast, &probe, cfg.clone());
    let plan_fast = mgr_fast.plan_quarantine(&temp_root, &opts).unwrap();
    assert_eq!(plan_fast.file_count, 32);
    assert_eq!(plan_fast.skipped_children_count, 0);
    assert_eq!(
        inspector_fast.inspect_files_calls.load(Ordering::SeqCst),
        1,
        "unlocked children_only scan must open exactly 1 batched RM session, not N"
    );

    // Slow path: 1 locked child among 32 -> O(log N) bisection (<= 15 calls, far below 32) and skips only that 1 child!
    let inspector_locked = CountingLockInspector {
        inspect_files_calls: AtomicUsize::new(0),
        locked_substr: Some("item_17.tmp".to_string()),
    };
    let mgr_locked = QuarantineManager::new(&guard, &inspector_locked, &probe, cfg);
    let plan_locked = mgr_locked.plan_quarantine(&temp_root, &opts).unwrap();
    assert_eq!(plan_locked.file_count, 31);
    assert_eq!(plan_locked.skipped_children_count, 1);
    let calls = inspector_locked.inspect_files_calls.load(Ordering::SeqCst);
    assert!(
        calls <= 15,
        "expected O(log N) bisection sessions (<= 15 for N=32, K=1), observed {calls}"
    );
}

#[test]
fn privileged_quarantine_op_lifecycle_and_staged_path_boundary_enforcement() {
    use core_actions::{
        path_requires_elevation_for_mutation, validate_staged_path_is_quarantine_payload,
        PrivilegedQuarantineOp, PrivilegedQuarantineResponse, QuarantineItem, QuarantineItemStatus,
        QuarantineLocationMode,
    };
    use core_protocol::UserContext;

    let user_ctx = UserContext {
        user_sid: "S-1-5-21-1000-2000-3000-1001".to_string(),
        user_profile: r"C:\Users\DevAlice".to_string(),
        local_app_data: r"C:\Users\DevAlice\AppData\Local".to_string(),
        username: Some("DevAlice".to_string()),
        user_env_overrides: Default::default(),
    };

    // Proactive elevation detection catches all Windows ACL-protected system caches,
    // while leaving user-profile caches as normal-privilege.
    assert!(path_requires_elevation_for_mutation(
        Path::new(
            r"C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache"
        ),
        &user_ctx
    ));
    assert!(path_requires_elevation_for_mutation(
        Path::new(r"C:\Windows\Temp"),
        &user_ctx
    ));
    assert!(path_requires_elevation_for_mutation(
        Path::new(r"C:\Windows\Logs\CBS"),
        &user_ctx
    ));
    assert!(path_requires_elevation_for_mutation(
        Path::new(r"C:\Windows\Minidump"),
        &user_ctx
    ));
    assert!(!path_requires_elevation_for_mutation(
        Path::new(r"C:\Users\DevAlice\AppData\Local\Temp"),
        &user_ctx
    ));

    let sandbox = TempSandbox::in_temp("privileged-quarantine");
    let db_path = sandbox.path().join("diskpulse.db");
    let q_root = sandbox.path().join("qroot");
    let cache_dir = sandbox.path().join("do_cache_sim");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::write(cache_dir.join("chunk.bin"), vec![0x5Au8; 8192]).unwrap();

    let drive = drive_letter_upper(sandbox.path()).unwrap();
    let guard = PathGuard::from_current_process();
    let locks = MockLockInspector::unlocked();
    let probe = MockVolumeProbe::single_drive(&drive, 100 * 1024 * 1024);
    let cfg = QuarantineConfig {
        same_drive_root_override: Some(q_root.clone()),
        mode_policy: QuarantineModePolicy::ForceSameDrive,
        ..Default::default()
    };
    let mgr = QuarantineManager::new(&guard, &locks, &probe, cfg.clone());
    let mut store = QuarantineStore::open(&db_path).unwrap();

    // 1. Plan -> Execute (children_only) via PrivilegedQuarantineOp -> record in UI SQLite
    let plan_resp = mgr.execute_privileged_op(&PrivilegedQuarantineOp::PlanQuarantine {
        source_path: cache_dir.clone(),
        children_only: true,
        mode_policy: QuarantineModePolicy::ForceSameDrive,
    });
    match plan_resp {
        PrivilegedQuarantineResponse::PlanQuarantine(p) => {
            assert!(p.children_only);
            assert_eq!(p.file_count, 1);
        }
        other => panic!("expected PlanQuarantine, got {other:?}"),
    }

    let exec_resp = mgr.execute_privileged_op(&PrivilegedQuarantineOp::ExecuteQuarantine {
        source_path: cache_dir.clone(),
        children_only: true,
        mode_policy: QuarantineModePolicy::ForceSameDrive,
        moved_at_ms: 1_750_000_000_000,
        lock_check_mode: LockCheckMode::StrictPreflight,
    });
    let outcome = match exec_resp {
        PrivilegedQuarantineResponse::ExecuteQuarantine(o) => o,
        other => panic!("expected ExecuteQuarantine, got {other:?}"),
    };
    assert!(cache_dir.is_dir(), "children_only must preserve root dir");
    assert!(!cache_dir.join("chunk.bin").exists());

    let move_report = store.record_quarantine_fs_outcome(&outcome).unwrap();
    assert_eq!(move_report.item.status, QuarantineItemStatus::Active);

    // 2. Restore via PrivilegedQuarantineOp -> record in UI SQLite
    let restore_resp = mgr.execute_privileged_op(&PrivilegedQuarantineOp::ExecuteRestore {
        item: move_report.item.clone(),
    });
    assert!(matches!(
        restore_resp,
        PrivilegedQuarantineResponse::ExecuteRestore(_)
    ));
    assert!(cache_dir.join("chunk.bin").is_file());
    let restore_report = store
        .record_restore_fs_outcome(&move_report.item, 1_750_000_010_000)
        .unwrap();
    assert_eq!(restore_report.item.status, QuarantineItemStatus::Restored);

    // 3. Security boundary: forged staged_path outside quarantine root MUST be rejected!
    let forged = QuarantineItem {
        id: "qrn-1750000000000-1-99".to_string(),
        orig_path: r"C:\Users\DevAlice\Documents\secret.txt".to_string(),
        staged_path: r"C:\Users\DevAlice\Documents\qrn-1750000000000-1-99\secret.txt".to_string(),
        location_mode: QuarantineLocationMode::SameDrive,
        size_bytes: 128,
        moved_at: 1_750_000_000_000,
        expire_at: 1_750_604_800_000,
        status: QuarantineItemStatus::Active,
    };
    assert!(validate_staged_path_is_quarantine_payload(&forged, &cfg).is_err());
    let forged_purge = mgr.execute_privileged_op(&PrivilegedQuarantineOp::ExecutePurge {
        item: forged,
        confirmed: true,
        confirmed_by: Some("attacker".to_string()),
    });
    assert!(matches!(
        forged_purge,
        PrivilegedQuarantineResponse::ActionBlocked { .. }
    ));
}

#[test]
fn children_only_plan_propagates_deduped_locking_processes() {
    use core_actions::{LockingAppType, LockingProcess};

    let sandbox = TempSandbox::in_temp("children-only-locks");
    let q_root = sandbox.path().join("qroot");
    let cache_dir = sandbox.path().join("do_cache_locked");
    fs::create_dir_all(cache_dir.join("guid-a")).unwrap();
    fs::create_dir_all(cache_dir.join("guid-b")).unwrap();
    fs::write(cache_dir.join("guid-a").join("a.bin"), vec![1u8; 2048]).unwrap();
    fs::write(cache_dir.join("guid-b").join("b.bin"), vec![2u8; 2048]).unwrap();

    let drive = drive_letter_upper(sandbox.path()).unwrap();
    let guard = PathGuard::from_current_process();
    let dosvc = LockingProcess {
        pid: 27280,
        process_start_time_100ns: 12345,
        app_name: "Delivery Optimization".to_string(),
        service_short_name: Some("DoSvc".to_string()),
        app_type: LockingAppType::Service,
        session_id: 0,
        restartable: true,
        executable_path: Some(r"C:\Windows\System32\svchost.exe".to_string()),
    };
    let locks = MockLockInspector::locked_with(vec![dosvc.clone(), dosvc]);
    let probe = MockVolumeProbe::single_drive(&drive, 100 * 1024 * 1024);
    let cfg = QuarantineConfig {
        same_drive_root_override: Some(q_root),
        mode_policy: QuarantineModePolicy::ForceSameDrive,
        ..Default::default()
    };
    let mgr = QuarantineManager::new(&guard, &locks, &probe, cfg);

    let opts = QuarantineMoveOptions {
        children_only: true,
        ..Default::default()
    };
    let q_plan = mgr.plan_quarantine(&cache_dir, &opts).unwrap();
    assert_eq!(q_plan.file_count, 0);
    assert_eq!(q_plan.dir_count, 0);
    assert_eq!(q_plan.skipped_children_count, 2);
    assert_eq!(q_plan.locking_processes.len(), 1);
    assert_eq!(
        q_plan.locking_processes[0].service_short_name.as_deref(),
        Some("DoSvc")
    );

    let d_plan = mgr.plan_direct_delete(&cache_dir, &opts).unwrap();
    assert_eq!(d_plan.file_count, 0);
    assert_eq!(d_plan.skipped_children_count, 2);
    assert_eq!(d_plan.locking_processes.len(), 1);
    assert_eq!(d_plan.locking_processes[0].pid, 27280);
}

#[test]
fn fast_try_and_lazy_diagnose_skips_upfront_rm_for_whole_dir_and_children_only() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingLockInspector {
        calls: AtomicUsize,
    }
    impl LockInspector for CountingLockInspector {
        fn inspect_path(
            &self,
            path: &Path,
            _options: &LockCheckOptions,
        ) -> Result<LockCheckReport, ActionError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(LockCheckReport {
                target_path: path.to_path_buf(),
                scanned_file_count: 1,
                truncated: false,
                processes: Vec::new(),
                reboot_reasons: 0,
            })
        }

        fn inspect_files(
            &self,
            target_path: &Path,
            files: &[PathBuf],
            _options: &LockCheckOptions,
        ) -> Result<LockCheckReport, ActionError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(LockCheckReport {
                target_path: target_path.to_path_buf(),
                scanned_file_count: files.len(),
                truncated: false,
                processes: Vec::new(),
                reboot_reasons: 0,
            })
        }
    }

    let sandbox = TempSandbox::in_temp("fast_try_lazy_rm");
    let whole_dir = sandbox.path().join("npm-cache");
    fs::create_dir_all(whole_dir.join("sub")).unwrap();
    fs::write(whole_dir.join("a.bin"), vec![1u8; 4096]).unwrap();
    fs::write(whole_dir.join("sub").join("b.bin"), vec![2u8; 8192]).unwrap();

    let temp_dir = sandbox.path().join("Temp");
    fs::create_dir_all(temp_dir.join("old_sub")).unwrap();
    fs::write(temp_dir.join("free.tmp"), vec![3u8; 2048]).unwrap();
    fs::write(temp_dir.join("old_sub").join("c.tmp"), vec![4u8; 1024]).unwrap();

    let drive = drive_letter_upper(sandbox.path()).unwrap();
    let q_root = sandbox.path().join("q_same");
    let guard = PathGuard::from_current_process();
    let counter = CountingLockInspector {
        calls: AtomicUsize::new(0),
    };
    let probe = MockVolumeProbe::single_drive(&drive, 100 * 1024 * 1024);
    let cfg = QuarantineConfig {
        same_drive_root_override: Some(q_root),
        mode_policy: QuarantineModePolicy::ForceSameDrive,
        ..Default::default()
    };
    let mgr = QuarantineManager::new(&guard, &counter, &probe, cfg);
    let mut store = QuarantineStore::open_in_memory().unwrap();

    // 1. Whole-dir direct delete with FastTryAndLazyDiagnose -> 0 RM calls, accurate byte count
    let fast_opts = QuarantineMoveOptions {
        children_only: false,
        lock_check_mode: LockCheckMode::FastTryAndLazyDiagnose,
        ..Default::default()
    };
    let rep = mgr
        .direct_delete(&mut store, &whole_dir, &fast_opts)
        .unwrap();
    assert!(!whole_dir.exists());
    assert_eq!(rep.file_count, 2);
    assert!(rep.reclaimed_bytes >= 12_288);
    assert_eq!(
        counter.calls.load(Ordering::SeqCst),
        0,
        "FastTryAndLazyDiagnose must NOT call Restart Manager on unlocked whole dir"
    );

    // 2. children_only direct delete with an actually open file handle on Windows -> skips locked
    // child cleanly, deletes unlocked children, preserves root dir, and performs 0 RM calls!
    let locked_file_path = temp_dir.join("active.lock");
    fs::write(&locked_file_path, b"in-use").unwrap();
    #[cfg(windows)]
    let _held_lock = {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&locked_file_path)
            .unwrap()
    };

    let fast_children_opts = QuarantineMoveOptions {
        children_only: true,
        lock_check_mode: LockCheckMode::FastTryAndLazyDiagnose,
        ..Default::default()
    };
    let c_rep = mgr
        .direct_delete(&mut store, &temp_dir, &fast_children_opts)
        .unwrap();
    assert!(temp_dir.is_dir(), "children_only must preserve root dir");
    assert!(!temp_dir.join("free.tmp").exists());
    assert!(!temp_dir.join("old_sub").exists());
    #[cfg(windows)]
    {
        assert!(
            locked_file_path.is_file(),
            "actively locked child file must be skipped cleanly"
        );
        assert!(c_rep.skipped_children_count >= 1);
    }
    assert!(c_rep.reclaimed_bytes >= 3072);
    assert_eq!(
        counter.calls.load(Ordering::SeqCst),
        0,
        "FastTryAndLazyDiagnose children_only must NOT run RM bisection when unlocked items exist"
    );
}

#[test]
fn list_quarantine_volume_snapshot_orders_preferred_d_then_largest() {
    let guard = PathGuard::from_user_profile(r"C:\Users\Alice");
    let locks = MockLockInspector::unlocked();
    let probe = MockVolumeProbe::new(vec![
        VolumeCandidate::fixed("C:", 50 * 1024 * 1024 * 1024),
        VolumeCandidate::fixed("E:", 800 * 1024 * 1024 * 1024),
        VolumeCandidate::fixed("D:", 200 * 1024 * 1024 * 1024),
    ]);
    let mgr = QuarantineManager::new(&guard, &locks, &probe, QuarantineConfig::default());
    let snap = mgr.list_quarantine_volume_snapshot("C:").unwrap();
    assert_eq!(snap.source_volume, "C:");
    assert_eq!(snap.same_drive_root, r"C:\ProgramData\DiskPulse\Quarantine");
    assert_eq!(
        snap.free_space_margin_percent,
        DEFAULT_FREE_SPACE_MARGIN_PERCENT
    );
    assert_eq!(snap.cross_drive_candidates.len(), 2);
    assert_eq!(snap.cross_drive_candidates[0].drive, "D:");
    assert_eq!(snap.cross_drive_candidates[1].drive, "E:");
}

#[cfg(windows)]
#[test]
fn p1_06_hardlink_dedup_and_partial_direct_delete_honesty() {
    use core_actions::AuditLogStore;

    let sandbox = TempSandbox::in_temp("p1-06-direct-delete");
    let db_path = sandbox.path().join("diskpulse.db");
    let guard = PathGuard::from_current_process();
    let locks = MockLockInspector::unlocked();
    let drive = drive_letter_upper(sandbox.path()).unwrap();
    let probe = MockVolumeProbe::single_drive(&drive, 100 * 1024 * 1024);
    let cfg = QuarantineConfig {
        same_drive_root_override: Some(sandbox.path().join("q")),
        mode_policy: QuarantineModePolicy::ForceSameDrive,
        ..Default::default()
    };
    let mgr = QuarantineManager::new(&guard, &locks, &probe, cfg);

    // 1. Hardlink accounting:
    //    - File with an external hardlink outside target dir -> 0 reclaimable physical bytes.
    //    - File with 2 internal hardlinks strictly inside target dir -> counted ONCE, not twice.
    let external_anchor = sandbox.path().join("external_store.bin");
    fs::write(&external_anchor, vec![0xAA; 16 * 1024]).unwrap();

    let hl_cache = sandbox.path().join("hl_cache");
    fs::create_dir_all(&hl_cache).unwrap();
    fs::hard_link(&external_anchor, hl_cache.join("linked_out.bin")).unwrap();

    let internal_a = hl_cache.join("internal_a.bin");
    let internal_b = hl_cache.join("internal_b.bin");
    fs::write(&internal_a, vec![0xBB; 8 * 1024]).unwrap();
    fs::hard_link(&internal_a, &internal_b).unwrap();

    let plan = mgr
        .plan_direct_delete(&hl_cache, &QuarantineMoveOptions::default())
        .unwrap();
    assert_eq!(plan.file_count, 3);
    assert_eq!(
        plan.size_bytes,
        8 * 1024,
        "external hardlink must credit 0 bytes and 2 internal hardlinks must credit 1x physical size"
    );

    // 2. Partial direct-delete honesty: partial deletion outcome MUST propagate partial_failure,
    //    remaining_files/bytes, leftover_path, and record `success = false` in immutable audit_logs
    //    while preserving the honest partial reclaimed_bytes figure.
    let mut store = QuarantineStore::open(&db_path).unwrap();
    let partial_outcome = core_actions::DirectDeleteFsOutcome {
        orig_path: r"C:\Users\Alice\AppData\Local\TempCache".to_string(),
        reclaimed_bytes: 12_288,
        file_count: 3,
        dir_count: 1,
        children_only: false,
        skipped_children_count: 0,
        warnings: vec!["残余文件被进程占用".to_string()],
        audit_detail: "partially deleted safe cache (1 remaining)".to_string(),
        partial_failure: true,
        remaining_files: 1,
        remaining_bytes: 4096,
        leftover_path: Some(
            r"C:\Users\Alice\AppData\Local\TempCache.diskpulse_deleting_1".to_string(),
        ),
    };
    let rep = store
        .record_direct_delete_fs_outcome(&partial_outcome, 1_750_000_000_000)
        .unwrap();
    assert!(rep.partial_failure);
    assert_eq!(rep.reclaimed_bytes, 12_288);
    assert_eq!(rep.remaining_files, 1);
    assert_eq!(rep.remaining_bytes, 4096);
    assert!(rep.leftover_path.is_some());

    let audit = AuditLogStore::open(&db_path).unwrap();
    let log = audit.get(rep.audit_log_id).unwrap().unwrap();
    assert!(
        !log.success,
        "partial direct delete audit log MUST record success=false"
    );
    assert_eq!(log.reclaimed, 12_288);
}
