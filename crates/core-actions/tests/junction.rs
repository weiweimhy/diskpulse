use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use core_actions::{
    compute_sha256_tree, compute_sha256_tree_following_root, create_junction, is_junction,
    junction_backup_path, junction_staging_path, read_junction_target, remove_junction,
    update_junction_state_on_conn, verify_junction_points_to, AuditActionType, AuditLogFilter,
    AuditLogStore, JunctionConfig, JunctionHookAction, JunctionHookPoint, JunctionLedgerFilter,
    JunctionManager, JunctionMigrateOptions, JunctionRecoveryOutcome, JunctionRestoreOptions,
    JunctionState, JunctionStore, MockLockInspector, MockVolumeProbe, PathGuard, RecoveryStrategy,
    VolumeProbe, WindowsRestartManager, WindowsVolumeProbe,
};

static J_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempSandbox {
    path: PathBuf,
}

impl TempSandbox {
    fn in_temp(prefix: &str) -> Self {
        Self::under(&std::env::temp_dir(), prefix)
    }

    fn under(base: &Path, prefix: &str) -> Self {
        let seq = J_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = base.join(format!("diskpulse-jtest-{prefix}-{pid}-{nanos}-{seq}"));
        let _ = remove_tree_junction_safe(&path);
        fs::create_dir_all(&path).expect("create junction sandbox dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempSandbox {
    fn drop(&mut self) {
        let _ = remove_tree_junction_safe(&self.path);
    }
}

#[allow(clippy::permissions_set_readonly_false)]
fn remove_tree_junction_safe(path: &Path) -> std::io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if core_actions::is_reparse_point(path).unwrap_or(false) {
        return if core_actions::is_junction(path).unwrap_or(false) || meta.is_dir() {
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
            remove_tree_junction_safe(&entry?.path())?;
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

fn populate_sample_tree(root: &Path, seed: u8) {
    fs::create_dir_all(root.join("empty_subdir")).unwrap();
    fs::create_dir_all(root.join("models").join("中文子目录")).unwrap();
    fs::write(root.join("manifest.json"), format!("{{\"seed\":{seed}}}")).unwrap();
    fs::write(
        root.join("models").join("weights.bin"),
        vec![seed.wrapping_add(0x2A); 8192],
    )
    .unwrap();
    let unicode_file = root.join("models").join("中文子目录").join("说明.txt");
    fs::write(&unicode_file, format!("DiskPulse 校验数据 seed={seed}")).unwrap();

    // Include a read-only file to verify copy/rollback/restore handle Windows read-only bits.
    let ro_file = root.join("models").join("readonly.cfg");
    fs::write(&ro_file, format!("readonly={seed}")).unwrap();
    let mut perms = fs::metadata(&ro_file).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_file, perms).unwrap();
}

#[test]
fn junction_ledger_schema_matches_v1_spec_and_supports_filters_and_summary() {
    let store = JunctionStore::open_in_memory().unwrap();
    let mut stmt = store
        .connection()
        .prepare("PRAGMA table_info(junction_ledger)")
        .unwrap();
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(
        cols,
        vec![
            "id",
            "source_path",
            "target_path",
            "size_bytes",
            "state",
            "sha256_root",
            "created_at",
            "updated_at",
        ]
    );

    // Insert entries across multiple states & verify UNIQUE(source_path), filter, and summary.
    let conn = store.connection();
    core_actions::insert_junction_entry_on_conn(
        conn,
        &core_actions::JunctionLedgerEntry {
            id: "jnc-1".to_string(),
            source_path: r"C:\Cache\A".to_string(),
            target_path: r"D:\Moved\A".to_string(),
            size_bytes: 1000,
            state: JunctionState::Active,
            sha256_root: Some("a".repeat(64)),
            created_at: 100,
            updated_at: 200,
        },
    )
    .unwrap();
    core_actions::insert_junction_entry_on_conn(
        conn,
        &core_actions::JunctionLedgerEntry {
            id: "jnc-2".to_string(),
            source_path: r"C:\Cache\B".to_string(),
            target_path: r"D:\Moved\B".to_string(),
            size_bytes: 2500,
            state: JunctionState::Verified,
            sha256_root: Some("b".repeat(64)),
            created_at: 150,
            updated_at: 250,
        },
    )
    .unwrap();
    core_actions::insert_junction_entry_on_conn(
        conn,
        &core_actions::JunctionLedgerEntry {
            id: "jnc-3".to_string(),
            source_path: r"E:\Data\C".to_string(),
            target_path: r"D:\Moved\C".to_string(),
            size_bytes: 500,
            state: JunctionState::Restored,
            sha256_root: None,
            created_at: 50,
            updated_at: 300,
        },
    )
    .unwrap();

    // Duplicate `source_path` must violate the SQLite UNIQUE constraint.
    let dup = core_actions::insert_junction_entry_on_conn(
        conn,
        &core_actions::JunctionLedgerEntry {
            id: "jnc-dup".to_string(),
            source_path: r"C:\Cache\A".to_string(),
            target_path: r"D:\Moved\A2".to_string(),
            size_bytes: 1,
            state: JunctionState::Preflight,
            sha256_root: None,
            created_at: 1,
            updated_at: 1,
        },
    );
    assert!(dup.is_err());

    let summary = store.summary().unwrap();
    assert_eq!(summary.active_count, 1);
    assert_eq!(summary.active_total_bytes, 1000);
    assert_eq!(summary.interrupted_count, 1);
    assert_eq!(summary.restored_count, 1);

    let interrupted = store.list_interrupted().unwrap();
    assert_eq!(interrupted.len(), 1);
    assert_eq!(interrupted[0].id, "jnc-2");

    let c_only = store
        .list(&JunctionLedgerFilter {
            source_volume: Some("c:".to_string()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(c_only.len(), 2);

    // Case-insensitive source lookup works cleanly.
    let found = store.get_by_source(r"c:\cache\a").unwrap().unwrap();
    assert_eq!(found.id, "jnc-1");
}

#[test]
fn native_fsctl_junction_create_read_verify_and_safe_remove() {
    let sandbox = TempSandbox::in_temp("native-fsctl");
    let target = sandbox.path().join("真实目标_模型");
    let link = sandbox.path().join("源目录链接");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("hello.txt"), b"from-target").unwrap();

    assert!(!is_junction(&target).unwrap());
    assert!(!is_junction(&link).unwrap());

    create_junction(&link, &target).unwrap();
    assert!(is_junction(&link).unwrap());
    verify_junction_points_to(&link, &target).unwrap();

    let resolved = read_junction_target(&link).unwrap();
    assert!(
        resolved
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with("真实目标_模型"),
        "unexpected resolved target: {}",
        resolved.display()
    );

    // Read & write through the Junction link.
    assert_eq!(fs::read(link.join("hello.txt")).unwrap(), b"from-target");
    fs::write(link.join("written_via_link.txt"), b"ok").unwrap();
    assert_eq!(
        fs::read(target.join("written_via_link.txt")).unwrap(),
        b"ok"
    );

    // `remove_junction` must refuse to remove a real directory!
    let refuse = remove_junction(&target).unwrap_err();
    assert_eq!(refuse.code(), "junction_reparse_failed");
    assert!(target.join("hello.txt").exists());

    // `remove_junction` on the Junction removes ONLY the link, leaving target untouched!
    remove_junction(&link).unwrap();
    assert!(!link.exists());
    assert!(target.join("hello.txt").exists());
    assert!(target.join("written_via_link.txt").exists());
}

#[test]
fn preflight_enforces_guardrails_space_margin_occupied_target_nested_reparse_and_restart_manager() {
    let sandbox = TempSandbox::in_temp("preflight-guards");
    let db_path = sandbox.path().join("diskpulse.db");
    let mut store = JunctionStore::open(&db_path).unwrap();

    let src = sandbox.path().join("src_data");
    let dst = sandbox.path().join("dst_data");
    populate_sample_tree(&src, 7);

    let drive = drive_letter_upper(&src).expect("sandbox has drive letter");
    let guard = PathGuard::from_current_process();
    let mock_locks = MockLockInspector::unlocked();

    // 1. Forbidden Junction path (`C:\Windows\Temp`) blocked + audited.
    let probe_big = MockVolumeProbe::single_drive(&drive, 100_000_000_000);
    let mgr_mock = JunctionManager::new(&guard, &mock_locks, &probe_big, JunctionConfig::default());
    let forbidden_err = mgr_mock
        .migrate(
            &mut store,
            Path::new(r"C:\Windows\Temp"),
            &dst,
            &JunctionMigrateOptions::default(),
        )
        .unwrap_err();
    assert_eq!(forbidden_err.code(), "junction_forbidden");

    let audit = AuditLogStore::open(&db_path).unwrap();
    let guard_logs = audit
        .list(&AuditLogFilter {
            action_type: Some(AuditActionType::GuardBlocked),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(guard_logs.len(), 1);

    // 2. Strict `> 1.1x` free-space check: measure source and set available == exact 1.1x (must fail).
    let tree = compute_sha256_tree(&src).unwrap();
    let budget = tree.physical_bytes.max(tree.logical_bytes);
    let exact_1_1x = (budget * 110) / 100;
    let probe_tight = MockVolumeProbe::single_drive(&drive, exact_1_1x);
    let mgr_tight =
        JunctionManager::new(&guard, &mock_locks, &probe_tight, JunctionConfig::default());
    let space_err = mgr_tight
        .plan_migrate(&src, &dst, &JunctionMigrateOptions::default())
        .unwrap_err();
    assert_eq!(space_err.code(), "insufficient_space");

    // 3a. Newly created EMPTY target directory -> allowed in preflight.
    fs::create_dir_all(&dst).unwrap();
    let empty_plan = mgr_mock
        .plan_migrate(&src, &dst, &JunctionMigrateOptions::default())
        .expect("pre-existing empty real directory must be accepted as Junction migration target");
    assert_eq!(empty_plan.file_count, tree.file_count);

    // 3b. Target directory already contains files -> refused (`junction_target_occupied`).
    fs::write(dst.join("existing.txt"), b"do not overwrite").unwrap();
    let occupied_err = mgr_mock
        .plan_migrate(&src, &dst, &JunctionMigrateOptions::default())
        .unwrap_err();
    assert_eq!(occupied_err.code(), "junction_target_occupied");
    fs::remove_dir_all(&dst).unwrap();

    // 3c. Target path is a regular file -> refused (`junction_target_occupied`).
    fs::write(&dst, b"regular file").unwrap();
    let file_occupied_err = mgr_mock
        .plan_migrate(&src, &dst, &JunctionMigrateOptions::default())
        .unwrap_err();
    assert_eq!(file_occupied_err.code(), "junction_target_occupied");
    fs::remove_file(&dst).unwrap();

    // 4. Real Windows Restart Manager detects open handle inside `<source>` and blocks migration.
    let locked_file_path = src.join("active_lock.dat");
    let mut locked_handle = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&locked_file_path)
        .unwrap();
    locked_handle.write_all(b"held open").unwrap();
    locked_handle.flush().unwrap();

    let real_rm = WindowsRestartManager::new();
    let mgr_rm = JunctionManager::new(&guard, &real_rm, &probe_big, JunctionConfig::default());
    let lock_err = mgr_rm
        .migrate(&mut store, &src, &dst, &JunctionMigrateOptions::default())
        .unwrap_err();
    assert_eq!(lock_err.code(), "locked_by_processes");
    drop(locked_handle);
    fs::remove_file(&locked_file_path).unwrap();

    // 5. Nested Junction inside `<source>` -> refused (`unsupported_junction_content`).
    let external = sandbox.path().join("external_target");
    fs::create_dir_all(&external).unwrap();
    let nested_link = src.join("nested_junction");
    create_junction(&nested_link, &external).unwrap();
    let nested_err = mgr_mock
        .plan_migrate(&src, &dst, &JunctionMigrateOptions::default())
        .unwrap_err();
    assert_eq!(nested_err.code(), "unsupported_junction_content");
    remove_junction(&nested_link).unwrap();
}

#[test]
fn full_six_step_migration_read_through_and_one_click_restore_with_live_edits() {
    let sandbox = TempSandbox::in_temp("full-6-step-and-restore");
    let db_path = sandbox.path().join("diskpulse.db");
    let mut store = JunctionStore::open(&db_path).unwrap();

    let src = sandbox.path().join("ai_models");
    let dst = sandbox.path().join("moved_ai_models");
    populate_sample_tree(&src, 11);
    let initial_tree = compute_sha256_tree(&src).unwrap();

    let drive = drive_letter_upper(&src).expect("drive letter");
    let guard = PathGuard::from_current_process();
    let locks = MockLockInspector::unlocked();
    let probe = MockVolumeProbe::single_drive(&drive, 100_000_000_000);
    let mgr = JunctionManager::new(&guard, &locks, &probe, JunctionConfig::default());

    // 1. Dry-run plan succeeds.
    let plan = mgr
        .plan_migrate(&src, &dst, &JunctionMigrateOptions::default())
        .unwrap();
    assert_eq!(plan.file_count, initial_tree.file_count);
    assert_eq!(plan.dir_count, initial_tree.dir_count);
    assert!(!plan.is_cross_volume);
    assert_eq!(plan.reclaim_on_source_volume_bytes, 0);

    // 2. Execute 6-step migration and observe all hook points in strict order.
    let mut seen_hooks = Vec::new();
    let t0 = 1_750_000_000_000i64;
    let migrate_rep = mgr
        .migrate_with_hook(
            &mut store,
            &src,
            &dst,
            &JunctionMigrateOptions {
                now_ms: Some(t0),
                ..Default::default()
            },
            |pt| {
                seen_hooks.push(pt);
                JunctionHookAction::Continue
            },
        )
        .unwrap();

    assert_eq!(
        seen_hooks,
        vec![
            JunctionHookPoint::AfterPreflight,
            JunctionHookPoint::AfterCopying,
            JunctionHookPoint::AfterVerified,
            JunctionHookPoint::AfterStagingRenamedToTarget,
            JunctionHookPoint::AfterSourceRenamedToBackup,
            JunctionHookPoint::AfterJunctionCreated,
            JunctionHookPoint::AfterSwappedPersisted,
            JunctionHookPoint::AfterReadVerified,
        ]
    );
    assert_eq!(migrate_rep.entry.state, JunctionState::Active);
    assert_eq!(migrate_rep.sha256_root, initial_tree.sha256_root);
    assert_eq!(
        migrate_rep.entry.sha256_root.as_deref(),
        Some(initial_tree.sha256_root.as_str())
    );
    assert!(is_junction(&src).unwrap());
    verify_junction_points_to(&src, &dst).unwrap();
    assert!(!junction_staging_path(&dst).unwrap().exists());
    assert!(!junction_backup_path(&src).unwrap().exists());

    // Read-through SHA-256 matches original tree 100%.
    let live_tree = compute_sha256_tree_following_root(&src).unwrap();
    assert_eq!(live_tree.sha256_root, initial_tree.sha256_root);

    // 3. Modify contents THROUGH the active Junction (simulating normal app usage!).
    fs::write(src.join("added_while_active.txt"), b"new runtime data!").unwrap();
    assert_eq!(
        fs::read(dst.join("added_while_active.txt")).unwrap(),
        b"new runtime data!"
    );
    let expected_after_edit = compute_sha256_tree(&dst).unwrap();

    // 4. One-click restore ("一键迁回").
    let restore_rep = mgr
        .restore(
            &mut store,
            &migrate_rep.entry.id,
            &JunctionRestoreOptions {
                now_ms: Some(t0 + 5000),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(restore_rep.entry.state, JunctionState::Restored);
    assert_eq!(restore_rep.sha256_root, expected_after_edit.sha256_root);
    assert!(
        !is_junction(&src).unwrap(),
        "source must be a real directory again"
    );
    assert!(src.is_dir());
    assert!(
        !dst.exists(),
        "target must be cleaned after verified restore"
    );

    let restored_tree = compute_sha256_tree(&src).unwrap();
    assert_eq!(restored_tree.sha256_root, expected_after_edit.sha256_root);
    assert_eq!(
        fs::read(src.join("added_while_active.txt")).unwrap(),
        b"new runtime data!"
    );

    // Verify immutable audit logs recorded both JunctionMigrate and JunctionRestore.
    let audit = AuditLogStore::open(&db_path).unwrap();
    let migrate_audit = audit.get(migrate_rep.audit_log_id).unwrap().unwrap();
    assert_eq!(migrate_audit.action_type, AuditActionType::JunctionMigrate);
    assert!(migrate_audit.success);

    let restore_audit = audit.get(restore_rep.audit_log_id).unwrap().unwrap();
    assert_eq!(restore_audit.action_type, AuditActionType::JunctionRestore);
    assert!(restore_audit.success);
}

#[test]
fn step3_sha256_tamper_and_step4_runtime_failure_trigger_automatic_step6_rollback() {
    let sandbox = TempSandbox::in_temp("auto-rollback");
    let db_path = sandbox.path().join("diskpulse.db");
    let mut store = JunctionStore::open(&db_path).unwrap();

    let src = sandbox.path().join("dataset");
    let dst = sandbox.path().join("moved_dataset");
    populate_sample_tree(&src, 33);
    let expected_tree = compute_sha256_tree(&src).unwrap();

    let drive = drive_letter_upper(&src).expect("drive letter");
    let guard = PathGuard::from_current_process();
    let locks = MockLockInspector::unlocked();
    let probe = MockVolumeProbe::single_drive(&drive, 100_000_000_000);
    let mgr = JunctionManager::new(&guard, &locks, &probe, JunctionConfig::default());

    // Case A: Tamper with 1 byte in `<target>.diskpulse_staging` right after Step 2 copying!
    let staging = junction_staging_path(&dst).unwrap();
    let err_tamper = mgr
        .migrate_with_hook(
            &mut store,
            &src,
            &dst,
            &JunctionMigrateOptions::default(),
            |pt| {
                if pt == JunctionHookPoint::AfterCopying {
                    let weights = staging.join("models").join("weights.bin");
                    let mut bytes = fs::read(&weights).unwrap();
                    bytes[123] ^= 0xFF;
                    fs::write(&weights, bytes).unwrap();
                }
                JunctionHookAction::Continue
            },
        )
        .unwrap_err();
    assert_eq!(err_tamper.code(), "junction_verification_failed");
    assert!(
        !staging.exists(),
        "staging must be cleaned on Step 3 failure"
    );
    assert!(!dst.exists());
    assert!(!is_junction(&src).unwrap());
    assert_eq!(
        compute_sha256_tree(&src).unwrap().sha256_root,
        expected_tree.sha256_root
    );
    assert_eq!(
        store
            .get_by_source(src.to_str().unwrap())
            .unwrap()
            .unwrap()
            .state,
        JunctionState::Restored
    );

    // Case B: Runtime failure right after `<source>` was renamed to `<source>.diskpulse_bak`!
    let err_bak = mgr
        .migrate_with_hook(
            &mut store,
            &src,
            &dst,
            &JunctionMigrateOptions::default(),
            |pt| {
                if pt == JunctionHookPoint::AfterSourceRenamedToBackup {
                    JunctionHookAction::FailWithRollback(
                        "simulated IO error before junction".to_string(),
                    )
                } else {
                    JunctionHookAction::Continue
                }
            },
        )
        .unwrap_err();
    assert_eq!(err_bak.code(), "io_error");
    assert!(!junction_backup_path(&src).unwrap().exists());
    assert!(!dst.exists());
    assert!(!is_junction(&src).unwrap());
    assert_eq!(
        compute_sha256_tree(&src).unwrap().sha256_root,
        expected_tree.sha256_root
    );

    // Case C: Runtime failure right after Junction was created (Step 4c) -> must remove Junction
    // AND restore `.diskpulse_bak` back to `<source>`!
    let err_jnc = mgr
        .migrate_with_hook(
            &mut store,
            &src,
            &dst,
            &JunctionMigrateOptions::default(),
            |pt| {
                if pt == JunctionHookPoint::AfterJunctionCreated {
                    JunctionHookAction::FailWithRollback(
                        "simulated failure after junction creation".to_string(),
                    )
                } else {
                    JunctionHookAction::Continue
                }
            },
        )
        .unwrap_err();
    assert_eq!(err_jnc.code(), "io_error");
    assert!(!junction_backup_path(&src).unwrap().exists());
    assert!(!dst.exists());
    assert!(!is_junction(&src).unwrap());
    assert_eq!(
        compute_sha256_tree(&src).unwrap().sha256_root,
        expected_tree.sha256_root
    );

    let audit = AuditLogStore::open(&db_path).unwrap();
    let rollback_logs = audit
        .list(&AuditLogFilter {
            action_type: Some(AuditActionType::JunctionRollback),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(rollback_logs.len(), 3);
}

#[test]
fn abrupt_crash_at_every_boundary_recovers_cleanly_via_resume_rollback_and_auto() {
    let crash_points = [
        JunctionHookPoint::AfterPreflight,
        JunctionHookPoint::AfterCopying,
        JunctionHookPoint::AfterVerified,
        JunctionHookPoint::AfterStagingRenamedToTarget,
        JunctionHookPoint::AfterSourceRenamedToBackup,
        JunctionHookPoint::AfterJunctionCreated,
        JunctionHookPoint::AfterSwappedPersisted,
    ];

    for (idx, &crash_point) in crash_points.iter().enumerate() {
        for strategy in [RecoveryStrategy::Resume, RecoveryStrategy::Rollback] {
            let sandbox = TempSandbox::in_temp(&format!("crash-{idx}-{strategy:?}"));
            let db_path = sandbox.path().join("diskpulse.db");
            let src = sandbox.path().join("app_cache");
            let dst = sandbox.path().join("moved_app_cache");
            populate_sample_tree(&src, (idx as u8).wrapping_add(41));
            let expected_tree = compute_sha256_tree(&src).unwrap();

            let drive = drive_letter_upper(&src).expect("drive letter");
            let guard = PathGuard::from_current_process();
            let locks = MockLockInspector::unlocked();
            let probe = MockVolumeProbe::single_drive(&drive, 100_000_000_000);
            let mgr = JunctionManager::new(&guard, &locks, &probe, JunctionConfig::default());

            // Phase 1: Simulate abrupt process death at `crash_point` (no rollback runs).
            {
                let mut store = JunctionStore::open(&db_path).unwrap();
                let crash_err = mgr
                    .migrate_with_hook(
                        &mut store,
                        &src,
                        &dst,
                        &JunctionMigrateOptions::default(),
                        |pt| {
                            if pt == crash_point {
                                JunctionHookAction::SimulateCrash(format!("{crash_point:?}"))
                            } else {
                                JunctionHookAction::Continue
                            }
                        },
                    )
                    .unwrap_err();
                assert!(crash_err.to_string().contains("simulated abrupt crash"));
            }

            // Phase 2: Reopen DB as on next app startup, inspect interrupted task, and recover!
            let mut reopened = JunctionStore::open(&db_path).unwrap();
            let tasks = mgr.inspect_interrupted(&reopened).unwrap();
            assert_eq!(
                tasks.len(),
                1,
                "expected 1 interrupted task after crash at {crash_point:?}"
            );
            let task_id = tasks[0].entry.id.clone();
            assert!(
                tasks[0].can_resume,
                "expected can_resume at {crash_point:?}"
            );
            assert!(
                tasks[0].can_rollback,
                "expected can_rollback at {crash_point:?}"
            );

            let outcome = mgr
                .recover_interrupted(
                    &mut reopened,
                    &task_id,
                    strategy,
                    &JunctionMigrateOptions::default(),
                )
                .unwrap();

            match (strategy, outcome) {
                (RecoveryStrategy::Resume, JunctionRecoveryOutcome::Resumed(rep)) => {
                    assert_eq!(rep.entry.state, JunctionState::Active);
                    assert!(is_junction(&src).unwrap());
                    verify_junction_points_to(&src, &dst).unwrap();
                    assert!(!junction_staging_path(&dst).unwrap().exists());
                    assert!(!junction_backup_path(&src).unwrap().exists());
                    assert_eq!(
                        compute_sha256_tree_following_root(&src)
                            .unwrap()
                            .sha256_root,
                        expected_tree.sha256_root
                    );
                }
                (RecoveryStrategy::Rollback, JunctionRecoveryOutcome::RolledBack(rep)) => {
                    assert_eq!(rep.entry.state, JunctionState::Restored);
                    assert!(!is_junction(&src).unwrap());
                    assert!(!junction_staging_path(&dst).unwrap().exists());
                    assert!(!junction_backup_path(&src).unwrap().exists());
                    assert!(!dst.exists());
                    assert_eq!(
                        compute_sha256_tree(&src).unwrap().sha256_root,
                        expected_tree.sha256_root
                    );
                }
                other => panic!("unexpected recovery outcome for {crash_point:?}: {other:?}"),
            }

            assert!(
                reopened.list_interrupted().unwrap().is_empty(),
                "no interrupted tasks should remain after recovery"
            );
        }
    }

    // Also test startup `Auto` recovery of an interrupted `rolling_back` state!
    let sandbox = TempSandbox::in_temp("crash-rolling-back");
    let db_path = sandbox.path().join("diskpulse.db");
    let src = sandbox.path().join("rb_src");
    let dst = sandbox.path().join("rb_dst");
    populate_sample_tree(&src, 99);
    let expected_tree = compute_sha256_tree(&src).unwrap();

    let drive = drive_letter_upper(&src).expect("drive letter");
    let guard = PathGuard::from_current_process();
    let locks = MockLockInspector::unlocked();
    let probe = MockVolumeProbe::single_drive(&drive, 100_000_000_000);
    let mgr = JunctionManager::new(&guard, &locks, &probe, JunctionConfig::default());

    let mut store = JunctionStore::open(&db_path).unwrap();
    let _ = mgr.migrate_with_hook(
        &mut store,
        &src,
        &dst,
        &JunctionMigrateOptions::default(),
        |pt| {
            if pt == JunctionHookPoint::AfterSwappedPersisted {
                JunctionHookAction::SimulateCrash("crash before rollback finishes".to_string())
            } else {
                JunctionHookAction::Continue
            }
        },
    );
    let entry = store.list_interrupted().unwrap().pop().unwrap();
    // Simulate a crash right after `rolling_back` was persisted before disk undo ran.
    update_junction_state_on_conn(
        store.connection(),
        &entry.id,
        JunctionState::RollingBack,
        None,
        1_750_000_009_000,
    )
    .unwrap();

    let batch = mgr
        .recover_all_interrupted(
            &mut store,
            RecoveryStrategy::Auto,
            &JunctionMigrateOptions::default(),
        )
        .unwrap();
    assert!(batch.failed.is_empty());
    assert_eq!(batch.outcomes.len(), 1);
    assert!(matches!(
        batch.outcomes[0],
        JunctionRecoveryOutcome::RolledBack(_)
    ));
    assert!(!is_junction(&src).unwrap());
    assert!(!dst.exists());
    assert!(!junction_backup_path(&src).unwrap().exists());
    assert_eq!(
        compute_sha256_tree(&src).unwrap().sha256_root,
        expected_tree.sha256_root
    );
}

#[test]
fn ten_consecutive_migrate_and_one_click_restore_cycles_zero_data_loss() {
    let sandbox = TempSandbox::in_temp("ten-consecutive-cycles");
    let db_path = sandbox.path().join("diskpulse.db");
    let mut store = JunctionStore::open(&db_path).unwrap();

    let src = sandbox.path().join("huggingface_hub");
    let dst = sandbox.path().join("moved_huggingface_hub");
    populate_sample_tree(&src, 1);

    let drive = drive_letter_upper(&src).expect("drive letter");
    let guard = PathGuard::from_current_process();
    let locks = MockLockInspector::unlocked();
    let probe = MockVolumeProbe::single_drive(&drive, 100_000_000_000);
    let mgr = JunctionManager::new(&guard, &locks, &probe, JunctionConfig::default());

    for round in 1..=10u64 {
        let base_ts = 1_760_000_000_000i64 + (round as i64) * 10_000;
        let before_tree = compute_sha256_tree(&src).unwrap();

        let active_id = if round % 3 == 0 {
            // Every 3rd cycle: simulate crash at `Verified` or `Swapped` and auto-resume!
            let crash_pt = if round % 2 == 0 {
                JunctionHookPoint::AfterVerified
            } else {
                JunctionHookPoint::AfterSwappedPersisted
            };
            let _ = mgr
                .migrate_with_hook(
                    &mut store,
                    &src,
                    &dst,
                    &JunctionMigrateOptions {
                        now_ms: Some(base_ts),
                        ..Default::default()
                    },
                    |pt| {
                        if pt == crash_pt {
                            JunctionHookAction::SimulateCrash(format!("round {round}"))
                        } else {
                            JunctionHookAction::Continue
                        }
                    },
                )
                .unwrap_err();
            let interrupted = store.list_interrupted().unwrap();
            assert_eq!(interrupted.len(), 1);
            match mgr
                .recover_interrupted(
                    &mut store,
                    &interrupted[0].id,
                    RecoveryStrategy::Auto,
                    &JunctionMigrateOptions {
                        now_ms: Some(base_ts + 1000),
                        ..Default::default()
                    },
                )
                .unwrap()
            {
                JunctionRecoveryOutcome::Resumed(rep) => {
                    assert_eq!(rep.sha256_root, before_tree.sha256_root);
                    rep.entry.id
                }
                other => panic!("expected Auto resume on round {round}, got {other:?}"),
            }
        } else {
            let rep = mgr
                .migrate(
                    &mut store,
                    &src,
                    &dst,
                    &JunctionMigrateOptions {
                        now_ms: Some(base_ts),
                        ..Default::default()
                    },
                )
                .unwrap();
            assert_eq!(rep.sha256_root, before_tree.sha256_root);
            rep.entry.id
        };

        assert!(is_junction(&src).unwrap());
        verify_junction_points_to(&src, &dst).unwrap();

        // Append a new file through the Junction on each round to prove zero loss of new writes too.
        let round_file = src.join(format!("round_{round:02}.log"));
        fs::write(&round_file, format!("cycle {round} payload")).unwrap();
        let expected_after_write = compute_sha256_tree_following_root(&src).unwrap();

        let restore_rep = mgr
            .restore(
                &mut store,
                &active_id,
                &JunctionRestoreOptions {
                    now_ms: Some(base_ts + 2000),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(restore_rep.entry.state, JunctionState::Restored);
        assert!(!is_junction(&src).unwrap());
        assert!(!dst.exists());
        assert_eq!(
            compute_sha256_tree(&src).unwrap().sha256_root,
            expected_after_write.sha256_root
        );
    }

    // Confirm all 10 round files + original files survived intact.
    for round in 1..=10u64 {
        assert_eq!(
            fs::read_to_string(src.join(format!("round_{round:02}.log"))).unwrap(),
            format!("cycle {round} payload")
        );
    }

    let audit = AuditLogStore::open(&db_path).unwrap();
    let migrates = audit
        .list(&AuditLogFilter {
            action_type: Some(AuditActionType::JunctionMigrate),
            ..Default::default()
        })
        .unwrap();
    let restores = audit
        .list(&AuditLogFilter {
            action_type: Some(AuditActionType::JunctionRestore),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(migrates.len(), 10);
    assert_eq!(restores.len(), 10);
}

#[test]
fn real_cross_drive_c_to_d_migration_reclaims_honestly_and_restores_across_volumes() {
    let real_probe = WindowsVolumeProbe::new();
    let fixed = real_probe.list_fixed_volumes().unwrap();
    let Some(c_vol) = fixed.iter().find(|v| v.drive.eq_ignore_ascii_case("C:")) else {
        return;
    };
    let Some(other_vol) = fixed
        .iter()
        .find(|v| !v.drive.eq_ignore_ascii_case("C:") && v.available_bytes > 10_000_000)
    else {
        return;
    };
    if c_vol.available_bytes < 10_000_000 {
        return;
    }

    let temp_dir = std::env::temp_dir();
    if drive_letter_upper(&temp_dir).as_deref() != Some("C:") {
        return;
    }
    let other_base = PathBuf::from(format!(r"{}\", other_vol.drive));
    let other_probe_dir = other_base.join(format!("diskpulse-jprobe-{}", std::process::id()));
    if fs::create_dir_all(&other_probe_dir).is_err() {
        return;
    }
    let _ = fs::remove_dir(&other_probe_dir);

    let c_sandbox = TempSandbox::in_temp("cross-c");
    let d_sandbox = TempSandbox::under(&other_base, "cross-d");
    let db_path = c_sandbox.path().join("diskpulse.db");
    let mut store = JunctionStore::open(&db_path).unwrap();

    let src = c_sandbox.path().join("cargo_registry");
    let dst = d_sandbox.path().join("cargo_registry_moved");
    populate_sample_tree(&src, 77);
    let initial_tree = compute_sha256_tree(&src).unwrap();

    let guard = PathGuard::from_current_process();
    let real_rm = WindowsRestartManager::new();
    let mgr = JunctionManager::new(&guard, &real_rm, &real_probe, JunctionConfig::default());

    let plan = mgr
        .plan_migrate(&src, &dst, &JunctionMigrateOptions::default())
        .unwrap();
    assert!(plan.is_cross_volume);
    assert_eq!(
        plan.reclaim_on_source_volume_bytes,
        initial_tree.physical_bytes
    );
    assert!(plan.reclaim_on_source_volume_bytes > 0);

    let mig_rep = mgr
        .migrate(&mut store, &src, &dst, &JunctionMigrateOptions::default())
        .unwrap();
    assert_eq!(mig_rep.entry.state, JunctionState::Active);
    assert_eq!(
        mig_rep.reclaimed_source_volume_bytes,
        initial_tree.physical_bytes
    );
    assert!(is_junction(&src).unwrap());
    verify_junction_points_to(&src, &dst).unwrap();

    // Write through Junction across C: -> D:
    fs::write(
        src.join("cross_drive_note.txt"),
        b"stored on secondary drive",
    )
    .unwrap();
    assert_eq!(
        fs::read(dst.join("cross_drive_note.txt")).unwrap(),
        b"stored on secondary drive"
    );
    let after_edit = compute_sha256_tree(&dst).unwrap();

    // One-click cross-volume restore back to C:!
    let res_rep = mgr
        .restore(
            &mut store,
            &mig_rep.entry.id,
            &JunctionRestoreOptions::default(),
        )
        .unwrap();
    assert!(res_rep.was_cross_volume);
    assert_eq!(res_rep.entry.state, JunctionState::Restored);
    assert!(!is_junction(&src).unwrap());
    assert!(!dst.exists());
    assert_eq!(
        compute_sha256_tree(&src).unwrap().sha256_root,
        after_edit.sha256_root
    );

    // Confirm audit log recorded genuine source-volume reclamation on migrate and 0 on restore.
    let audit = AuditLogStore::open(&db_path).unwrap();
    let m_log = audit.get(mig_rep.audit_log_id).unwrap().unwrap();
    assert_eq!(m_log.reclaimed, initial_tree.physical_bytes);
    let r_log = audit.get(res_rep.audit_log_id).unwrap().unwrap();
    assert_eq!(r_log.reclaimed, 0);
}

#[cfg(windows)]
#[test]
fn rollback_before_step4_never_deletes_unrelated_target_and_blocks_tampered_ledger() {
    let sandbox = TempSandbox::in_temp("p1-1-rollback-guards");
    let db_path = sandbox.path().join("diskpulse.db");
    let src = sandbox.path().join("src_cache");
    let dst = sandbox.path().join("dst_cache");
    populate_sample_tree(&src, 77);

    let drive = drive_letter_upper(&src).expect("drive letter");
    let guard = PathGuard::from_current_process();
    let locks = MockLockInspector::unlocked();
    let probe = MockVolumeProbe::single_drive(&drive, 100_000_000_000);
    let mgr = JunctionManager::new(&guard, &locks, &probe, JunctionConfig::default());

    let mut store = JunctionStore::open(&db_path).unwrap();
    // Simulate crash right after Step 2 copying (Step 4a never created `dst`).
    let _ = mgr
        .migrate_with_hook(
            &mut store,
            &src,
            &dst,
            &JunctionMigrateOptions::default(),
            |pt| {
                if pt == JunctionHookPoint::AfterCopying {
                    JunctionHookAction::SimulateCrash("crash after copying".to_string())
                } else {
                    JunctionHookAction::Continue
                }
            },
        )
        .unwrap_err();

    // Suppose the user or another app places unrelated important data at `dst` after the crash.
    fs::create_dir_all(&dst).unwrap();
    fs::write(dst.join("important_user_file.txt"), b"do not delete me").unwrap();

    let interrupted = mgr.inspect_interrupted(&store).unwrap();
    assert_eq!(interrupted.len(), 1);
    let task_id = interrupted[0].entry.id.clone();

    let outcome = mgr
        .recover_interrupted(
            &mut store,
            &task_id,
            RecoveryStrategy::Rollback,
            &JunctionMigrateOptions::default(),
        )
        .unwrap();
    match outcome {
        JunctionRecoveryOutcome::RolledBack(rep) => {
            assert!(
                !rep.cleaned_target,
                "must NOT delete unrelated target when rolled back from copying"
            );
            assert!(rep.cleaned_staging);
        }
        other => panic!("expected RolledBack, got {other:?}"),
    }
    assert_eq!(
        fs::read(dst.join("important_user_file.txt")).unwrap(),
        b"do not delete me",
        "unrelated user data at target must survive pre-Step-4 rollback"
    );

    // Tampered SQLite ledger pointing at C:\Windows\System32 must be rejected by PathGuard on recovery.
    let tampered_src = sandbox.path().join("tampered_src");
    fs::create_dir_all(&tampered_src).unwrap();
    store
        .connection()
        .execute(
            "INSERT INTO junction_ledger (id, source_path, target_path, size_bytes, state, sha256_root, created_at, updated_at)
             VALUES (?1, ?2, ?3, 1024, 'swapped', 'deadbeef', 1000, 1000)",
            rusqlite::params![
                "jnc-tampered-1",
                tampered_src.to_str().unwrap(),
                r"C:\Windows\System32"
            ],
        )
        .unwrap();
    let err = mgr
        .recover_interrupted(
            &mut store,
            "jnc-tampered-1",
            RecoveryStrategy::Rollback,
            &JunctionMigrateOptions::default(),
        )
        .unwrap_err();
    assert_eq!(err.code(), "junction_forbidden");
}

#[cfg(windows)]
#[test]
fn swapped_without_backup_converges_to_active_even_after_new_writes() {
    let sandbox = TempSandbox::in_temp("p1-2-swapped-converge");
    let db_path = sandbox.path().join("diskpulse.db");
    let src = sandbox.path().join("app_data");
    let dst = sandbox.path().join("moved_app_data");
    populate_sample_tree(&src, 55);

    let drive = drive_letter_upper(&src).expect("drive letter");
    let guard = PathGuard::from_current_process();
    let locks = MockLockInspector::unlocked();
    let probe = MockVolumeProbe::single_drive(&drive, 100_000_000_000);
    let mgr = JunctionManager::new(&guard, &locks, &probe, JunctionConfig::default());

    let mut store = JunctionStore::open(&db_path).unwrap();
    let _ = mgr
        .migrate_with_hook(
            &mut store,
            &src,
            &dst,
            &JunctionMigrateOptions::default(),
            |pt| {
                if pt == JunctionHookPoint::AfterSwappedPersisted {
                    JunctionHookAction::SimulateCrash("crash at swapped".to_string())
                } else {
                    JunctionHookAction::Continue
                }
            },
        )
        .unwrap_err();

    // Simulate legacy crash state where `.diskpulse_bak` was already removed before DB committed
    // `active`, AND an external app already wrote new data through the live Junction.
    let backup = junction_backup_path(&src).unwrap();
    assert!(backup.exists());
    fs::remove_dir_all(&backup).unwrap();
    fs::write(src.join("post_swap_write.log"), b"live runtime write").unwrap();

    let interrupted = mgr.inspect_interrupted(&store).unwrap();
    assert_eq!(interrupted.len(), 1);
    assert!(interrupted[0].can_resume);
    let task_id = interrupted[0].entry.id.clone();

    let outcome = mgr
        .recover_interrupted(
            &mut store,
            &task_id,
            RecoveryStrategy::Auto,
            &JunctionMigrateOptions::default(),
        )
        .unwrap();
    match outcome {
        JunctionRecoveryOutcome::Resumed(rep) => {
            assert_eq!(rep.entry.state, JunctionState::Active);
        }
        other => panic!("expected Resumed convergence to Active, got {other:?}"),
    }
    assert_eq!(
        fs::read(dst.join("post_swap_write.log")).unwrap(),
        b"live runtime write"
    );
}

#[test]
fn verified_rollback_with_staging_intact_preserves_unrelated_target_and_blocks_temp_collision() {
    let sandbox = TempSandbox::in_temp("verified_preserve_target");
    let src = sandbox.path().join("src_models");
    let dst = sandbox.path().join("dst_models");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("weights.bin"), vec![7u8; 4096]).unwrap();

    let guard = PathGuard::from_user_profile(r"C:\Users\Alice");
    let unlocked = MockLockInspector::unlocked();
    let drive = sandbox
        .path()
        .to_string_lossy()
        .chars()
        .take(2)
        .collect::<String>()
        .to_ascii_uppercase();
    let probe = MockVolumeProbe::single_drive(&drive, 100 * 1024 * 1024);
    let mgr = JunctionManager::new(&guard, &unlocked, &probe, JunctionConfig::default());
    let mut store = JunctionStore::open(sandbox.path().join("diskpulse.db")).unwrap();

    // Reject target colliding with `<source>.diskpulse_bak`.
    let bak_collision = junction_backup_path(&src).unwrap();
    let collision_err = mgr
        .plan_migrate(&src, &bak_collision, &JunctionMigrateOptions::default())
        .unwrap_err();
    assert!(matches!(
        collision_err,
        core_actions::ActionError::InvalidJunctionPair { .. }
    ));

    // Crash right after Step 3 (`Verified`), while `<target>.diskpulse_staging` still exists
    // and Step 4a (`staging -> target`) has NOT run yet.
    let _ = mgr
        .migrate_with_hook(
            &mut store,
            &src,
            &dst,
            &JunctionMigrateOptions::default(),
            |pt| {
                if pt == JunctionHookPoint::AfterVerified {
                    JunctionHookAction::SimulateCrash("crash after verified".to_string())
                } else {
                    JunctionHookAction::Continue
                }
            },
        )
        .unwrap_err();

    // Unrelated important data is placed at `dst` while `dst.diskpulse_staging` is still present.
    fs::create_dir_all(&dst).unwrap();
    fs::write(dst.join("unrelated_user_file.txt"), b"keep me safe").unwrap();

    let interrupted = mgr.inspect_interrupted(&store).unwrap();
    assert_eq!(interrupted.len(), 1);
    let task_id = interrupted[0].entry.id.clone();

    // Resuming hits hash mismatch at `dst` and auto-rolls back -> MUST NOT delete unrelated `dst`!
    let _ = mgr.recover_interrupted(
        &mut store,
        &task_id,
        RecoveryStrategy::Resume,
        &JunctionMigrateOptions::default(),
    );

    assert_eq!(
        fs::read(dst.join("unrelated_user_file.txt")).unwrap(),
        b"keep me safe",
        "unrelated directory at target MUST survive rollback from Verified when staging still existed"
    );
    assert!(
        !junction_staging_path(&dst).unwrap().exists(),
        "staging directory should have been cleaned up"
    );
    assert_eq!(fs::read(src.join("weights.bin")).unwrap(), vec![7u8; 4096]);
}

#[test]
fn verified_resume_aborts_and_preserves_source_writes_after_step3() {
    let sandbox = TempSandbox::in_temp("verified_source_toctou");
    let src = sandbox.path().join("src_workspace");
    let dst = sandbox.path().join("dst_workspace");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("original.bin"), b"initial payload").unwrap();

    let guard = PathGuard::from_user_profile(r"C:\Users\Alice");
    let unlocked = MockLockInspector::unlocked();
    let drive = sandbox
        .path()
        .to_string_lossy()
        .chars()
        .take(2)
        .collect::<String>()
        .to_ascii_uppercase();
    let probe = MockVolumeProbe::single_drive(&drive, 100 * 1024 * 1024);
    let mgr = JunctionManager::new(&guard, &unlocked, &probe, JunctionConfig::default());
    let mut store = JunctionStore::open(sandbox.path().join("diskpulse.db")).unwrap();

    // Crash right after Step 3 (`Verified`).
    let _ = mgr
        .migrate_with_hook(
            &mut store,
            &src,
            &dst,
            &JunctionMigrateOptions::default(),
            |pt| {
                if pt == JunctionHookPoint::AfterVerified {
                    JunctionHookAction::SimulateCrash("crash after verified".to_string())
                } else {
                    JunctionHookAction::Continue
                }
            },
        )
        .unwrap_err();

    // User/app writes new data into `<source>` while migration is paused at `Verified`.
    fs::write(src.join("new_user_write.txt"), b"must never be lost").unwrap();

    let interrupted = mgr.inspect_interrupted(&store).unwrap();
    assert_eq!(interrupted.len(), 1);
    let task_id = interrupted[0].entry.id.clone();

    // Resuming MUST detect `<source>` divergence before creating Junction / deleting backup,
    // roll back cleanly, and preserve the new file intact at `<source>`.
    let err = mgr
        .recover_interrupted(
            &mut store,
            &task_id,
            RecoveryStrategy::Resume,
            &JunctionMigrateOptions::default(),
        )
        .unwrap_err();
    assert_eq!(err.code(), "junction_verification_failed");
    assert_eq!(
        fs::read(src.join("new_user_write.txt")).unwrap(),
        b"must never be lost"
    );
    assert_eq!(
        fs::read(src.join("original.bin")).unwrap(),
        b"initial payload"
    );
    assert!(!dst.exists(), "stale target copy must be rolled back");
}

#[cfg(windows)]
#[test]
fn rev_r1_026_live_junction_evolved_writes_never_rolled_back_or_deleted() {
    let sandbox = TempSandbox::in_temp("rev-r1-026-evolved");
    let db_path = sandbox.path().join("diskpulse.db");
    let guard = PathGuard::from_current_process();
    let locks = MockLockInspector::unlocked();
    let drive = drive_letter_upper(sandbox.path()).expect("drive letter");
    let probe = MockVolumeProbe::single_drive(&drive, 100_000_000_000);
    let mgr = JunctionManager::new(&guard, &locks, &probe, JunctionConfig::default());
    let mut store = JunctionStore::open(&db_path).unwrap();

    // Case A: Crash at `AfterSwappedPersisted` (DB=`Swapped`, `.diskpulse_bak` intact, live Junction).
    let src_a = sandbox.path().join("src_swapped");
    let dst_a = sandbox.path().join("dst_swapped");
    populate_sample_tree(&src_a, 101);
    let _ = mgr
        .migrate_with_hook(
            &mut store,
            &src_a,
            &dst_a,
            &JunctionMigrateOptions::default(),
            |pt| {
                if pt == JunctionHookPoint::AfterSwappedPersisted {
                    JunctionHookAction::SimulateCrash("crash after swapped".to_string())
                } else {
                    JunctionHookAction::Continue
                }
            },
        )
        .unwrap_err();

    // Third-party app legitimately writes a new file through the live Junction `<source>`.
    fs::write(src_a.join("live_app_write.txt"), b"precious new user data").unwrap();
    let bak_a = sandbox.path().join("src_swapped.diskpulse_bak");
    assert!(bak_a.exists(), "backup should still exist before recovery");

    let tasks_a = mgr.inspect_interrupted(&store).unwrap();
    assert_eq!(tasks_a.len(), 1);
    let id_a = tasks_a[0].entry.id.clone();

    // Explicit Rollback MUST REFUSE to destroy evolved `<target>`!
    let rb_err = mgr
        .recover_interrupted(
            &mut store,
            &id_a,
            RecoveryStrategy::Rollback,
            &JunctionMigrateOptions::default(),
        )
        .unwrap_err();
    assert_eq!(rb_err.code(), "junction_recovery_failed");
    assert_eq!(
        fs::read(dst_a.join("live_app_write.txt")).unwrap(),
        b"precious new user data"
    );

    // Auto / Resume MUST promote evolved `<target>` to `Active`, preserve new writes, and clean stale `.diskpulse_bak`.
    let out_a = mgr
        .recover_interrupted(
            &mut store,
            &id_a,
            RecoveryStrategy::Auto,
            &JunctionMigrateOptions::default(),
        )
        .unwrap();
    assert!(matches!(out_a, JunctionRecoveryOutcome::Resumed(_)));
    assert_eq!(
        store.get(&id_a).unwrap().unwrap().state,
        JunctionState::Active
    );
    assert!(is_junction(&src_a).unwrap());
    assert!(
        !bak_a.exists(),
        "stale backup must be removed after promotion"
    );
    assert_eq!(
        fs::read(src_a.join("live_app_write.txt")).unwrap(),
        b"precious new user data"
    );

    // Case B: Crash right after Step 4c (`AfterJunctionCreated`, DB still `Verified`, live Junction).
    let src_b = sandbox.path().join("src_post4c");
    let dst_b = sandbox.path().join("dst_post4c");
    populate_sample_tree(&src_b, 202);
    let _ = mgr
        .migrate_with_hook(
            &mut store,
            &src_b,
            &dst_b,
            &JunctionMigrateOptions::default(),
            |pt| {
                if pt == JunctionHookPoint::AfterJunctionCreated {
                    JunctionHookAction::SimulateCrash("crash after 4c before Swapped".to_string())
                } else {
                    JunctionHookAction::Continue
                }
            },
        )
        .unwrap_err();

    fs::write(src_b.join("post4c_write.txt"), b"written right after 4c").unwrap();
    let tasks_b = mgr.inspect_interrupted(&store).unwrap();
    assert_eq!(tasks_b.len(), 1);
    let id_b = tasks_b[0].entry.id.clone();
    assert_eq!(tasks_b[0].entry.state, JunctionState::Verified);

    let rb_err_b = mgr
        .recover_interrupted(
            &mut store,
            &id_b,
            RecoveryStrategy::Rollback,
            &JunctionMigrateOptions::default(),
        )
        .unwrap_err();
    assert_eq!(rb_err_b.code(), "junction_recovery_failed");
    assert_eq!(
        fs::read(dst_b.join("post4c_write.txt")).unwrap(),
        b"written right after 4c"
    );

    let out_b = mgr
        .recover_interrupted(
            &mut store,
            &id_b,
            RecoveryStrategy::Auto,
            &JunctionMigrateOptions::default(),
        )
        .unwrap();
    assert!(matches!(out_b, JunctionRecoveryOutcome::Resumed(_)));
    assert_eq!(
        store.get(&id_b).unwrap().unwrap().state,
        JunctionState::Active
    );
    assert_eq!(
        fs::read(src_b.join("post4c_write.txt")).unwrap(),
        b"written right after 4c"
    );
}

#[cfg(windows)]
#[test]
fn rev_r1_031_restore_root_junction_lock_check_and_interrupted_restore_recovery() {
    use core_actions::{
        collect_files_for_lock_check, ActionError, LockCheckOptions, LockCheckReport, LockInspector,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    let sandbox = TempSandbox::in_temp("rev-r1-031-restore");
    let db_path = sandbox.path().join("diskpulse.db");
    let guard = PathGuard::from_current_process();
    let drive = drive_letter_upper(sandbox.path()).expect("drive letter");
    let probe = MockVolumeProbe::single_drive(&drive, 100_000_000_000);
    let mut store = JunctionStore::open(&db_path).unwrap();

    // 1. Migrate `<source>` -> `<target>` to create a live Junction.
    let src = sandbox.path().join("src_lock_test");
    let dst = sandbox.path().join("dst_lock_test");
    populate_sample_tree(&src, 111);
    let unlocked = MockLockInspector::unlocked();
    let mgr_ok = JunctionManager::new(&guard, &unlocked, &probe, JunctionConfig::default());
    let mig = mgr_ok
        .migrate(&mut store, &src, &dst, &JunctionMigrateOptions::default())
        .unwrap();

    // Confirm `collect_files_for_lock_check` skips root Junction by default, and traverses it when
    // `follow_root_reparse_point: true` (as used by `JunctionManager::restore`).
    let (default_files, _) =
        collect_files_for_lock_check(&src, &LockCheckOptions::default()).unwrap();
    assert!(default_files.is_empty());
    let (followed_files, _) = collect_files_for_lock_check(
        &src,
        &LockCheckOptions {
            follow_root_reparse_point: true,
            ..LockCheckOptions::default()
        },
    )
    .unwrap();
    assert!(
        !followed_files.is_empty(),
        "follow_root_reparse_point=true must enumerate files reachable via root Junction"
    );

    // Confirm `JunctionManager::restore` passes `follow_root_reparse_point == true` when inspecting `<source>`.
    struct RootFollowSpy {
        saw_source_follow_true: AtomicBool,
        expected_source: PathBuf,
    }
    impl LockInspector for RootFollowSpy {
        fn inspect_path(
            &self,
            path: &Path,
            options: &LockCheckOptions,
        ) -> Result<LockCheckReport, ActionError> {
            if path == self.expected_source && options.follow_root_reparse_point {
                self.saw_source_follow_true.store(true, Ordering::SeqCst);
            }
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
            Ok(LockCheckReport {
                target_path: target_path.to_path_buf(),
                scanned_file_count: files.len(),
                truncated: false,
                processes: Vec::new(),
                reboot_reasons: 0,
            })
        }
    }
    let spy = RootFollowSpy {
        saw_source_follow_true: AtomicBool::new(false),
        expected_source: src.clone(),
    };
    let mgr_spy = JunctionManager::new(&guard, &spy, &probe, JunctionConfig::default());
    let restored = mgr_spy
        .restore(
            &mut store,
            &mig.entry.id,
            &JunctionRestoreOptions::default(),
        )
        .unwrap();
    assert!(
        spy.saw_source_follow_true.load(Ordering::SeqCst),
        "restore must inspect <source> with follow_root_reparse_point=true"
    );
    assert!(restored.warnings.is_empty());

    // 2. Simulate an interrupted cross-volume `restore` mid-swap: DB in `RollingBack` with
    //    `sha256_root`, Junction already removed, verified `.diskpulse_restore_staging` on disk.
    let src2 = sandbox.path().join("src_mid_restore");
    let dst2 = sandbox.path().join("dst_mid_restore");
    populate_sample_tree(&src2, 122);
    let mig2 = mgr_ok
        .migrate(&mut store, &src2, &dst2, &JunctionMigrateOptions::default())
        .unwrap();
    let live_hash = compute_sha256_tree(&dst2).unwrap().sha256_root;
    let restore_staging = sandbox
        .path()
        .join("src_mid_restore.diskpulse_restore_staging");
    populate_sample_tree(&restore_staging, 122);
    assert_eq!(
        compute_sha256_tree(&restore_staging).unwrap().sha256_root,
        live_hash
    );
    remove_junction(&src2).unwrap();
    store
        .connection()
        .execute(
            "UPDATE junction_ledger SET state = 'rolling_back', sha256_root = ?1 WHERE id = ?2",
            rusqlite::params![live_hash, mig2.entry.id],
        )
        .unwrap();

    let interrupted = mgr_ok.inspect_interrupted(&store).unwrap();
    assert_eq!(interrupted.len(), 1);
    assert!(interrupted[0].can_rollback);
    assert_eq!(interrupted[0].entry.state, JunctionState::RollingBack);

    let rec = mgr_ok
        .recover_interrupted(
            &mut store,
            &mig2.entry.id,
            RecoveryStrategy::Auto,
            &JunctionMigrateOptions::default(),
        )
        .unwrap();
    assert!(matches!(rec, JunctionRecoveryOutcome::RolledBack(_)));
    assert_eq!(
        store.get(&mig2.entry.id).unwrap().unwrap().state,
        JunctionState::Restored
    );
    assert!(src2.is_dir() && !is_junction(&src2).unwrap());
    assert!(!restore_staging.exists());
    assert!(!dst2.exists());
    assert_eq!(compute_sha256_tree(&src2).unwrap().sha256_root, live_hash);

    // 3. Simulate an interrupted same-volume `restore` right after persisting `RollingBack`
    //    (while live Junction still points to `<target>`).
    let src3 = sandbox.path().join("src_same_vol_restore");
    let dst3 = sandbox.path().join("dst_same_vol_restore");
    populate_sample_tree(&src3, 133);
    let mig3 = mgr_ok
        .migrate(&mut store, &src3, &dst3, &JunctionMigrateOptions::default())
        .unwrap();
    let live_hash3 = compute_sha256_tree(&dst3).unwrap().sha256_root;
    store
        .connection()
        .execute(
            "UPDATE junction_ledger SET state = 'rolling_back', sha256_root = ?1 WHERE id = ?2",
            rusqlite::params![live_hash3, mig3.entry.id],
        )
        .unwrap();

    let interrupted3 = mgr_ok.inspect_interrupted(&store).unwrap();
    assert_eq!(interrupted3.len(), 1);
    assert!(interrupted3[0].can_rollback);
    let rec3 = mgr_ok
        .recover_interrupted(
            &mut store,
            &mig3.entry.id,
            RecoveryStrategy::Auto,
            &JunctionMigrateOptions::default(),
        )
        .unwrap();
    assert!(matches!(rec3, JunctionRecoveryOutcome::RolledBack(_)));
    assert!(src3.is_dir() && !is_junction(&src3).unwrap());
    assert!(!dst3.exists());
    assert_eq!(compute_sha256_tree(&src3).unwrap().sha256_root, live_hash3);
}

#[test]
fn migrate_accepts_preexisting_empty_directory_and_blocks_toctou_nonempty_target() {
    let sandbox = TempSandbox::in_temp("preexisting-empty-target");
    let db_path = sandbox.path().join("diskpulse.db");
    let mut store = JunctionStore::open(&db_path).unwrap();

    let drive = drive_letter_upper(sandbox.path()).expect("sandbox has drive letter");
    let guard = PathGuard::from_current_process();
    let locks = MockLockInspector::unlocked();
    let probe = MockVolumeProbe::single_drive(&drive, 100_000_000_000);
    let mgr = JunctionManager::new(&guard, &locks, &probe, JunctionConfig::default());

    // 1. User manually creates an empty folder and migrates into it -> succeeds end-to-end.
    let src1 = sandbox.path().join("src_empty_ok");
    let dst1 = sandbox.path().join("user_created_empty_dir");
    populate_sample_tree(&src1, 201);
    fs::create_dir_all(&dst1).unwrap();
    let original_hash = compute_sha256_tree(&src1).unwrap().sha256_root;

    let report = mgr
        .migrate(&mut store, &src1, &dst1, &JunctionMigrateOptions::default())
        .expect("migrate into newly created empty directory must succeed");
    assert_eq!(report.entry.state, JunctionState::Active);
    assert_eq!(report.sha256_root, original_hash);
    assert!(is_junction(&src1).unwrap());
    verify_junction_points_to(&src1, &dst1).unwrap();
    assert_eq!(
        compute_sha256_tree(&dst1).unwrap().sha256_root,
        original_hash
    );
    assert_eq!(
        compute_sha256_tree_following_root(&src1)
            .unwrap()
            .sha256_root,
        original_hash
    );
    assert!(!junction_staging_path(&dst1).unwrap().exists());
    assert!(!junction_backup_path(&src1).unwrap().exists());

    // One-click restore back to original location also succeeds.
    let restored = mgr
        .restore(
            &mut store,
            &report.entry.id,
            &JunctionRestoreOptions::default(),
        )
        .unwrap();
    assert_eq!(restored.entry.state, JunctionState::Restored);
    assert!(src1.is_dir() && !is_junction(&src1).unwrap());
    assert!(!dst1.exists());
    assert_eq!(
        compute_sha256_tree(&src1).unwrap().sha256_root,
        original_hash
    );

    // 2. Crash right after `Verified` with pre-existing empty target -> auto-resume succeeds.
    let src2 = sandbox.path().join("src_empty_resume");
    let dst2 = sandbox.path().join("user_empty_resume_target");
    populate_sample_tree(&src2, 202);
    fs::create_dir_all(&dst2).unwrap();
    let hash2 = compute_sha256_tree(&src2).unwrap().sha256_root;

    let abort_err = mgr
        .migrate_with_hook(
            &mut store,
            &src2,
            &dst2,
            &JunctionMigrateOptions::default(),
            |pt| {
                if pt == JunctionHookPoint::AfterVerified {
                    JunctionHookAction::SimulateCrash("simulated crash after verified".to_string())
                } else {
                    JunctionHookAction::Continue
                }
            },
        )
        .unwrap_err();
    assert_eq!(abort_err.code(), "io_error");

    let tasks = mgr.inspect_interrupted(&store).unwrap();
    assert_eq!(tasks.len(), 1);
    assert_eq!(tasks[0].entry.state, JunctionState::Verified);
    assert!(tasks[0].can_resume);
    assert_eq!(tasks[0].recommended_action, RecoveryStrategy::Resume);
    assert!(tasks[0].reason.contains("verified staging ready"));

    let resumed = mgr
        .recover_interrupted(
            &mut store,
            &tasks[0].entry.id,
            RecoveryStrategy::Auto,
            &JunctionMigrateOptions::default(),
        )
        .unwrap();
    assert!(matches!(resumed, JunctionRecoveryOutcome::Resumed(_)));
    assert!(is_junction(&src2).unwrap());
    assert_eq!(compute_sha256_tree(&dst2).unwrap().sha256_root, hash2);
    assert_eq!(
        compute_sha256_tree_following_root(&src2)
            .unwrap()
            .sha256_root,
        hash2
    );

    // 3. TOCTOU guard: if another process writes a file into the pre-existing empty target
    //    during Step 2/3 copying, Step 4a MUST refuse to overwrite it, roll back cleanly,
    //    and preserve both the original source and the newly written file in target!
    let src3 = sandbox.path().join("src_toctou");
    let dst3 = sandbox.path().join("dst_toctou_empty");
    populate_sample_tree(&src3, 203);
    fs::create_dir_all(&dst3).unwrap();
    let hash3 = compute_sha256_tree(&src3).unwrap().sha256_root;
    let intruding_file = dst3.join("user_dropped_during_copy.txt");

    let toctou_err = mgr
        .migrate_with_hook(
            &mut store,
            &src3,
            &dst3,
            &JunctionMigrateOptions::default(),
            |pt| {
                if pt == JunctionHookPoint::AfterVerified {
                    fs::write(&intruding_file, b"precious concurrent write").unwrap();
                }
                JunctionHookAction::Continue
            },
        )
        .unwrap_err();
    assert_eq!(toctou_err.code(), "junction_target_occupied");
    assert!(
        intruding_file.exists(),
        "concurrent file written into target MUST NEVER be deleted by rollback"
    );
    assert_eq!(
        fs::read(&intruding_file).unwrap(),
        b"precious concurrent write"
    );
    assert!(src3.is_dir() && !is_junction(&src3).unwrap());
    assert_eq!(compute_sha256_tree(&src3).unwrap().sha256_root, hash3);
    assert!(!junction_staging_path(&dst3).unwrap().exists());

    // 4. Existing Junction at target is NOT an empty real directory -> refused in preflight.
    let real_other = sandbox.path().join("real_other_empty");
    let link_target = sandbox.path().join("link_target_dir");
    fs::create_dir_all(&real_other).unwrap();
    create_junction(&link_target, &real_other).unwrap();
    let reparse_err = mgr
        .plan_migrate(&src3, &link_target, &JunctionMigrateOptions::default())
        .unwrap_err();
    assert_eq!(reparse_err.code(), "junction_target_occupied");
    remove_junction(&link_target).unwrap();
}

#[cfg(windows)]
#[test]
fn p0_01_interrupted_restore_rolling_back_protects_new_target_writes() {
    let sandbox = TempSandbox::in_temp("p0-01-restore-crash");
    let db_path = sandbox.path().join("diskpulse.db");
    let guard = PathGuard::from_current_process();
    let locks = MockLockInspector::unlocked();
    let drive = drive_letter_upper(sandbox.path()).expect("drive letter");
    let probe = MockVolumeProbe::single_drive(&drive, 100_000_000_000);
    let mgr = JunctionManager::new(&guard, &locks, &probe, JunctionConfig::default());
    let mut store = JunctionStore::open(&db_path).unwrap();

    // Case A: Cross-volume restore crashed AFTER persisting `RollingBack` + `sha256_root` and
    // finishing `.diskpulse_restore_staging`, BEFORE removing the live Junction at `<source>`.
    let src_a = sandbox.path().join("src_restore_a");
    let dst_a = sandbox.path().join("dst_restore_a");
    populate_sample_tree(&src_a, 211);
    let mig_a = mgr
        .migrate(
            &mut store,
            &src_a,
            &dst_a,
            &JunctionMigrateOptions::default(),
        )
        .unwrap();
    let baseline_hash = compute_sha256_tree(&dst_a).unwrap().sha256_root;
    let restore_staging_a = sandbox
        .path()
        .join("src_restore_a.diskpulse_restore_staging");
    populate_sample_tree(&restore_staging_a, 211);
    assert_eq!(
        compute_sha256_tree(&restore_staging_a).unwrap().sha256_root,
        baseline_hash
    );
    store
        .connection()
        .execute(
            "UPDATE junction_ledger SET state = 'rolling_back', sha256_root = ?1 WHERE id = ?2",
            rusqlite::params![baseline_hash, mig_a.entry.id],
        )
        .unwrap();

    // App continues writing new data through the still-live Junction after the crash!
    fs::write(src_a.join("after_crash_new.txt"), b"critical new user data").unwrap();

    let tasks_a = mgr.inspect_interrupted(&store).unwrap();
    assert_eq!(tasks_a.len(), 1);
    assert!(
        !tasks_a[0].can_rollback,
        "must NOT recommend destructive rollback when live target evolved after restore crash"
    );

    let err_a = mgr
        .recover_interrupted(
            &mut store,
            &mig_a.entry.id,
            RecoveryStrategy::Rollback,
            &JunctionMigrateOptions::default(),
        )
        .unwrap_err();
    assert_eq!(err_a.code(), "junction_recovery_failed");
    assert!(
        is_junction(&src_a).unwrap(),
        "live Junction must stay intact"
    );
    assert_eq!(
        fs::read(dst_a.join("after_crash_new.txt")).unwrap(),
        b"critical new user data",
        "new writes in target MUST NEVER be overwritten or deleted"
    );

    // Case B: Suppose `<source>` is already a real directory (post-swap) while `<target>` diverged
    // from baseline before cleanup -> recovery MUST preserve both copies and fail safely.
    remove_junction(&src_a).unwrap();
    fs::rename(&restore_staging_a, &src_a).unwrap();
    let err_b = mgr
        .recover_interrupted(
            &mut store,
            &mig_a.entry.id,
            RecoveryStrategy::Rollback,
            &JunctionMigrateOptions::default(),
        )
        .unwrap_err();
    assert_eq!(err_b.code(), "junction_recovery_failed");
    assert!(
        dst_a.join("after_crash_new.txt").is_file(),
        "diverged target must be preserved on disk for manual reconciliation"
    );
    assert!(
        src_a.is_dir(),
        "restored source copy must also remain intact"
    );
}
