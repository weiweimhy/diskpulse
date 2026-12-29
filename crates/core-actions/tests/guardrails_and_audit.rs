use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use core_actions::{
    append_audit_log_on_conn, init_audit_schema, is_reparse_point, ActionError, ActionKind,
    ActionPreflight, AuditActionType, AuditLogFilter, AuditLogStore, LockCheckOptions,
    LockInspector, LockingAppType, LockingProcess, MockLockInspector, NewAuditLog, PathGuard,
    ProtectedCategory, WindowsRestartManager,
};
use rusqlite::Connection;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "diskpulse-core-actions-{prefix}-{pid}-{nanos}-{seq}"
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn hardcoded_delete_blacklist_blocks_all_protected_categories_and_evasions() {
    let guard = PathGuard::from_user_profile(r"C:\Users\Alice")
        .with_onedrive_root(r"E:\Cloud\OneDrive - Acme");

    let must_block: &[(&str, ProtectedCategory)] = &[
        (r"C:", ProtectedCategory::VolumeRoot),
        (r"C:\", ProtectedCategory::VolumeRoot),
        (r"D:\", ProtectedCategory::VolumeRoot),
        (r"C:\Windows", ProtectedCategory::WindowsRoot),
        (r"\\?\C:\Windows\", ProtectedCategory::WindowsRoot),
        (r"C:\Windows\Installer", ProtectedCategory::WindowsRoot),
        (
            r"C:\Windows\Installer\patch.msp",
            ProtectedCategory::WindowsRoot,
        ),
        (r"C:\Windows.old", ProtectedCategory::WindowsRoot),
        (
            r"C:\Windows.old\Windows\System32",
            ProtectedCategory::WindowsRoot,
        ),
        (
            r"C:\Windows.old\Users\Alice\Desktop",
            ProtectedCategory::WindowsRoot,
        ),
        (
            r"C:\Windows\System32",
            ProtectedCategory::WindowsCoreSubtree,
        ),
        (
            r"C:\Windows\System32\drivers\etc\hosts",
            ProtectedCategory::WindowsCoreSubtree,
        ),
        (
            r"\\?\C:\Windows\System32\cmd.exe",
            ProtectedCategory::WindowsCoreSubtree,
        ),
        (
            r"\\.\C:\Windows\System32",
            ProtectedCategory::WindowsCoreSubtree,
        ),
        (
            r"\??\C:\Windows.\System32 ",
            ProtectedCategory::WindowsCoreSubtree,
        ),
        (
            r"C:\Users\Alice\AppData\Local\Temp\..\..\..\..\..\Windows\System32",
            ProtectedCategory::WindowsCoreSubtree,
        ),
        (
            r"C:\Windows\SysWOW64\ntdll.dll",
            ProtectedCategory::WindowsCoreSubtree,
        ),
        (
            r"C:\Windows\Boot\EFI",
            ProtectedCategory::WindowsCoreSubtree,
        ),
        (
            r"C:\Windows\Servicing\Packages",
            ProtectedCategory::WindowsCoreSubtree,
        ),
        (
            r"C:\Windows\SystemApps\Shell",
            ProtectedCategory::WindowsCoreSubtree,
        ),
        (r"C:\Windows\WinSxS", ProtectedCategory::WinSxS),
        (r"C:\Windows\WinSxS\amd64_pkg", ProtectedCategory::WinSxS),
        (
            r"C:\Program Files\WindowsApps",
            ProtectedCategory::WindowsApps,
        ),
        (
            r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal",
            ProtectedCategory::WindowsApps,
        ),
        (
            r"C:\Program Files (x86)\WindowsApps\Pkg",
            ProtectedCategory::WindowsApps,
        ),
        (
            r"C:\Users\Alice\AppData\Local\Packages",
            ProtectedCategory::LocalAppDataPackages,
        ),
        (
            r"C:\Users\Alice\AppData\Local\Packages\CanonicalGroupLimited.Ubuntu\LocalState\ext4.vhdx",
            ProtectedCategory::LocalAppDataPackages,
        ),
        (
            r"C:\System Volume Information",
            ProtectedCategory::SystemVolumeInformation,
        ),
        (
            r"D:\System Volume Information\snapshot",
            ProtectedCategory::SystemVolumeInformation,
        ),
        (r"C:\$Recycle.Bin", ProtectedCategory::RecycleBin),
        (
            r"E:\$Recycle.Bin\S-1-5-21-1000",
            ProtectedCategory::RecycleBin,
        ),
        (r"C:\Users\Alice\OneDrive", ProtectedCategory::OneDriveRoot),
        (
            r"C:\Users\Alice\OneDrive\Documents\work.docx",
            ProtectedCategory::OneDriveRoot,
        ),
        (
            r"C:\Users\Alice\OneDrive - Contoso\Projects",
            ProtectedCategory::OneDriveRoot,
        ),
        (
            r"E:\Cloud\OneDrive - Acme\SyncFile.txt",
            ProtectedCategory::OneDriveRoot,
        ),
        (r"E:\Cloud", ProtectedCategory::OneDriveRoot),
        (
            r"C:\Users\Alice\AppData\Local\Google\DriveFS",
            ProtectedCategory::OneDriveRoot,
        ),
        (
            r"C:\Users\Alice\AppData\Local\Google\DriveFS\1024\content_cache",
            ProtectedCategory::OneDriveRoot,
        ),
        (
            r"C:\Users\Alice\AppData\Local\Google",
            ProtectedCategory::OneDriveRoot,
        ),
        (r"C:\Users\Alice\Dropbox", ProtectedCategory::OneDriveRoot),
        (
            r"C:\Users\Alice\Dropbox\Work\spec.pdf",
            ProtectedCategory::OneDriveRoot,
        ),
        (
            r"C:\Users\Alice\iCloudDrive",
            ProtectedCategory::OneDriveRoot,
        ),
        (
            r"C:\Users\Alice\iCloudDrive\Photos\img.jpg",
            ProtectedCategory::OneDriveRoot,
        ),
        (
            r"C:\Users\Bob\Dropbox\secret.docx",
            ProtectedCategory::OneDriveRoot,
        ),
        (
            r"C:\Users\Bob\iCloudDrive\notes.txt",
            ProtectedCategory::OneDriveRoot,
        ),
        (
            r"C:\Users\Bob\AppData\Local\Google\DriveFS\cache",
            ProtectedCategory::OneDriveRoot,
        ),
        (
            r"C:\Users\Bob\AppData\Local\Google",
            ProtectedCategory::OneDriveRoot,
        ),
        (
            r"C:\Users\Alice\AppData\Local\lxss\rootfs",
            ProtectedCategory::WslDirectory,
        ),
        (
            r"C:\Users\Alice\AppData\Local\wsl\ext4.vhdx",
            ProtectedCategory::WslDirectory,
        ),
        (
            r"C:\Users\Alice\AppData\Local\Docker\wsl\disk\docker_data.vhdx",
            ProtectedCategory::WslDirectory,
        ),
        (
            r"C:\Users\Alice\AppData\Local\Docker",
            ProtectedCategory::WslDirectory,
        ),
        (r"C:\hiberfil.sys", ProtectedCategory::SystemCoreFile),
        (r"C:\pagefile.sys", ProtectedCategory::SystemCoreFile),
        (r"C:\swapfile.sys", ProtectedCategory::SystemCoreFile),
        (r"C:\bootmgr", ProtectedCategory::SystemCoreFile),
        (r"C:\BOOTNXT", ProtectedCategory::SystemCoreFile),
        (r"C:\Users", ProtectedCategory::StructuralRoot),
        (r"C:\Users\Alice", ProtectedCategory::StructuralRoot),
        (r"C:\Users\Alice\AppData", ProtectedCategory::StructuralRoot),
        (
            r"C:\Users\Alice\AppData\Local",
            ProtectedCategory::StructuralRoot,
        ),
        (
            r"C:\Users\Alice\AppData\Roaming",
            ProtectedCategory::StructuralRoot,
        ),
        (r"C:\ProgramData", ProtectedCategory::StructuralRoot),
        (r"C:\Program Files", ProtectedCategory::StructuralRoot),
        (r"C:\Program Files (x86)", ProtectedCategory::StructuralRoot),
    ];

    for (path, expected_category) in must_block {
        let violation = guard
            .check_delete_violation(path)
            .unwrap_or_else(|e| panic!("expected canonical check for '{path}', got err: {e}"))
            .unwrap_or_else(|| panic!("expected Delete blacklist to block '{path}'"));
        assert_eq!(
            violation.category, *expected_category,
            "unexpected category for '{path}'"
        );
        let err = guard.ensure_delete_allowed(path).unwrap_err();
        assert_eq!(err.code(), "blacklist_blocked");
    }

    // Valid cache / non-core targets must be allowed.
    for safe_path in [
        r"C:\Users\Alice\AppData\Local\uv\cache",
        r"C:\Users\Alice\.cargo\registry\cache",
        r"C:\Windows\Temp\installer_old.tmp",
        r"C:\Windows\Logs\CBS\CbsPersist.cab",
        r"C:\Windows\SoftwareDistribution\Download\abc",
        r"C:\Users\Alice\AppData\Local\Docker\log",
        r"C:\Users\Alice\AppData\Local\Google\Chrome\User Data\Default\Cache\Cache_Data",
        r"E:\Cloud\OtherCache",
        r"D:\DevCache\pip",
    ] {
        assert!(
            guard.ensure_delete_allowed(safe_path).is_ok(),
            "expected safe path '{safe_path}' to pass delete guardrail"
        );
    }
}

#[test]
fn junction_forbidden_list_blocks_entire_windows_subtree_and_unsafe_pairs() {
    let guard = PathGuard::from_user_profile(r"C:\Users\Alice");

    for forbidden in [
        r"C:\Windows",
        r"C:\Windows\Installer",
        r"C:\Windows.old",
        r"C:\Windows.old\Users\Alice",
        r"C:\Windows\Temp",
        r"C:\Windows\Logs\CBS",
        r"C:\Windows\SoftwareDistribution\Download",
        r"C:\Windows\System32",
        r"C:\Windows\WinSxS",
        r"C:\Program Files\WindowsApps",
        r"C:\Users\Alice\AppData\Local\Packages",
        r"C:\Users\Alice\AppData\Local\Packages\AppA\LocalCache",
        r"C:\System Volume Information",
        r"D:\$Recycle.Bin",
        r"C:\Users\Alice\OneDrive\Docs",
        r"C:\Users\Alice\OneDrive - Org\Docs",
        r"C:\Users\Alice\AppData\Local\Google\DriveFS",
        r"C:\Users\Alice\AppData\Local\Google",
        r"C:\Users\Alice\Dropbox",
        r"C:\Users\Alice\Dropbox\Work",
        r"C:\Users\Alice\iCloudDrive",
        r"C:\Users\Alice\iCloudDrive\Photos",
        r"C:\Users\Bob\Dropbox\Sync",
        r"C:\Users\Bob\iCloudDrive",
        r"C:\Users\Bob\AppData\Local\Google\DriveFS",
        r"C:\Users\Alice\AppData\Local\Docker\wsl",
        r"C:\Users\Alice\AppData\Local\Docker",
        r"C:\Users\Alice\AppData\Local\lxss",
        r"C:\Users\Alice",
        r"C:\Users\Alice\AppData\Local",
        r"C:\",
    ] {
        let err = guard
            .ensure_junction_allowed(forbidden)
            .expect_err(&format!(
                "expected Junction blacklist to block '{forbidden}'"
            ));
        assert_eq!(
            err.code(),
            "junction_forbidden",
            "wrong error code for '{forbidden}'"
        );
        assert!(matches!(
            err,
            ActionError::BlacklistBlocked {
                action: ActionKind::Junction,
                ..
            }
        ));
    }

    // Pair validation: safe cross-drive pair succeeds.
    let (src, dst) = guard
        .validate_junction_pair(r"C:\Users\Alice\AppData\Local\uv\cache", r"D:\DevCache\uv")
        .expect("valid cross-drive junction pair");
    assert_eq!(src, r"c:\users\alice\appdata\local\uv\cache");
    assert_eq!(dst, r"d:\devcache\uv");

    // Identical paths, ancestor/descendant loops, UNC shares, and protected target must all fail.
    assert!(matches!(
        guard.validate_junction_pair(r"C:\Cache\a", r"C:\Cache\a"),
        Err(ActionError::InvalidJunctionPair { .. })
    ));
    assert!(matches!(
        guard.validate_junction_pair(r"C:\Cache\a", r"C:\Cache\a\sub"),
        Err(ActionError::InvalidJunctionPair { .. })
    ));
    assert!(matches!(
        guard.validate_junction_pair(r"C:\Cache\a\sub", r"C:\Cache\a"),
        Err(ActionError::InvalidJunctionPair { .. })
    ));
    assert!(matches!(
        guard.validate_junction_pair(r"\\server\share\a", r"D:\Moved\a"),
        Err(ActionError::InvalidJunctionPair { .. })
    ));
    assert!(matches!(
        guard.validate_junction_pair(r"C:\Cache\a", r"\\server\share\a"),
        Err(ActionError::InvalidJunctionPair { .. })
    ));
    assert!(matches!(
        guard.validate_junction_pair(r"C:\Cache\a", r"D:\$Recycle.Bin\a"),
        Err(ActionError::BlacklistBlocked {
            action: ActionKind::Junction,
            category: ProtectedCategory::RecycleBin,
            ..
        })
    ));
}

#[cfg(windows)]
#[test]
fn on_disk_reparse_point_guards_reject_existing_junction_and_symlink_bypass() {
    struct JunctionGuard(PathBuf);
    impl Drop for JunctionGuard {
        fn drop(&mut self) {
            // Removes ONLY the reparse point directory entry itself, never recursing into target.
            let _ = fs::remove_dir(&self.0);
        }
    }

    let tmp = TempDirGuard::new("reparse-guard");
    let guard = PathGuard::from_current_process();

    let real_src = tmp.path().join("real_src");
    let dst_dir = tmp.path().join("moved_dst");
    let junction_to_src = tmp.path().join("existing_junction");
    let junction_to_sys32 = tmp.path().join("tricky_sys32_link");
    fs::create_dir_all(&real_src).unwrap();

    // Create a local NTFS Junction via native Win32 FSCTL (works without admin rights on Windows).
    core_actions::create_junction(&junction_to_src, &real_src).expect("create local test junction");
    let _src_link_guard = JunctionGuard(junction_to_src.clone());

    assert!(!is_reparse_point(&real_src).unwrap());
    assert!(is_reparse_point(&junction_to_src).unwrap());

    // Junction preflight must reject a source that is already a Junction/reparse point.
    let err = guard
        .ensure_junction_pair_allowed_on_disk(&junction_to_src, &dst_dir)
        .expect_err("existing junction source must be rejected");
    assert!(matches!(err, ActionError::InvalidJunctionPair { .. }));

    // A regular non-reparse directory passes on-disk Junction preflight.
    assert!(guard
        .ensure_junction_pair_allowed_on_disk(&real_src, &dst_dir)
        .is_ok());

    // Create a Junction pointing to C:\Windows\System32 and verify on-disk delete guard catches it.
    let sys32 = Path::new(r"C:\Windows\System32");
    if sys32.exists() && core_actions::create_junction(&junction_to_sys32, sys32).is_ok() {
        let _sys32_link_guard = JunctionGuard(junction_to_sys32.clone());
        let bypass_target = junction_to_sys32.join("drivers");
        let blocked = guard
            .ensure_delete_allowed_on_disk(&bypass_target)
            .expect_err("symlink/junction alias into System32 must be blocked");
        assert!(matches!(
            blocked,
            ActionError::BlacklistBlocked {
                category: ProtectedCategory::WindowsCoreSubtree,
                ..
            }
        ));
    }
}

#[cfg(windows)]
#[test]
fn windows_restart_manager_detects_real_file_and_directory_locks() {
    let tmp = TempDirGuard::new("rm-lock");
    let nested = tmp.path().join("subdir");
    fs::create_dir_all(&nested).unwrap();

    let locked_file = nested.join("active.dat");
    {
        let mut f = fs::File::create(&locked_file).unwrap();
        f.write_all(b"diskpulse restart manager lock test payload")
            .unwrap();
        f.flush().unwrap();
    }

    let rm = WindowsRestartManager::new();
    let opts = LockCheckOptions::default();

    // 1. Unlocked file and directory report 0 locking processes.
    let unlocked_file_report = rm.inspect_path(&locked_file, &opts).unwrap();
    assert!(!unlocked_file_report.is_locked());
    assert_eq!(unlocked_file_report.scanned_file_count, 1);
    assert!(unlocked_file_report.ensure_unlocked().is_ok());

    let unlocked_dir_report = rm.inspect_path(tmp.path(), &opts).unwrap();
    assert!(!unlocked_dir_report.is_locked());
    assert_eq!(unlocked_dir_report.scanned_file_count, 1);

    // 2. Open an active file handle in this process; Restart Manager must detect our PID
    //    on BOTH the direct file and the parent directory scan.
    let my_pid = std::process::id();
    let open_handle = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&locked_file)
        .expect("open test file to hold OS handle");

    let locked_file_report = rm.inspect_path(&locked_file, &opts).unwrap();
    assert!(
        locked_file_report.is_locked(),
        "expected Restart Manager to detect open handle on file"
    );
    assert!(
        locked_file_report.processes.iter().any(|p| p.pid == my_pid),
        "expected current test PID {my_pid} in locking processes: {:?}",
        locked_file_report.processes
    );
    let my_proc = locked_file_report
        .processes
        .iter()
        .find(|p| p.pid == my_pid)
        .unwrap();
    assert!(
        my_proc.executable_path.is_some(),
        "expected executable_path enrichment for current process"
    );
    assert!(matches!(
        locked_file_report.ensure_unlocked(),
        Err(ActionError::LockedByProcesses { .. })
    ));

    let locked_dir_report = rm.inspect_path(tmp.path(), &opts).unwrap();
    assert!(
        locked_dir_report.is_locked(),
        "expected Restart Manager directory check to detect locked nested file"
    );
    assert!(locked_dir_report.processes.iter().any(|p| p.pid == my_pid));

    // When `include_self_process == false`, our own PID is filtered out.
    let no_self_opts = LockCheckOptions {
        include_self_process: false,
        ..LockCheckOptions::default()
    };
    let filtered_report = rm.inspect_path(&locked_file, &no_self_opts).unwrap();
    assert!(!filtered_report.processes.iter().any(|p| p.pid == my_pid));

    // 3. Release handle -> lock clears immediately.
    drop(open_handle);
    let after_release = rm.inspect_path(&locked_file, &opts).unwrap();
    assert!(
        !after_release.is_locked(),
        "expected lock to clear after handle close, still saw: {:?}",
        after_release.processes
    );

    // 4. Non-existent path returns `PathNotFound`.
    let missing = tmp.path().join("does-not-exist.bin");
    assert!(matches!(
        rm.inspect_path(&missing, &opts),
        Err(ActionError::PathNotFound { .. })
    ));
}

#[test]
fn audit_log_store_is_append_only_immutable_and_supports_filtered_queries() {
    let tmp = TempDirGuard::new("audit-db");
    let db_path = tmp.path().join("diskpulse.db");

    {
        let mut store = AuditLogStore::open(&db_path).expect("open audit_logs sqlite");

        let e1 = store
            .append(
                &NewAuditLog::success(
                    AuditActionType::QuarantineMove,
                    r"C:\Users\Alice\AppData\Local\uv\cache",
                    "moved to D:\\.DiskPulseQuarantine\\item-1",
                    1_500_000_000,
                )
                .with_created_at(1_700_000_001_000),
            )
            .unwrap();
        assert_eq!(e1.id, 1);

        let e2 = store
            .append(
                &NewAuditLog::failure(
                    AuditActionType::GuardBlocked,
                    r"C:\Windows\System32",
                    "blocked Delete on protected OS subtree",
                )
                .with_created_at(1_700_000_002_000),
            )
            .unwrap();
        assert_eq!(e2.id, 2);

        let e3 = store
            .append(
                &NewAuditLog::success(
                    AuditActionType::CommandExec,
                    r"C:\Users\Alice\AppData\Local\Docker\wsl\disk\docker_data.vhdx",
                    "CompactVirtualDisk reclaimed sparse blocks",
                    8_000_000_000,
                )
                .with_created_at(1_700_000_003_000),
            )
            .unwrap();
        assert_eq!(e3.id, 3);

        // Enforce database-level immutability: raw SQL UPDATE and DELETE must abort!
        let update_err = store
            .connection()
            .execute("UPDATE audit_logs SET detail = 'tampered' WHERE id = 1", [])
            .expect_err("UPDATE on immutable audit_logs must be aborted by SQLite trigger");
        assert!(
            update_err
                .to_string()
                .contains("audit_logs is append-only and immutable"),
            "unexpected UPDATE error: {update_err}"
        );

        let delete_err = store
            .connection()
            .execute("DELETE FROM audit_logs WHERE id = 1", [])
            .expect_err("DELETE on immutable audit_logs must be aborted by SQLite trigger");
        assert!(
            delete_err
                .to_string()
                .contains("audit_logs is append-only and immutable"),
            "unexpected DELETE error: {delete_err}"
        );

        // Verify original row is intact and count is unchanged.
        assert_eq!(store.count().unwrap(), 3);
        let fetched = store.get(1).unwrap().unwrap();
        assert_eq!(fetched.detail, "moved to D:\\.DiskPulseQuarantine\\item-1");

        // Verify summary aggregates reclaimed bytes ONLY for successful entries.
        let summary = store.summary().unwrap();
        assert_eq!(summary.total_entries, 3);
        assert_eq!(summary.success_count, 2);
        assert_eq!(summary.failure_count, 1);
        assert_eq!(summary.total_reclaimed_bytes, 9_500_000_000);

        // Verify newest-first ordering and filters (including Windows backslash target search).
        let all = store.list(&AuditLogFilter::default()).unwrap();
        assert_eq!(all.iter().map(|e| e.id).collect::<Vec<_>>(), vec![3, 2, 1]);

        let blocked_only = store
            .list(&AuditLogFilter {
                action_type: Some(AuditActionType::GuardBlocked),
                success: Some(false),
                ..AuditLogFilter::default()
            })
            .unwrap();
        assert_eq!(blocked_only.len(), 1);
        assert_eq!(blocked_only[0].id, 2);

        let target_filtered = store
            .list(&AuditLogFilter {
                target_contains: Some(r"LOCAL\UV\CACHE".to_string()),
                ..AuditLogFilter::default()
            })
            .unwrap();
        assert_eq!(target_filtered.len(), 1);
        assert_eq!(target_filtered[0].id, 1);

        let paged = store
            .list(&AuditLogFilter {
                since_ms: Some(1_700_000_001_500),
                until_ms: Some(1_700_000_003_000),
                limit: Some(1),
                offset: Some(1),
                ..AuditLogFilter::default()
            })
            .unwrap();
        assert_eq!(paged.len(), 1);
        assert_eq!(paged[0].id, 2);

        // Validation rejects empty target, empty action_type, or negative timestamp.
        assert!(matches!(
            store.append(&NewAuditLog::failure(
                AuditActionType::GuardBlocked,
                "   ",
                "bad"
            )),
            Err(ActionError::InvalidAuditEntry { .. })
        ));
        assert!(matches!(
            store.append(&NewAuditLog::failure(
                AuditActionType::Custom("".into()),
                r"C:\x",
                "bad"
            )),
            Err(ActionError::InvalidAuditEntry { .. })
        ));
        assert!(matches!(
            store.append(
                &NewAuditLog::failure(AuditActionType::GuardBlocked, r"C:\x", "bad")
                    .with_created_at(-1)
            ),
            Err(ActionError::InvalidAuditEntry { .. })
        ));
    }

    // Reopen persisted file-backed DB and confirm rows & triggers survive restart.
    let reopened = AuditLogStore::open(&db_path).expect("reopen audit_logs sqlite");
    assert_eq!(reopened.count().unwrap(), 3);
    assert!(reopened
        .connection()
        .execute("DELETE FROM audit_logs", [])
        .is_err());
}

#[test]
fn audit_log_connection_helpers_participate_in_shared_sqlite_transactions() {
    let mut conn = Connection::open_in_memory().unwrap();
    init_audit_schema(&conn).unwrap();

    // Rolled-back transaction leaves zero audit rows.
    {
        let tx = conn.transaction().unwrap();
        append_audit_log_on_conn(
            &tx,
            &NewAuditLog::success(AuditActionType::JunctionMigrate, r"C:\a", "staged", 1024),
        )
        .unwrap();
        tx.rollback().unwrap();
    }
    let count_after_rollback: i64 = conn
        .query_row("SELECT COUNT(*) FROM audit_logs", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count_after_rollback, 0);

    // Committed transaction persists audit row atomically.
    {
        let tx = conn.transaction().unwrap();
        let entry = append_audit_log_on_conn(
            &tx,
            &NewAuditLog::success(AuditActionType::JunctionMigrate, r"C:\a", "active", 2048),
        )
        .unwrap();
        assert_eq!(entry.id, 1);
        tx.commit().unwrap();
    }
    let count_after_commit: i64 = conn
        .query_row("SELECT COUNT(*) FROM audit_logs", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count_after_commit, 1);
}

#[test]
fn composed_action_preflight_records_guard_and_lock_blocks_to_immutable_audit() {
    let tmp = TempDirGuard::new("preflight-audit");
    let safe_dir = tmp.path().join("uv-cache");
    let target_dir = tmp.path().join("moved-uv-cache");
    fs::create_dir_all(&safe_dir).unwrap();
    fs::write(safe_dir.join("wheel.whl"), b"demo").unwrap();

    let guard = PathGuard::from_current_process();
    let mut audit = AuditLogStore::open_in_memory().unwrap();

    // 1. Blacklist block is audited as `guard_blocked`.
    let unlocked_mock = MockLockInspector::unlocked();
    let preflight = ActionPreflight::new(&guard, &unlocked_mock);
    let err = preflight
        .check_delete(Path::new(r"C:\Windows\System32"), Some(&mut audit))
        .unwrap_err();
    assert_eq!(err.code(), "blacklist_blocked");

    // 2. Active process lock block is audited as `lock_check_blocked`.
    let locked_mock = MockLockInspector::locked_with(vec![LockingProcess {
        pid: 4242,
        process_start_time_100ns: 123456,
        app_name: "Code.exe".to_string(),
        service_short_name: None,
        app_type: LockingAppType::MainWindow,
        session_id: 1,
        restartable: true,
        executable_path: Some(r"C:\Program Files\Microsoft VS Code\Code.exe".to_string()),
    }]);
    let locked_preflight = ActionPreflight::new(&guard, &locked_mock);
    let lock_err = locked_preflight
        .check_junction_move(&safe_dir, &target_dir, Some(&mut audit))
        .unwrap_err();
    assert_eq!(lock_err.code(), "locked_by_processes");

    // 3. Safe unlocked path passes both delete & junction preflight without writing failure rows.
    let pass_del = preflight.check_delete(&safe_dir, Some(&mut audit)).unwrap();
    assert!(!pass_del.lock_report.is_locked());

    let pass_junc = preflight
        .check_junction_move(&safe_dir, &target_dir, Some(&mut audit))
        .unwrap();
    assert!(pass_junc.canonical_target.is_some());

    // Confirm exactly 2 immutable block records were persisted.
    let logs = audit.list(&AuditLogFilter::default()).unwrap();
    assert_eq!(logs.len(), 2);
    assert_eq!(logs[0].action_type, AuditActionType::LockCheckBlocked);
    assert!(!logs[0].success);
    assert_eq!(logs[1].action_type, AuditActionType::GuardBlocked);
    assert!(!logs[1].success);
}

#[test]
fn unc_admin_shares_and_remote_shares_cannot_bypass_path_guard() {
    let guard = PathGuard::from_user_profile(r"C:\Users\Alice");

    for admin_unc in [
        r"\\localhost\C$\Windows\System32",
        r"\\127.0.0.1\C$\Windows\System32\cmd.exe",
        r"\\?\UNC\localhost\C$\Windows\WinSxS",
        r"\\localhost\admin$\System32",
        r"\\localhost\C$\Users\Alice\AppData\Local\Packages\SomeApp",
    ] {
        let del_err = guard
            .ensure_delete_allowed(admin_unc)
            .expect_err(&format!("delete must block admin share '{admin_unc}'"));
        assert!(
            matches!(
                del_err,
                ActionError::BlacklistBlocked {
                    action: ActionKind::Delete,
                    ..
                }
            ),
            "expected BlacklistBlocked for '{admin_unc}', got {del_err:?}"
        );

        let jnc_err = guard
            .ensure_junction_allowed(admin_unc)
            .expect_err(&format!("junction must block admin share '{admin_unc}'"));
        assert!(
            matches!(
                jnc_err,
                ActionError::BlacklistBlocked {
                    action: ActionKind::Junction,
                    ..
                }
            ),
            "expected BlacklistBlocked for '{admin_unc}', got {jnc_err:?}"
        );
    }

    // Ordinary remote UNC shares must also fail closed for destructive deletion.
    let remote_err = guard
        .ensure_delete_allowed(r"\\fileserver\share\cache")
        .expect_err("remote UNC share must fail closed for delete");
    assert!(matches!(remote_err, ActionError::InvalidPath { .. }));
}

#[test]
fn rev_r1_025_windows_subtree_default_deny_and_narrow_cache_whitelist() {
    let guard = PathGuard::from_user_profile(r"C:\Users\Alice");

    // Non-whitelisted C:\Windows subtrees & binaries MUST be blocked from deletion/quarantine.
    for protected in [
        r"C:\Windows",
        r"C:\Windows\Installer",
        r"C:\Windows\Installer\12345.msi",
        r"C:\Windows\SystemResources",
        r"C:\Windows\Microsoft.NET\Framework64",
        r"C:\Windows\assembly",
        r"C:\Windows\INF",
        r"C:\Windows\Fonts",
        r"C:\Windows\SoftwareDistribution",
        r"C:\Windows\SoftwareDistribution\DataStore",
        r"C:\Windows\SoftwareDistribution\DataStore\DataStore.edb",
        r"C:\Windows\Logs",
        r"C:\Windows\explorer.exe",
        r"\\127.0.0.1\C$\Windows\Installer",
        r"\\localhost\admin$\Microsoft.NET",
    ] {
        let err = guard
            .ensure_delete_allowed(protected)
            .expect_err(&format!("REV-R1-025: delete must block '{protected}'"));
        assert!(
            matches!(
                err,
                ActionError::BlacklistBlocked {
                    action: ActionKind::Delete,
                    ..
                }
            ),
            "expected BlacklistBlocked(Delete) for '{protected}', got {err:?}"
        );
    }

    // Exact 7 narrow Windows cache paths (aligned with core-rules REV-R1-012) MUST remain
    // delete-allowed while staying Junction-forbidden.
    for allowed_cache in [
        r"C:\Windows\Temp",
        r"C:\Windows\Temp\stale.tmp",
        r"C:\Windows\Minidump",
        r"C:\Windows\Minidump\crash.dmp",
        r"C:\Windows\MEMORY.DMP",
        r"C:\Windows\Logs\CBS",
        r"C:\Windows\Logs\CBS\CBS.log",
        r"C:\Windows\Logs\DISM",
        r"C:\Windows\Logs\DISM\dism.log",
        r"C:\Windows\SoftwareDistribution\Download",
        r"C:\Windows\SoftwareDistribution\Download\abc",
        r"C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache",
        r"C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache\chunk.bin",
    ] {
        guard
            .ensure_delete_allowed(allowed_cache)
            .unwrap_or_else(|e| {
                panic!("narrow cache '{allowed_cache}' should be delete-allowed: {e}")
            });
        let jnc_err = guard
            .ensure_junction_allowed(allowed_cache)
            .expect_err(&format!("junction must still block '{allowed_cache}'"));
        assert!(matches!(
            jnc_err,
            ActionError::BlacklistBlocked {
                action: ActionKind::Junction,
                ..
            }
        ));
    }
}

#[test]
fn rev_r1_035_multi_account_user_profiles_and_protected_subtrees_blocked() {
    let guard = PathGuard::from_user_profile(r"C:\Users\Alice");

    for protected in [
        r"C:\Users\Default",
        r"C:\Users\Default\AppData\Local\Temp\x",
        r"C:\Users\Default User",
        r"C:\Users\All Users",
        r"C:\Users\Bob",
        r"C:\Users\Bob\AppData",
        r"C:\Users\Bob\AppData\Local",
        r"C:\Users\Bob\AppData\Local\Packages",
        r"C:\Users\Bob\AppData\Local\Packages\Microsoft.WindowsStore_8wekyb3d8bbwe",
        r"C:\Users\Bob\OneDrive",
        r"C:\Users\Bob\OneDrive\Documents",
        r"C:\Users\Bob\OneDrive - Contoso\Work",
        r"C:\Users\Bob\AppData\Local\Docker",
        r"C:\Users\Bob\AppData\Local\Docker\wsl\disk\docker_data.vhdx",
        r"C:\Users\Bob\AppData\Local\lxss",
        r"C:\Users\Bob\AppData\Local\wsl",
        r"\\127.0.0.1\C$\Users\Bob\AppData\Local\Packages\Foo",
    ] {
        let del_err = guard
            .ensure_delete_allowed(protected)
            .expect_err(&format!("REV-R1-035: delete must block '{protected}'"));
        assert!(
            matches!(
                del_err,
                ActionError::BlacklistBlocked {
                    action: ActionKind::Delete,
                    ..
                }
            ),
            "expected BlacklistBlocked(Delete) for '{protected}', got {del_err:?}"
        );

        let jnc_err = guard
            .ensure_junction_allowed(protected)
            .expect_err(&format!("REV-R1-035: junction must block '{protected}'"));
        assert!(
            matches!(
                jnc_err,
                ActionError::BlacklistBlocked {
                    action: ActionKind::Junction,
                    ..
                }
            ),
            "expected BlacklistBlocked(Junction) for '{protected}', got {jnc_err:?}"
        );
    }

    // Non-protected cache under another user's Temp stays allowed.
    guard
        .ensure_delete_allowed(r"C:\Users\Bob\AppData\Local\Temp\stale_cache")
        .expect("non-protected Temp cache under another user should stay allowed");
}

#[test]
fn audit_log_count_filtered_matches_where_predicates_and_ignores_pagination() {
    let mut store = AuditLogStore::open_in_memory().unwrap();
    store
        .append(
            &NewAuditLog::success(
                AuditActionType::QuarantineMove,
                r"C:\Users\Alice\AppData\Local\uv\cache",
                "moved to D:",
                1024,
            )
            .with_created_at(1_000),
        )
        .unwrap();
    store
        .append(
            &NewAuditLog::success(
                AuditActionType::QuarantineMove,
                r"C:\Users\Alice\AppData\Local\npm-cache",
                "moved to D:",
                2048,
            )
            .with_created_at(2_000),
        )
        .unwrap();
    store
        .append(
            &NewAuditLog::failure(
                AuditActionType::GuardBlocked,
                r"C:\Windows\System32",
                "blocked",
            )
            .with_created_at(3_000),
        )
        .unwrap();
    store
        .append(
            &NewAuditLog::success(
                AuditActionType::EnvRedirect,
                r"UV_CACHE_DIR=D:\DevCache\uv",
                "redirected",
                0,
            )
            .with_created_at(4_000),
        )
        .unwrap();

    assert_eq!(store.count().unwrap(), 4);
    assert_eq!(store.count_filtered(&AuditLogFilter::default()).unwrap(), 4);

    // Action filter + limit/offset must ignore pagination when counting
    let f_action = AuditLogFilter {
        action_type: Some(AuditActionType::QuarantineMove),
        limit: Some(1),
        offset: Some(1),
        ..Default::default()
    };
    assert_eq!(store.count_filtered(&f_action).unwrap(), 2);
    assert_eq!(store.list(&f_action).unwrap().len(), 1);

    // Success + case-insensitive substring filter
    let f_sub = AuditLogFilter {
        success: Some(true),
        target_contains: Some("UV".to_string()),
        limit: Some(1),
        offset: Some(0),
        ..Default::default()
    };
    assert_eq!(store.count_filtered(&f_sub).unwrap(), 2);

    // Time window filter
    let f_time = AuditLogFilter {
        since_ms: Some(1_500),
        until_ms: Some(3_500),
        ..Default::default()
    };
    assert_eq!(store.count_filtered(&f_time).unwrap(), 2);
}
