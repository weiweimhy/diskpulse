use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use core_actions::{
    create_junction, discover_onedrive_sync_roots_with, execute_onedrive_dehydrate_with,
    is_onedrive_excluded_filename_or_ext, ActionError, ActionKind, CfPinState,
    CfPlaceholderStateFlags, CfRuntimeError, CloudFilterRuntime, MockCfFileBehavior,
    MockCloudFilterRuntime, OneDriveAccountKind, OneDriveDehydrateRequest,
    OneDriveFileOutcomeStatus, PathGuard, ProtectedCategory, WindowsCloudFilterRuntime,
    ONEDRIVE_PENDING_ASYNC_NOTICE, ONEDRIVE_WIN_ATTR_ENCRYPTED, ONEDRIVE_WIN_ATTR_PINNED,
    ONEDRIVE_WIN_ATTR_READONLY, ONEDRIVE_WIN_ATTR_SYSTEM,
};

fn unique_sandbox(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("dp_e52a_it_{tag}_{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::canonicalize(&dir)
        .ok()
        .and_then(|p| {
            p.to_str()
                .map(|s| PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(s)))
        })
        .unwrap_or(dir)
}

#[test]
fn action_kind_dehydrate_serializes_cleanly_and_protects_business_onedrive() {
    let serialized = serde_json::to_string(&ActionKind::Dehydrate).unwrap();
    assert_eq!(serialized, "\"dehydrate\"");
    let roundtrip: ActionKind = serde_json::from_str(&serialized).unwrap();
    assert_eq!(roundtrip, ActionKind::Dehydrate);

    let guard = PathGuard::from_user_profile(r"C:\Users\Alice");
    let biz_file = r"C:\Users\Alice\OneDrive - Contoso\Archive\dataset.tar";

    // Business OneDrive file is still hard-blocked for Delete / Junction / Compress.
    assert_eq!(
        guard
            .check_delete_violation(biz_file)
            .unwrap()
            .unwrap()
            .category,
        ProtectedCategory::OneDriveRoot
    );
    assert_eq!(
        guard
            .check_junction_violation(biz_file)
            .unwrap()
            .unwrap()
            .category,
        ProtectedCategory::OneDriveRoot
    );
    assert_eq!(
        guard
            .check_compress_violation(biz_file)
            .unwrap()
            .unwrap()
            .category,
        ProtectedCategory::OneDriveRoot
    );
    // Allowed lexically for Dehydrate (runtime CfGetSyncRootInfoByPath still required on disk).
    assert!(guard.check_dehydrate_violation(biz_file).unwrap().is_none());

    // Non-OneDrive clouds & other user's OneDrive MUST be blocked for Dehydrate.
    for blocked in [
        r"C:\Users\Alice\Dropbox\doc.pdf",
        r"C:\Users\Alice\iCloudDrive\photo.jpg",
        r"C:\Users\Alice\AppData\Local\Google\DriveFS\123\content.bin",
        r"C:\Users\Bob\OneDrive\Docs\secret.pdf",
        r"C:\Users\Alice\OneDrive - Contoso",
        r"C:\Users\Alice\OneDriveBackup\file.bin",
        r"D:\Games\game.pak",
        r"C:\Windows\Temp\x.tmp",
        r"\\server\share\OneDrive\file.bin",
    ] {
        let res = guard.ensure_dehydrate_allowed(blocked);
        assert!(
            res.is_err(),
            "expected ActionKind::Dehydrate to reject '{blocked}'"
        );
    }
}

#[test]
fn junction_inside_onedrive_cannot_escape_sync_root_for_dehydrate() {
    let sandbox = unique_sandbox("junction_escape");
    let profile = sandbox.join("Alice");
    let onedrive = profile.join("OneDrive");
    let outside = sandbox.join("OutsideTarget");
    std::fs::create_dir_all(&onedrive).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let outside_file = outside.join("victim.dat");
    std::fs::write(&outside_file, b"sensitive").unwrap();

    // Place a directory Junction inside OneDrive pointing outside OneDrive.
    let link_dir = onedrive.join("EscapedLink");
    create_junction(&link_dir, &outside).unwrap();
    let escaped_file = link_dir.join("victim.dat");

    let guard = PathGuard::from_user_profile(profile.to_string_lossy())
        .with_onedrive_root(onedrive.to_string_lossy());

    // Lexical check alone sees `...\OneDrive\EscapedLink\victim.dat`,
    // but on-disk check MUST resolve parent real path and reject the escape!
    let err = guard
        .ensure_dehydrate_allowed_on_disk_with(&escaped_file, |_| true)
        .unwrap_err();
    assert!(
        matches!(
            err,
            ActionError::BlacklistBlocked {
                action: ActionKind::Dehydrate,
                category: ProtectedCategory::OneDriveRoot,
                ..
            }
        ),
        "unexpected error: {err:?}"
    );

    let _ = std::fs::remove_dir(&link_dir);
    let _ = std::fs::remove_dir_all(&sandbox);
}

#[test]
fn excludes_all_spec_risky_extensions_and_system_encrypted_files() {
    for risky in [
        r"C:\Users\Alice\OneDrive\mail.pst",
        r"C:\Users\Alice\OneDrive\cache.OST",
        r"C:\Users\Alice\OneDrive\notebook.one",
        r"C:\Users\Alice\OneDrive\Open Notebook.onetoc2",
        r"C:\Users\Alice\OneDrive\app.db",
        r"C:\Users\Alice\OneDrive\data.sqlite",
        r"C:\Users\Alice\OneDrive\data.sqlite3",
        r"C:\Users\Alice\OneDrive\data.sqlite-wal",
        r"C:\Users\Alice\OneDrive\data.sqlite-shm",
        r"C:\Users\Alice\OneDrive\disk.vhdx",
        r"C:\Users\Alice\OneDrive\Desktop.ini",
    ] {
        assert!(
            is_onedrive_excluded_filename_or_ext(Path::new(risky)).is_some(),
            "expected '{risky}' to be excluded"
        );
    }

    for safe in [
        r"C:\Users\Alice\OneDrive\movie.mp4",
        r"C:\Users\Alice\OneDrive\slides.pptx",
        r"C:\Users\Alice\OneDrive\archive.zip",
    ] {
        assert!(
            is_onedrive_excluded_filename_or_ext(Path::new(safe)).is_none(),
            "expected '{safe}' to be allowed"
        );
    }

    let sandbox = unique_sandbox("attr_exclusions");
    let profile = sandbox.join("Alice");
    let onedrive = profile.join("OneDrive");
    std::fs::create_dir_all(&onedrive).unwrap();
    let f_encrypted = onedrive.join("enc.bin");
    let f_sys_ro = onedrive.join("sys_ro.bin");
    let f_non_placeholder = onedrive.join("local_only.bin");
    let f_handle_pinned = onedrive.join("handle_pinned.bin");
    for p in [
        &f_encrypted,
        &f_sys_ro,
        &f_non_placeholder,
        &f_handle_pinned,
    ] {
        std::fs::write(p, b"data").unwrap();
    }

    let guard = PathGuard::from_user_profile(profile.to_string_lossy())
        .with_onedrive_root(onedrive.to_string_lossy());
    let runtime = MockCloudFilterRuntime::new().add_sync_root(onedrive.to_string_lossy(), 11);

    let mut b_enc = MockCfFileBehavior::hydrated_in_sync(5 * 1024 * 1024);
    b_enc.file_attributes |= ONEDRIVE_WIN_ATTR_ENCRYPTED;
    runtime.insert_file(&f_encrypted, b_enc);

    let mut b_sys = MockCfFileBehavior::hydrated_in_sync(5 * 1024 * 1024);
    b_sys.file_attributes |= ONEDRIVE_WIN_ATTR_SYSTEM | ONEDRIVE_WIN_ATTR_READONLY;
    runtime.insert_file(&f_sys_ro, b_sys);

    let mut b_plain = MockCfFileBehavior::hydrated_in_sync(5 * 1024 * 1024);
    b_plain.placeholder_state = CfPlaceholderStateFlags::not_placeholder();
    runtime.insert_file(&f_non_placeholder, b_plain);

    // Attribute has NO pinned bit, but handle-based CfGetPlaceholderInfo reports CF_PIN_STATE_PINNED.
    let mut b_hpin = MockCfFileBehavior::hydrated_in_sync(12 * 1024 * 1024);
    b_hpin.file_attributes &= !ONEDRIVE_WIN_ATTR_PINNED;
    b_hpin.basic_info.pin_state = CfPinState::Pinned;
    runtime.insert_file(&f_handle_pinned, b_hpin);

    let report = execute_onedrive_dehydrate_with(
        &guard,
        &runtime,
        &OneDriveDehydrateRequest {
            file_paths: vec![f_encrypted, f_sys_ro, f_non_placeholder, f_handle_pinned],
            include_pinned: false,
            confirm_unpin_onedrive_files: false,
        },
        None,
        None,
        &mut |_| {},
    )
    .unwrap();

    assert_eq!(report.dehydrated_files, 0);
    assert_eq!(report.pending_async_files, 0);
    assert_eq!(report.skipped_encrypted_or_system, 2);
    assert_eq!(report.skipped_not_in_sync, 1);
    assert_eq!(report.skipped_pinned_protected, 1);
    assert_eq!(report.reclaimed_bytes, 0);
    assert_eq!(report.pending_async_bytes, 0);
    assert!(report.user_notice.is_none());

    let _ = std::fs::remove_dir_all(&sandbox);
}

#[test]
fn pure_async_and_partial_async_dehydration_never_inflate_reclaimed_bytes() {
    let sandbox = unique_sandbox("async_honesty");
    let profile = sandbox.join("Alice");
    let onedrive = profile.join("OneDrive");
    std::fs::create_dir_all(&onedrive).unwrap();
    let f_pure_async = onedrive.join("pure_async.iso");
    let f_partial_async = onedrive.join("partial_async.iso");
    std::fs::write(&f_pure_async, b"1").unwrap();
    std::fs::write(&f_partial_async, b"2").unwrap();

    let guard = PathGuard::from_user_profile(profile.to_string_lossy())
        .with_onedrive_root(onedrive.to_string_lossy());
    let runtime = MockCloudFilterRuntime::new().add_sync_root(onedrive.to_string_lossy(), 88);

    // Pure background async: CfDehydratePlaceholder succeeds or defers, physical size stays 200 MiB.
    let mut pure = MockCfFileBehavior::hydrated_in_sync(200 * 1024 * 1024);
    pure.physical_bytes_after = 200 * 1024 * 1024;
    runtime.insert_file(&f_pure_async, pure);

    // Partial immediate drop: 100 MiB -> 60 MiB on disk (40 MiB reclaimed, 60 MiB pending async).
    let mut partial = MockCfFileBehavior::hydrated_in_sync(100 * 1024 * 1024);
    partial.physical_bytes_after = 60 * 1024 * 1024;
    runtime.insert_file(&f_partial_async, partial);

    let report = execute_onedrive_dehydrate_with(
        &guard,
        &runtime,
        &OneDriveDehydrateRequest {
            file_paths: vec![f_pure_async, f_partial_async],
            include_pinned: false,
            confirm_unpin_onedrive_files: false,
        },
        None,
        None,
        &mut |_| {},
    )
    .unwrap();

    assert_eq!(report.dehydrated_files, 0);
    assert_eq!(report.pending_async_files, 2);
    assert_eq!(report.reclaimed_bytes, 40 * 1024 * 1024);
    assert_eq!(report.pending_async_bytes, 260 * 1024 * 1024);
    assert_eq!(
        report.user_notice.as_deref(),
        Some(ONEDRIVE_PENDING_ASYNC_NOTICE)
    );
    assert_eq!(
        report.outcomes[0].status,
        OneDriveFileOutcomeStatus::PendingAsync
    );
    assert_eq!(report.outcomes[0].reclaimed_bytes, 0);
    assert_eq!(report.outcomes[0].pending_async_bytes, 200 * 1024 * 1024);

    let _ = std::fs::remove_dir_all(&sandbox);
}

#[test]
fn discover_sync_roots_deduplicates_and_marks_active_vs_inactive_roots() {
    let runtime = MockCloudFilterRuntime::new().add_sync_root(r"C:\Users\Alice\OneDrive", 101);

    let reg = vec![
        (
            r"C:\Users\Alice\OneDrive".to_string(),
            OneDriveAccountKind::Personal,
            "OneDrive".to_string(),
        ),
        (
            r"D:\Cloud\OneDrive - Stale".to_string(),
            OneDriveAccountKind::Business,
            "OneDrive - Stale".to_string(),
        ),
    ];
    let env = vec![
        ("OneDrive", r"C:\Users\Alice\OneDrive\".to_string()),
        (
            "OneDriveCommercial",
            r"D:\Cloud\OneDrive - Stale".to_string(),
        ),
    ];

    let roots = discover_onedrive_sync_roots_with(&env, &reg, &runtime);
    assert_eq!(roots.len(), 2);
    assert!(roots[0].is_active_cloud_sync_root);
    assert_eq!(roots[0].sync_root_file_id, Some(101));
    assert!(!roots[1].is_active_cloud_sync_root);
    assert_eq!(roots[1].sync_root_file_id, None);
}

#[cfg(windows)]
#[test]
fn real_windows_cf_api_rejects_plain_temp_directory_as_not_sync_root() {
    let sandbox = unique_sandbox("real_cldapi");
    let runtime = WindowsCloudFilterRuntime;
    let res = runtime.get_sync_root_info(&sandbox);
    assert!(
        matches!(res, Err(CfRuntimeError::NotSyncRoot(_))),
        "plain temp dir must not be reported as an active Cloud Filter sync root: {res:?}"
    );
    let _ = std::fs::remove_dir_all(&sandbox);
}
