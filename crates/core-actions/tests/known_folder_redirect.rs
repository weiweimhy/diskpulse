use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use core_actions::{
    abort_staged_known_folder_copy_with, commit_known_folder_redirect_with,
    execute_known_folder_redirect_with, preflight_known_folder_redirect_with, probe_known_folders,
    rollback_known_folder_relocation_with, stage_known_folder_copy_with, KnownFolderDeps,
    KnownFolderId, KnownFolderRedirectMode, KnownFolderRedirectRequest, KnownFolderRedirectionCaps,
    KnownFolderRollbackOptions, KnownFolderRuntime, KnownFolderRuntimeError,
    KnownFolderTargetPolicy, MockKnownFolderRuntime, MockLockInspector, MockVolumeProbe, PathGuard,
    RelocationKind, RelocationLedgerStore, RelocationStatus, VolumeCandidate, KF_CAP_ALLOW_ALL,
    KF_CAP_DENY_PERMISSIONS, KF_CAP_DENY_POLICY_REDIRECTED,
};
use core_protocol::{CancelToken, UserContext};

fn unique_sandbox(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("dp_kf_integ_{tag}_{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn sandbox_guard(sandbox: &Path) -> PathGuard {
    let profile = sandbox.join("Users").join("Alice");
    let local = profile.join("AppData").join("Local");
    fs::create_dir_all(&local).unwrap();
    PathGuard::from_user_context(&UserContext {
        user_sid: "S-1-5-21-100-200-300-1001".to_string(),
        user_profile: profile.display().to_string(),
        local_app_data: local.display().to_string(),
        username: Some("Alice".to_string()),
        user_env_overrides: BTreeMap::new(),
    })
}

fn drive_of(path: &Path) -> String {
    let s = path.display().to_string();
    format!("{}:", s.chars().next().unwrap().to_ascii_uppercase())
}

fn same_drive_policy() -> KnownFolderTargetPolicy {
    KnownFolderTargetPolicy {
        require_non_system_drive: false,
        system_drive_override: Some("C:".to_string()),
    }
}

#[test]
fn real_windows_com_sta_probe_known_folders_reads_all_six_safely() {
    let guard = PathGuard::from_current_process();
    let report = probe_known_folders(&guard);
    assert_eq!(report.folders.len(), 6);
    assert!(
        report.onedrive_kfm_blocked_count + report.policy_denied_count + report.redirectable_count
            <= 6
    );
    // Downloads should always be first in recommendation order.
    assert_eq!(report.folders[0].folder_id, KnownFolderId::Downloads);
    assert!(report.folders[0].is_top_recommended);
    // On Windows, at least Downloads should resolve to a path.
    #[cfg(windows)]
    {
        assert!(
            report.folders[0].current_path.is_some(),
            "expected Windows COM STA IKnownFolder::GetPath to resolve Downloads"
        );
    }
}

#[test]
fn redirect_only_mode_switches_without_moving_old_files_and_rolls_back() {
    let sandbox = unique_sandbox("redirect_only");
    let guard = sandbox_guard(&sandbox);
    let runtime = MockKnownFolderRuntime::new();
    let mut ledger = RelocationLedgerStore::open_in_memory().unwrap();

    let videos = sandbox.join("Users").join("Alice").join("Videos");
    fs::create_dir_all(&videos).unwrap();
    fs::write(videos.join("clip.mp4"), b"old-video-data").unwrap();
    runtime.set_folder(
        KnownFolderId::Videos,
        &videos,
        KnownFolderRedirectionCaps::from_raw(KF_CAP_ALLOW_ALL),
    );

    let target = sandbox.join("DataDrive").join("Videos");
    let vol_probe = MockVolumeProbe::new(vec![VolumeCandidate {
        drive: drive_of(&sandbox),
        available_bytes: 5 * 1024 * 1024 * 1024,
        is_fixed: true,
        quarantine_root_override: None,
    }]);
    let locks = MockLockInspector::unlocked();
    let cancel = CancelToken::new();

    let policy = same_drive_policy();
    let deps = KnownFolderDeps {
        guard: &guard,
        runtime: &runtime,
        lock_inspector: &locks,
        vol_probe: &vol_probe,
        policy: &policy,
    };
    let report = execute_known_folder_redirect_with(
        &deps,
        &mut ledger,
        &KnownFolderRedirectRequest {
            folder_id: KnownFolderId::Videos,
            target_path: target.display().to_string(),
            mode: KnownFolderRedirectMode::RedirectOnly,
            confirm_app_compat: false,
        },
        &cancel,
        &mut |_| {},
    )
    .unwrap();

    assert_eq!(report.mode, KnownFolderRedirectMode::RedirectOnly);
    assert_eq!(report.status, RelocationStatus::Active);
    assert_eq!(report.moved_files, 0);
    assert_eq!(report.moved_bytes, 0);
    assert_eq!(report.freed_source_bytes, 0);
    assert!(report.shell_notified);
    assert!(target.is_dir());
    // Old file remains untouched in original folder
    assert_eq!(
        fs::read(videos.join("clip.mp4")).unwrap(),
        b"old-video-data"
    );
    assert!(!target.join("clip.mp4").exists());
    assert_eq!(
        runtime.get_folder_path(KnownFolderId::Videos).unwrap(),
        target
    );

    let rb = rollback_known_folder_relocation_with(
        &deps,
        &mut ledger,
        &report.record_id,
        &KnownFolderRollbackOptions {
            move_data_back: false,
        },
        &cancel,
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(rb.record.status, RelocationStatus::RolledBack);
    assert_eq!(rb.record.relocation_kind, RelocationKind::KnownFolder);
    assert_eq!(
        runtime.get_folder_path(KnownFolderId::Videos).unwrap(),
        videos
    );

    let _ = fs::remove_dir_all(&sandbox);
}

#[test]
fn modified_source_file_between_stage_and_commit_is_preserved_as_partial() {
    let sandbox = unique_sandbox("partial_modified");
    let guard = sandbox_guard(&sandbox);
    let runtime = MockKnownFolderRuntime::new();
    let mut ledger = RelocationLedgerStore::open_in_memory().unwrap();

    let dl = sandbox.join("Users").join("Alice").join("Downloads");
    fs::create_dir_all(&dl).unwrap();
    fs::write(dl.join("stable.zip"), b"stable-content").unwrap();
    fs::write(dl.join("changing.log"), b"v1").unwrap();
    runtime.set_folder(
        KnownFolderId::Downloads,
        &dl,
        KnownFolderRedirectionCaps::allow_redirect(),
    );

    let target = sandbox.join("Target").join("Downloads");
    let vol_probe = MockVolumeProbe::new(vec![VolumeCandidate {
        drive: drive_of(&sandbox),
        available_bytes: 5 * 1024 * 1024 * 1024,
        is_fixed: true,
        quarantine_root_override: None,
    }]);
    let locks = MockLockInspector::unlocked();
    let cancel = CancelToken::new();

    let policy = same_drive_policy();
    let deps = KnownFolderDeps {
        guard: &guard,
        runtime: &runtime,
        lock_inspector: &locks,
        vol_probe: &vol_probe,
        policy: &policy,
    };
    let staged = stage_known_folder_copy_with(
        &deps,
        &mut ledger,
        &KnownFolderRedirectRequest {
            folder_id: KnownFolderId::Downloads,
            target_path: target.display().to_string(),
            mode: KnownFolderRedirectMode::MoveExistingData,
            confirm_app_compat: false,
        },
        &cancel,
        &mut |_| {},
    )
    .unwrap();

    // Mutate changing.log in source before Phase 2 commits!
    fs::write(dl.join("changing.log"), b"v2-mutated-with-longer-content").unwrap();

    let report = commit_known_folder_redirect_with(&runtime, &mut ledger, &staged).unwrap();
    assert_eq!(report.status, RelocationStatus::Partial);
    assert_eq!(report.cleaned_source_files, 1);
    assert_eq!(
        report.remaining_source_files,
        vec!["changing.log".to_string()]
    );
    assert!(!dl.join("stable.zip").exists());
    assert_eq!(
        fs::read(dl.join("changing.log")).unwrap(),
        b"v2-mutated-with-longer-content"
    );

    let rec = ledger.get_record(&report.record_id).unwrap().unwrap();
    assert_eq!(rec.status, RelocationStatus::Partial);
    assert!(rec.can_rollback());

    let _ = fs::remove_dir_all(&sandbox);
}

#[test]
fn redirect_failure_and_getpath_mismatch_preserve_all_source_files() {
    let sandbox = unique_sandbox("redirect_fail");
    let guard = sandbox_guard(&sandbox);
    let runtime = MockKnownFolderRuntime::new();
    let mut ledger = RelocationLedgerStore::open_in_memory().unwrap();

    let music = sandbox.join("Users").join("Alice").join("Music");
    fs::create_dir_all(&music).unwrap();
    fs::write(music.join("track.flac"), b"audio-bytes").unwrap();
    runtime.set_folder(
        KnownFolderId::Music,
        &music,
        KnownFolderRedirectionCaps::allow_redirect(),
    );
    runtime.set_redirect_error(
        KnownFolderId::Music,
        KnownFolderRuntimeError::new(
            "IKnownFolderManager::Redirect",
            Some(-2147024891),
            "E_ACCESSDENIED",
        ),
    );

    let target = sandbox.join("Target").join("Music");
    let vol_probe = MockVolumeProbe::new(vec![VolumeCandidate {
        drive: drive_of(&sandbox),
        available_bytes: 5 * 1024 * 1024 * 1024,
        is_fixed: true,
        quarantine_root_override: None,
    }]);
    let locks = MockLockInspector::unlocked();
    let cancel = CancelToken::new();

    let policy = same_drive_policy();
    let deps = KnownFolderDeps {
        guard: &guard,
        runtime: &runtime,
        lock_inspector: &locks,
        vol_probe: &vol_probe,
        policy: &policy,
    };
    let err = execute_known_folder_redirect_with(
        &deps,
        &mut ledger,
        &KnownFolderRedirectRequest {
            folder_id: KnownFolderId::Music,
            target_path: target.display().to_string(),
            mode: KnownFolderRedirectMode::MoveExistingData,
            confirm_app_compat: false,
        },
        &cancel,
        &mut |_| {},
    )
    .unwrap_err();
    assert_eq!(err.code(), "known_folder_redirect_failed");
    assert_eq!(fs::read(music.join("track.flac")).unwrap(), b"audio-bytes");
    assert!(!target.exists());

    // Now test GetPath mismatch after Redirect returns Ok(())
    let runtime2 = MockKnownFolderRuntime::new();
    runtime2.set_folder(
        KnownFolderId::Music,
        &music,
        KnownFolderRedirectionCaps::allow_redirect(),
    );
    runtime2.set_simulate_get_path_mismatch(true);
    let target2 = sandbox.join("Target").join("Music2");

    let deps2 = KnownFolderDeps {
        guard: &guard,
        runtime: &runtime2,
        lock_inspector: &locks,
        vol_probe: &vol_probe,
        policy: &policy,
    };
    let err2 = execute_known_folder_redirect_with(
        &deps2,
        &mut ledger,
        &KnownFolderRedirectRequest {
            folder_id: KnownFolderId::Music,
            target_path: target2.display().to_string(),
            mode: KnownFolderRedirectMode::MoveExistingData,
            confirm_app_compat: false,
        },
        &cancel,
        &mut |_| {},
    )
    .unwrap_err();
    assert_eq!(err2.code(), "known_folder_redirect_failed");
    assert_eq!(fs::read(music.join("track.flac")).unwrap(), b"audio-bytes");

    let _ = fs::remove_dir_all(&sandbox);
}

#[test]
fn abort_staged_copy_cleans_target_and_marks_ledger_failed() {
    let sandbox = unique_sandbox("abort_staged");
    let guard = sandbox_guard(&sandbox);
    let runtime = MockKnownFolderRuntime::new();
    let mut ledger = RelocationLedgerStore::open_in_memory().unwrap();

    let dl = sandbox.join("Users").join("Alice").join("Downloads");
    fs::create_dir_all(&dl).unwrap();
    fs::write(dl.join("a.bin"), b"12345").unwrap();
    runtime.set_folder(
        KnownFolderId::Downloads,
        &dl,
        KnownFolderRedirectionCaps::allow_redirect(),
    );

    let target = sandbox.join("Target").join("Downloads");
    let vol_probe = MockVolumeProbe::new(vec![VolumeCandidate {
        drive: drive_of(&sandbox),
        available_bytes: 5 * 1024 * 1024 * 1024,
        is_fixed: true,
        quarantine_root_override: None,
    }]);
    let locks = MockLockInspector::unlocked();
    let cancel = CancelToken::new();

    let policy = same_drive_policy();
    let deps = KnownFolderDeps {
        guard: &guard,
        runtime: &runtime,
        lock_inspector: &locks,
        vol_probe: &vol_probe,
        policy: &policy,
    };
    let staged = stage_known_folder_copy_with(
        &deps,
        &mut ledger,
        &KnownFolderRedirectRequest {
            folder_id: KnownFolderId::Downloads,
            target_path: target.display().to_string(),
            mode: KnownFolderRedirectMode::MoveExistingData,
            confirm_app_compat: false,
        },
        &cancel,
        &mut |_| {},
    )
    .unwrap();

    assert!(target.join("a.bin").exists());
    abort_staged_known_folder_copy_with(&mut ledger, &staged, "user cancelled between phases");
    assert!(!target.exists());
    assert!(dl.join("a.bin").exists());
    let rec = ledger.get_record(&staged.record_id).unwrap().unwrap();
    assert_eq!(rec.status, RelocationStatus::Failed);

    let _ = fs::remove_dir_all(&sandbox);
}

#[test]
fn preflight_rejects_system_drive_non_fixed_drive_policy_and_check_only_failure() {
    let sandbox = unique_sandbox("strict_policy");
    let guard = sandbox_guard(&sandbox);
    let runtime = MockKnownFolderRuntime::new();

    let dl = sandbox.join("Users").join("Alice").join("Downloads");
    fs::create_dir_all(&dl).unwrap();
    runtime.set_folder(
        KnownFolderId::Downloads,
        &dl,
        KnownFolderRedirectionCaps::allow_redirect(),
    );
    let locks = MockLockInspector::unlocked();
    let vol_probe = MockVolumeProbe::new(vec![
        VolumeCandidate {
            drive: "C:".to_string(),
            available_bytes: 50 * 1024 * 1024 * 1024,
            is_fixed: true,
            quarantine_root_override: None,
        },
        VolumeCandidate {
            drive: "D:".to_string(),
            available_bytes: 50 * 1024 * 1024 * 1024,
            is_fixed: true,
            quarantine_root_override: None,
        },
    ]);

    // System drive C: rejected under strict production policy
    let err = preflight_known_folder_redirect_with(
        &guard,
        &runtime,
        &locks,
        &vol_probe,
        &KnownFolderRedirectRequest {
            folder_id: KnownFolderId::Downloads,
            target_path: r"C:\UserData\Downloads".to_string(),
            mode: KnownFolderRedirectMode::MoveExistingData,
            confirm_app_compat: false,
        },
        &KnownFolderTargetPolicy {
            require_non_system_drive: true,
            system_drive_override: Some("C:".to_string()),
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), "known_folder_target_invalid");

    // Non-fixed volume E: (not in fixed_volumes) rejected
    let err = preflight_known_folder_redirect_with(
        &guard,
        &runtime,
        &locks,
        &vol_probe,
        &KnownFolderRedirectRequest {
            folder_id: KnownFolderId::Downloads,
            target_path: r"E:\UserData\Downloads".to_string(),
            mode: KnownFolderRedirectMode::MoveExistingData,
            confirm_app_compat: false,
        },
        &KnownFolderTargetPolicy {
            require_non_system_drive: true,
            system_drive_override: Some("C:".to_string()),
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), "known_folder_target_invalid");

    // KF_REDIRECT_CHECK_ONLY failure blocks preflight
    runtime.set_check_only_error(
        KnownFolderId::Downloads,
        KnownFolderRuntimeError::new(
            "IKnownFolderManager::Redirect(CHECK_ONLY)",
            Some(-2147024891),
            "denied",
        ),
    );
    let err = preflight_known_folder_redirect_with(
        &guard,
        &runtime,
        &locks,
        &vol_probe,
        &KnownFolderRedirectRequest {
            folder_id: KnownFolderId::Downloads,
            target_path: r"D:\UserData\Downloads".to_string(),
            mode: KnownFolderRedirectMode::RedirectOnly,
            confirm_app_compat: false,
        },
        &KnownFolderTargetPolicy {
            require_non_system_drive: true,
            system_drive_override: Some("C:".to_string()),
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), "known_folder_redirect_failed");

    // DENY_POLICY_REDIRECTED and DENY_PERMISSIONS denied
    runtime.set_folder(
        KnownFolderId::Pictures,
        &dl,
        KnownFolderRedirectionCaps::from_raw(KF_CAP_DENY_POLICY_REDIRECTED),
    );
    let err = preflight_known_folder_redirect_with(
        &guard,
        &runtime,
        &locks,
        &vol_probe,
        &KnownFolderRedirectRequest {
            folder_id: KnownFolderId::Pictures,
            target_path: r"D:\UserData\Pictures".to_string(),
            mode: KnownFolderRedirectMode::RedirectOnly,
            confirm_app_compat: false,
        },
        &KnownFolderTargetPolicy {
            require_non_system_drive: true,
            system_drive_override: Some("C:".to_string()),
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), "known_folder_policy_denied");

    runtime.set_folder(
        KnownFolderId::Videos,
        &dl,
        KnownFolderRedirectionCaps::from_raw(KF_CAP_DENY_PERMISSIONS),
    );
    let err = preflight_known_folder_redirect_with(
        &guard,
        &runtime,
        &locks,
        &vol_probe,
        &KnownFolderRedirectRequest {
            folder_id: KnownFolderId::Videos,
            target_path: r"D:\UserData\Videos".to_string(),
            mode: KnownFolderRedirectMode::RedirectOnly,
            confirm_app_compat: false,
        },
        &KnownFolderTargetPolicy {
            require_non_system_drive: true,
            system_drive_override: Some("C:".to_string()),
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), "known_folder_policy_denied");

    let _ = fs::remove_dir_all(&sandbox);
}
