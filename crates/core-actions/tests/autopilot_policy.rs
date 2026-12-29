use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use core_actions::{
    action_error_to_cli_exit_code, autopilot_exit_codes, build_validated_autopilot_schedule,
    clamp_autopilot_limits, compute_autopilot_quarantine_required_bytes, compute_next_run_at_ms,
    create_junction, evaluate_autopilot_run, evaluate_autopilot_run_with_sync_root_verifier,
    is_schedule_due, verify_schedule_policy_integrity, ActionError, AutopilotBlockReason,
    AutopilotCandidate, AutopilotCandidateKind, AutopilotEvaluationRequest, AutopilotLedgerStore,
    AutopilotRunMode, AutopilotRunStatus, AutopilotScheduleConfig, AutopilotScheduleDraft,
    AutopilotScheduleKind, AutopilotScheduleMode, AutopilotSkipReason, LockCheckOptions,
    LockCheckReport, LockInspector, LockingAppType, LockingProcess, MockLockInspector,
    MockVolumeProbe, PathGuard, VolumeCandidate, AUTOPILOT_DEFAULT_INTERVAL_HOURS,
    AUTOPILOT_DEFAULT_ITEMS, AUTOPILOT_DEFAULT_RECLAIM_BYTES, AUTOPILOT_MAX_INTERVAL_HOURS,
    AUTOPILOT_MAX_ITEMS, AUTOPILOT_MAX_RECLAIM_BYTES, AUTOPILOT_MIN_INTERVAL_HOURS,
    AUTOPILOT_MIN_ITEMS, AUTOPILOT_MIN_RECLAIM_BYTES, AUTOPILOT_QUARANTINE_HEADROOM_FLOOR_BYTES,
    CONFIRM_AUTOPILOT_AUTO_EXECUTE,
};
use core_protocol::UserContext;

struct TempSandbox(PathBuf);

impl TempSandbox {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "diskpulse_e65a_{prefix}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let canonical = fs::canonicalize(&dir)
            .ok()
            .and_then(|p| {
                p.to_str()
                    .map(|s| PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(s)))
            })
            .unwrap_or(dir);
        Self(canonical)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn drive_letter(&self) -> String {
        let s = self.0.to_string_lossy();
        s[..2].to_ascii_uppercase()
    }
}

impl Drop for TempSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn test_guard() -> PathGuard {
    let mut env = BTreeMap::new();
    env.insert(
        "ONEDRIVE".to_string(),
        r"C:\Users\Alice\OneDrive".to_string(),
    );
    PathGuard::from_user_context(&UserContext {
        user_sid: "S-1-5-21-1001-1002-1003-1001".to_string(),
        user_profile: r"C:\Users\Alice".to_string(),
        local_app_data: r"C:\Users\Alice\AppData\Local".to_string(),
        username: Some("Alice".to_string()),
        user_env_overrides: env,
    })
}

struct TruncatedLockInspector {
    scanned: usize,
}

impl LockInspector for TruncatedLockInspector {
    fn inspect_path(
        &self,
        path: &Path,
        _options: &LockCheckOptions,
    ) -> Result<LockCheckReport, ActionError> {
        Ok(LockCheckReport {
            target_path: path.to_path_buf(),
            scanned_file_count: self.scanned,
            truncated: true,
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
            truncated: true,
            processes: Vec::new(),
            reboot_reasons: 0,
        })
    }
}

fn make_safe_cache_candidate(id: &str, path: PathBuf, size_bytes: u64) -> AutopilotCandidate {
    AutopilotCandidate {
        candidate_id: id.to_string(),
        path,
        size_bytes,
        kind: AutopilotCandidateKind::SafeCacheCrossDriveQuarantine,
        requires_elevation: false,
        is_verified_safe_cache: true,
        category: Some("dev".to_string()),
        ecosystem: None,
        is_high_confidence_dormant: false,
        age_days: None,
        is_onedrive_pinned: false,
        is_onedrive_in_sync: false,
        is_active_cloud_sync_root: false,
        skip_live_fs_checks_in_dry_run: false,
        children_only: false,
    }
}

#[test]
fn defaults_to_preflight_only_requires_confirmation_for_auto_execute_and_clamps_limits() {
    let draft = AutopilotScheduleDraft::default_for(
        "weekly-safe-cache",
        "每周安全缓存预检",
        "c:",
        AutopilotScheduleKind::SafeCache,
    );
    assert_eq!(draft.mode, AutopilotScheduleMode::PreflightOnly);
    assert!(!draft.enabled);
    assert_eq!(draft.interval_hours, AUTOPILOT_DEFAULT_INTERVAL_HOURS);
    assert_eq!(draft.max_reclaim_bytes, AUTOPILOT_DEFAULT_RECLAIM_BYTES);
    assert_eq!(draft.max_items, AUTOPILOT_DEFAULT_ITEMS);

    let upsert = build_validated_autopilot_schedule(&draft).unwrap();
    assert_eq!(upsert.volume, "C:");
    assert_eq!(upsert.mode, AutopilotScheduleMode::PreflightOnly);
    assert_eq!(upsert.policy_fingerprint.len(), 64);

    // Switching to auto_execute without explicit confirmation MUST fail.
    let mut auto_unconfirmed = draft.clone();
    auto_unconfirmed.mode = AutopilotScheduleMode::AutoExecute;
    let err = build_validated_autopilot_schedule(&auto_unconfirmed).unwrap_err();
    assert!(matches!(
        err,
        ActionError::AutopilotConfirmationRequired {
            confirmation_key: CONFIRM_AUTOPILOT_AUTO_EXECUTE,
            ..
        }
    ));
    assert_eq!(err.code(), "autopilot_confirmation_required");
    assert_eq!(
        action_error_to_cli_exit_code(&err),
        autopilot_exit_codes::POLICY_OR_GUARD_DENIED
    );

    // Limit clamping enforces Spec 10 §7.2 hard bounds.
    assert_eq!(
        clamp_autopilot_limits(1, 1024, 0),
        (
            AUTOPILOT_MIN_INTERVAL_HOURS,
            AUTOPILOT_MIN_RECLAIM_BYTES,
            AUTOPILOT_MIN_ITEMS
        )
    );
    assert_eq!(
        clamp_autopilot_limits(9999, u64::MAX, 99999),
        (
            AUTOPILOT_MAX_INTERVAL_HOURS,
            AUTOPILOT_MAX_RECLAIM_BYTES,
            AUTOPILOT_MAX_ITEMS
        )
    );
}

#[test]
fn rejects_non_whitelisted_schedule_configs_unknown_json_fields_and_playbook_auto_execute() {
    // 1. playbook_preflight can NEVER enable auto_execute even with confirmation flag set.
    let mut pb_draft = AutopilotScheduleDraft::default_for(
        "pb-weekly",
        "剧本预检",
        "C:",
        AutopilotScheduleKind::PlaybookPreflight,
    );
    pb_draft.playbook_id = Some("weekly-dev-relief".to_string());
    pb_draft.mode = AutopilotScheduleMode::AutoExecute;
    pb_draft.confirm_autopilot_auto_execute = true;
    let err = build_validated_autopilot_schedule(&pb_draft).unwrap_err();
    assert_eq!(err.code(), "autopilot_auto_execute_not_allowed");

    // 2. dormant_high_conf auto_execute rejects min_dormant_days < 60.
    let mut dormant_draft = AutopilotScheduleDraft::default_for(
        "dormant-too-fresh",
        "休眠构建产物",
        "C:",
        AutopilotScheduleKind::DormantHighConf,
    );
    dormant_draft.mode = AutopilotScheduleMode::AutoExecute;
    dormant_draft.confirm_autopilot_auto_execute = true;
    dormant_draft.config.min_dormant_days = Some(59);
    let err = build_validated_autopilot_schedule(&dormant_draft).unwrap_err();
    assert_eq!(err.code(), "invalid_autopilot_schedule");

    // 3. onedrive_dehydrate auto_execute rejects min_age_days < 30 AND include_pinned = true.
    let mut od_young = AutopilotScheduleDraft::default_for(
        "od-young",
        "OneDrive 脱水",
        "C:",
        AutopilotScheduleKind::OneDriveDehydrate,
    );
    od_young.mode = AutopilotScheduleMode::AutoExecute;
    od_young.confirm_autopilot_auto_execute = true;
    od_young.config.min_age_days = Some(29);
    assert_eq!(
        build_validated_autopilot_schedule(&od_young)
            .unwrap_err()
            .code(),
        "invalid_autopilot_schedule"
    );

    let mut od_pinned = AutopilotScheduleDraft::default_for(
        "od-pinned",
        "OneDrive 脱水固定",
        "C:",
        AutopilotScheduleKind::OneDriveDehydrate,
    );
    od_pinned.mode = AutopilotScheduleMode::AutoExecute;
    od_pinned.confirm_autopilot_auto_execute = true;
    od_pinned.config.min_age_days = Some(45);
    od_pinned.config.include_pinned = true;
    assert_eq!(
        build_validated_autopilot_schedule(&od_pinned)
            .unwrap_err()
            .code(),
        "invalid_autopilot_schedule"
    );

    // 4. Same-drive quarantine_volume is rejected.
    let mut same_drive = AutopilotScheduleDraft::default_for(
        "same-vol-bad",
        "同盘禁止",
        "C:",
        AutopilotScheduleKind::SafeCache,
    );
    same_drive.config.quarantine_volume = Some("c:".to_string());
    assert_eq!(
        build_validated_autopilot_schedule(&same_drive)
            .unwrap_err()
            .code(),
        "invalid_autopilot_schedule"
    );

    // 5. Unknown/smuggled JSON fields (e.g. clean_mode: direct_delete or shell) MUST fail deserialization.
    assert!(serde_json::from_str::<AutopilotScheduleConfig>(
        r#"{"categories":["dev"],"clean_mode":"direct_delete"}"#
    )
    .is_err());
    assert!(serde_json::from_str::<AutopilotScheduleConfig>(
        r#"{"shell":"cmd /c del /f /q C:\\*"}"#
    )
    .is_err());
}

#[test]
fn detects_sqlite_policy_tampering_and_cli_confirm_hash_mismatch() {
    let mut store = AutopilotLedgerStore::open_in_memory().unwrap();
    let mut draft = AutopilotScheduleDraft::default_for(
        "safe-auto-1",
        "自动清理安全缓存",
        "C:",
        AutopilotScheduleKind::SafeCache,
    );
    draft.mode = AutopilotScheduleMode::AutoExecute;
    draft.confirm_autopilot_auto_execute = true;
    draft.enabled = true;
    draft.config.categories = vec!["AI".to_string(), "dev".to_string(), "ai".to_string()];

    let upsert = build_validated_autopilot_schedule(&draft).unwrap();
    let saved = store.upsert_schedule(&upsert).unwrap();
    assert_eq!(saved.config_json, r#"{"categories":["ai","dev"]}"#);

    // Clean schedule passes integrity check with matching CLI hash.
    let (_cfg, fp) =
        verify_schedule_policy_integrity(&saved, Some(&saved.policy_fingerprint), true).unwrap();
    assert_eq!(fp, saved.policy_fingerprint);

    // Missing required CLI hash fails with schedule_fingerprint_mismatch (exit code 3).
    let missing_err = verify_schedule_policy_integrity(&saved, None, true).unwrap_err();
    assert_eq!(missing_err.code(), "schedule_fingerprint_mismatch");
    assert_eq!(
        action_error_to_cli_exit_code(&missing_err),
        autopilot_exit_codes::POLICY_OR_GUARD_DENIED
    );

    // Wrong CLI hash fails with schedule_fingerprint_mismatch.
    let wrong_hash = "a".repeat(64);
    let wrong_err = verify_schedule_policy_integrity(&saved, Some(&wrong_hash), true).unwrap_err();
    assert_eq!(wrong_err.code(), "schedule_fingerprint_mismatch");

    // Simulate direct SQLite tampering on max_reclaim_bytes, mode, config_json, or volume!
    for tamper_sql in [
        "UPDATE autopilot_schedules SET max_reclaim_bytes = 21474836480 WHERE schedule_id = 'safe-auto-1'",
        "UPDATE autopilot_schedules SET max_items = 499 WHERE schedule_id = 'safe-auto-1'",
        "UPDATE autopilot_schedules SET volume = 'D:' WHERE schedule_id = 'safe-auto-1'",
        "UPDATE autopilot_schedules SET config_json = '{\"categories\":[\"system\"]}' WHERE schedule_id = 'safe-auto-1'",
        "UPDATE autopilot_schedules SET interval_hours = 1 WHERE schedule_id = 'safe-auto-1'",
    ] {
        let mut store_copy = AutopilotLedgerStore::open_in_memory().unwrap();
        store_copy.upsert_schedule(&upsert).unwrap();
        store_copy.connection().execute(tamper_sql, []).unwrap();
        let tampered = store_copy.get_schedule("safe-auto-1").unwrap().unwrap();
        let err = verify_schedule_policy_integrity(&tampered, Some(&saved.policy_fingerprint), true)
            .unwrap_err();
        assert_eq!(
            err.code(),
            "schedule_fingerprint_mismatch",
            "SQL tamper `{tamper_sql}` MUST be caught with schedule_fingerprint_mismatch"
        );
    }

    // Also prove preflight_only schedule cannot be forced into auto_execute even with valid hash.
    let preflight_draft = AutopilotScheduleDraft::default_for(
        "preflight-only-1",
        "仅预检策略",
        "C:",
        AutopilotScheduleKind::SafeCache,
    );
    let preflight_saved = store
        .upsert_schedule(&build_validated_autopilot_schedule(&preflight_draft).unwrap())
        .unwrap();
    let req = AutopilotEvaluationRequest::auto_execute_with_hash(
        1_700_000_000_000,
        &preflight_saved.policy_fingerprint,
    );
    let guard = test_guard();
    let rm = MockLockInspector::unlocked();
    let vols = MockVolumeProbe::dual_drive(50 * 1024 * 1024 * 1024, 100 * 1024 * 1024 * 1024);
    let err = evaluate_autopilot_run(&preflight_saved, &req, &[], &guard, &rm, &vols).unwrap_err();
    assert_eq!(err.code(), "autopilot_auto_execute_not_allowed");
}

#[test]
fn narrow_whitelist_rejects_every_forbidden_action_and_elevation_and_blacklist_paths() {
    let sandbox = TempSandbox::new("whitelist");
    let vol = sandbox.drive_letter();
    let other_vol = if vol == "C:" { "D:" } else { "C:" };
    let good_dir = sandbox.path().join("npm-cache");
    fs::create_dir_all(&good_dir).unwrap();
    fs::write(good_dir.join("pkg.tgz"), vec![0u8; 4096]).unwrap();

    let mut store = AutopilotLedgerStore::open_in_memory().unwrap();
    let mut draft = AutopilotScheduleDraft::default_for(
        "safe-narrow",
        "安全缓存窄白名单",
        &vol,
        AutopilotScheduleKind::SafeCache,
    );
    draft.mode = AutopilotScheduleMode::AutoExecute;
    draft.confirm_autopilot_auto_execute = true;
    let saved = store
        .upsert_schedule(&build_validated_autopilot_schedule(&draft).unwrap())
        .unwrap();

    let forbidden_kinds = [
        AutopilotCandidateKind::DirectDelete,
        AutopilotCandidateKind::SameDriveQuarantine,
        AutopilotCandidateKind::UninstallResidue,
        AutopilotCandidateKind::DuplicateFile,
        AutopilotCandidateKind::DockerWslSlim,
        AutopilotCandidateKind::WofCompress,
        AutopilotCandidateKind::JunctionMigrate,
        AutopilotCandidateKind::KnownFolderRedirect,
        AutopilotCandidateKind::ConfigRelocate,
        AutopilotCandidateKind::ImColdMediaArchive,
        AutopilotCandidateKind::MsixMove,
        AutopilotCandidateKind::DismResetBase,
        AutopilotCandidateKind::CustomPlaybookStep,
    ];

    let mut candidates: Vec<AutopilotCandidate> = forbidden_kinds
        .iter()
        .enumerate()
        .map(|(i, &kind)| {
            assert!(!kind.is_allowed_in_auto_execute());
            let mut c = make_safe_cache_candidate(&format!("forbid-{i}"), good_dir.clone(), 4096);
            c.kind = kind;
            c
        })
        .collect();

    // Add elevated candidate -> MUST be rejected.
    let mut elevated = make_safe_cache_candidate("elevated-1", good_dir.clone(), 4096);
    elevated.requires_elevation = true;
    candidates.push(elevated);

    // Add unverified cache candidate -> MUST be rejected.
    let mut unverified = make_safe_cache_candidate("unverified-1", good_dir.clone(), 4096);
    unverified.is_verified_safe_cache = false;
    candidates.push(unverified);

    // Add system blacklist path -> MUST be rejected by PathGuard.
    candidates.push(make_safe_cache_candidate(
        "sys-win",
        PathBuf::from(format!(r"{vol}\Windows\System32")),
        4096,
    ));

    // Add one legitimately valid candidate.
    candidates.push(make_safe_cache_candidate("valid-1", good_dir.clone(), 4096));

    let guard = test_guard();
    let rm = MockLockInspector::unlocked();
    let vols = MockVolumeProbe::new(vec![
        VolumeCandidate::fixed(&vol, 20 * 1024 * 1024 * 1024),
        VolumeCandidate::fixed(other_vol, 80 * 1024 * 1024 * 1024),
    ]);
    let req = AutopilotEvaluationRequest::auto_execute_with_hash(
        1_700_000_000_000,
        &saved.policy_fingerprint,
    );

    let report = evaluate_autopilot_run(&saved, &req, &candidates, &guard, &rm, &vols).unwrap();
    assert_eq!(report.status, AutopilotRunStatus::Succeeded);
    assert_eq!(report.effective_mode, AutopilotRunMode::AutoExecute);
    assert!(!report.downgraded_to_preflight);
    assert_eq!(report.approved_candidates.len(), 1);
    assert_eq!(report.approved_candidates[0].candidate_id, "valid-1");
    assert_eq!(report.skipped_candidates.len(), forbidden_kinds.len() + 3);
    assert!(report
        .skipped_candidates
        .iter()
        .any(|s| s.candidate_id == "elevated-1"
            && matches!(s.reason, AutopilotSkipReason::ElevationForbidden)));
    assert!(report
        .skipped_candidates
        .iter()
        .any(|s| s.candidate_id == "unverified-1"
            && matches!(s.reason, AutopilotSkipReason::NotVerifiedSafeCache)));
    assert!(report
        .skipped_candidates
        .iter()
        .any(|s| s.candidate_id == "sys-win"
            && matches!(s.reason, AutopilotSkipReason::GuardBlocked { .. })));
}

#[test]
fn dormant_and_onedrive_narrow_thresholds_reject_low_conf_fresh_pinned_or_unsynced() {
    let sandbox = TempSandbox::new("dormant_od");
    let vol = sandbox.drive_letter();
    let other_vol = if vol == "C:" { "D:" } else { "C:" };
    let target_dir = sandbox.path().join("target");
    fs::create_dir_all(&target_dir).unwrap();
    fs::write(target_dir.join("app.rlib"), vec![0u8; 4096]).unwrap();

    let mut store = AutopilotLedgerStore::open_in_memory().unwrap();
    let mut dormant_draft = AutopilotScheduleDraft::default_for(
        "dormant-auto",
        "高置信休眠隔离",
        &vol,
        AutopilotScheduleKind::DormantHighConf,
    );
    dormant_draft.mode = AutopilotScheduleMode::AutoExecute;
    dormant_draft.confirm_autopilot_auto_execute = true;
    dormant_draft.config.min_dormant_days = Some(60);
    let dormant_saved = store
        .upsert_schedule(&build_validated_autopilot_schedule(&dormant_draft).unwrap())
        .unwrap();

    let dormant_candidates = vec![
        // Medium confidence -> MUST skip
        AutopilotCandidate {
            candidate_id: "d-med".to_string(),
            path: target_dir.clone(),
            size_bytes: 1024 * 1024,
            kind: AutopilotCandidateKind::DormantHighConfCrossDriveQuarantine,
            requires_elevation: false,
            is_verified_safe_cache: false,
            category: None,
            ecosystem: Some("cargo".to_string()),
            is_high_confidence_dormant: false,
            age_days: Some(90),
            is_onedrive_pinned: false,
            is_onedrive_in_sync: false,
            is_active_cloud_sync_root: false,
            skip_live_fs_checks_in_dry_run: false,
            children_only: false,
        },
        // 59 days (< 60d) -> MUST skip
        AutopilotCandidate {
            candidate_id: "d-59d".to_string(),
            path: target_dir.clone(),
            size_bytes: 1024 * 1024,
            kind: AutopilotCandidateKind::DormantHighConfCrossDriveQuarantine,
            requires_elevation: false,
            is_verified_safe_cache: false,
            category: None,
            ecosystem: Some("cargo".to_string()),
            is_high_confidence_dormant: true,
            age_days: Some(59),
            is_onedrive_pinned: false,
            is_onedrive_in_sync: false,
            is_active_cloud_sync_root: false,
            skip_live_fs_checks_in_dry_run: false,
            children_only: false,
        },
        // High confidence + 60d -> APPROVED
        AutopilotCandidate {
            candidate_id: "d-60d-ok".to_string(),
            path: target_dir.clone(),
            size_bytes: 1024 * 1024,
            kind: AutopilotCandidateKind::DormantHighConfCrossDriveQuarantine,
            requires_elevation: false,
            is_verified_safe_cache: false,
            category: None,
            ecosystem: Some("cargo".to_string()),
            is_high_confidence_dormant: true,
            age_days: Some(60),
            is_onedrive_pinned: false,
            is_onedrive_in_sync: false,
            is_active_cloud_sync_root: false,
            skip_live_fs_checks_in_dry_run: false,
            children_only: false,
        },
    ];

    let guard = test_guard();
    let rm = MockLockInspector::unlocked();
    let vols = MockVolumeProbe::new(vec![
        VolumeCandidate::fixed(&vol, 20 * 1024 * 1024 * 1024),
        VolumeCandidate::fixed(other_vol, 50 * 1024 * 1024 * 1024),
    ]);
    let dormant_req = AutopilotEvaluationRequest::auto_execute_with_hash(
        1_700_000_000_000,
        &dormant_saved.policy_fingerprint,
    );
    let dormant_report = evaluate_autopilot_run(
        &dormant_saved,
        &dormant_req,
        &dormant_candidates,
        &guard,
        &rm,
        &vols,
    )
    .unwrap();
    assert_eq!(dormant_report.approved_candidates.len(), 1);
    assert_eq!(
        dormant_report.approved_candidates[0].candidate_id,
        "d-60d-ok"
    );

    // OneDrive >= 30d non-pinned IN_SYNC narrow whitelist (backed by real sandbox file + sync root):
    let od_root = sandbox.path().join("OneDrive");
    let od_archive = od_root.join("Archive");
    fs::create_dir_all(&od_archive).unwrap();
    let od_path = od_archive.join("video.mp4");
    fs::write(&od_path, b"hydrated-video").unwrap();
    let non_od_dir = sandbox.path().join("Downloads");
    fs::create_dir_all(&non_od_dir).unwrap();
    let non_od_path = non_od_dir.join("video.mp4");
    fs::write(&non_od_path, b"local-video").unwrap();

    let mut od_env = BTreeMap::new();
    od_env.insert(
        "ONEDRIVE".to_string(),
        od_root.to_string_lossy().into_owned(),
    );
    let od_guard = PathGuard::from_user_context(&UserContext {
        user_sid: "S-1-5-21-1001-1002-1003-1001".to_string(),
        user_profile: sandbox.path().to_string_lossy().into_owned(),
        local_app_data: sandbox
            .path()
            .join("AppData\\Local")
            .to_string_lossy()
            .into_owned(),
        username: Some("Alice".to_string()),
        user_env_overrides: od_env,
    });

    let mut od_draft = AutopilotScheduleDraft::default_for(
        "od-auto",
        "OneDrive 冷文件脱水",
        &vol,
        AutopilotScheduleKind::OneDriveDehydrate,
    );
    od_draft.mode = AutopilotScheduleMode::AutoExecute;
    od_draft.confirm_autopilot_auto_execute = true;
    od_draft.config.min_age_days = Some(30);
    od_draft.config.include_pinned = false;
    let od_saved = store
        .upsert_schedule(&build_validated_autopilot_schedule(&od_draft).unwrap())
        .unwrap();

    let od_candidates = vec![
        // Pinned -> MUST skip
        AutopilotCandidate {
            candidate_id: "od-pinned".to_string(),
            path: od_path.clone(),
            size_bytes: 50 * 1024 * 1024,
            kind: AutopilotCandidateKind::OneDriveDehydrate,
            requires_elevation: false,
            is_verified_safe_cache: false,
            category: None,
            ecosystem: None,
            is_high_confidence_dormant: false,
            age_days: Some(45),
            is_onedrive_pinned: true,
            is_onedrive_in_sync: true,
            is_active_cloud_sync_root: true,
            skip_live_fs_checks_in_dry_run: false,
            children_only: false,
        },
        // Not IN_SYNC -> MUST skip
        AutopilotCandidate {
            candidate_id: "od-unsynced".to_string(),
            path: od_path.clone(),
            size_bytes: 50 * 1024 * 1024,
            kind: AutopilotCandidateKind::OneDriveDehydrate,
            requires_elevation: false,
            is_verified_safe_cache: false,
            category: None,
            ecosystem: None,
            is_high_confidence_dormant: false,
            age_days: Some(45),
            is_onedrive_pinned: false,
            is_onedrive_in_sync: false,
            is_active_cloud_sync_root: true,
            skip_live_fs_checks_in_dry_run: false,
            children_only: false,
        },
        // 29 days (< 30d) -> MUST skip
        AutopilotCandidate {
            candidate_id: "od-29d".to_string(),
            path: od_path.clone(),
            size_bytes: 50 * 1024 * 1024,
            kind: AutopilotCandidateKind::OneDriveDehydrate,
            requires_elevation: false,
            is_verified_safe_cache: false,
            category: None,
            ecosystem: None,
            is_high_confidence_dormant: false,
            age_days: Some(29),
            is_onedrive_pinned: false,
            is_onedrive_in_sync: true,
            is_active_cloud_sync_root: true,
            skip_live_fs_checks_in_dry_run: false,
            children_only: false,
        },
        // Outside OneDrive sync root -> MUST be blocked by ActionKind::Dehydrate PathGuard
        AutopilotCandidate {
            candidate_id: "od-outside-root".to_string(),
            path: non_od_path,
            size_bytes: 50 * 1024 * 1024,
            kind: AutopilotCandidateKind::OneDriveDehydrate,
            requires_elevation: false,
            is_verified_safe_cache: false,
            category: None,
            ecosystem: None,
            is_high_confidence_dormant: false,
            age_days: Some(60),
            is_onedrive_pinned: false,
            is_onedrive_in_sync: true,
            is_active_cloud_sync_root: true,
            skip_live_fs_checks_in_dry_run: false,
            children_only: false,
        },
        // Valid >= 30d, non-pinned, IN_SYNC, inside OneDrive -> APPROVED (even on single drive!)
        AutopilotCandidate {
            candidate_id: "od-ok".to_string(),
            path: od_path,
            size_bytes: 50 * 1024 * 1024,
            kind: AutopilotCandidateKind::OneDriveDehydrate,
            requires_elevation: false,
            is_verified_safe_cache: false,
            category: None,
            ecosystem: None,
            is_high_confidence_dormant: false,
            age_days: Some(30),
            is_onedrive_pinned: false,
            is_onedrive_in_sync: true,
            is_active_cloud_sync_root: true,
            skip_live_fs_checks_in_dry_run: false,
            children_only: false,
        },
    ];

    let single_drive = MockVolumeProbe::single_drive(&vol, 20 * 1024 * 1024 * 1024);
    let od_req = AutopilotEvaluationRequest::auto_execute_with_hash(
        1_700_000_000_000,
        &od_saved.policy_fingerprint,
    );
    let od_report = evaluate_autopilot_run_with_sync_root_verifier(
        &od_saved,
        &od_req,
        &od_candidates,
        &od_guard,
        &rm,
        &single_drive,
        |_| true,
    )
    .unwrap();
    assert_eq!(od_report.status, AutopilotRunStatus::Succeeded);
    assert_eq!(od_report.effective_mode, AutopilotRunMode::AutoExecute);
    assert_eq!(od_report.approved_candidates.len(), 1);
    assert_eq!(od_report.approved_candidates[0].candidate_id, "od-ok");
    assert!(od_report
        .skipped_candidates
        .iter()
        .any(|s| s.candidate_id == "od-outside-root"
            && matches!(s.reason, AutopilotSkipReason::GuardBlocked { .. })));
}

#[test]
fn enforces_scale_headroom_single_drive_downgrade_and_rm_lock_or_truncation_conservative_skip() {
    let sandbox = TempSandbox::new("breakers");
    let vol = sandbox.drive_letter();
    let other_vol = if vol == "C:" { "D:" } else { "C:" };

    let mut dirs = Vec::new();
    for idx in 0..4 {
        let d = sandbox.path().join(format!("cache_{idx}"));
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("blob.bin"), vec![0u8; 1024]).unwrap();
        dirs.push(d);
    }

    let mut store = AutopilotLedgerStore::open_in_memory().unwrap();
    let mut draft = AutopilotScheduleDraft::default_for(
        "breaker-test",
        "熔断测试",
        &vol,
        AutopilotScheduleKind::SafeCache,
    );
    draft.mode = AutopilotScheduleMode::AutoExecute;
    draft.confirm_autopilot_auto_execute = true;
    draft.max_reclaim_bytes = 512 * 1024 * 1024; // 512 MiB
    draft.max_items = 2;
    let saved = store
        .upsert_schedule(&build_validated_autopilot_schedule(&draft).unwrap())
        .unwrap();

    let guard = test_guard();
    let rm_free = MockLockInspector::unlocked();
    let req = AutopilotEvaluationRequest::auto_execute_with_hash(
        1_700_000_000_000,
        &saved.policy_fingerprint,
    );

    // 1. Scale circuit breakers: max_items (2) and max_reclaim_bytes (512 MiB).
    let candidates = vec![
        make_safe_cache_candidate("c1", dirs[0].clone(), 300 * 1024 * 1024),
        // c2 would exceed 512 MiB -> skipped by MaxBytesCircuitBreakerReached
        make_safe_cache_candidate("c2-over-bytes", dirs[1].clone(), 300 * 1024 * 1024),
        // c3 fits (300 + 200 = 500 MiB) and hits max_items = 2
        make_safe_cache_candidate("c3-fits", dirs[2].clone(), 200 * 1024 * 1024),
        // c4 exceeds max_items = 2 -> skipped by MaxItemsCircuitBreakerReached
        make_safe_cache_candidate("c4-over-items", dirs[3].clone(), 10 * 1024 * 1024),
    ];

    let plenty_vols = MockVolumeProbe::new(vec![
        VolumeCandidate::fixed(&vol, 20 * 1024 * 1024 * 1024),
        VolumeCandidate::fixed(other_vol, 20 * 1024 * 1024 * 1024),
    ]);
    let scale_report =
        evaluate_autopilot_run(&saved, &req, &candidates, &guard, &rm_free, &plenty_vols).unwrap();
    assert!(scale_report.circuit_breaker_hit);
    assert_eq!(scale_report.approved_candidates.len(), 2);
    assert_eq!(scale_report.total_approved_bytes, 500 * 1024 * 1024);
    assert!(scale_report
        .skipped_candidates
        .iter()
        .any(|s| s.candidate_id == "c2-over-bytes"
            && matches!(
                s.reason,
                AutopilotSkipReason::MaxBytesCircuitBreakerReached { .. }
            )));
    assert!(scale_report
        .skipped_candidates
        .iter()
        .any(|s| s.candidate_id == "c4-over-items"
            && matches!(
                s.reason,
                AutopilotSkipReason::MaxItemsCircuitBreakerReached { .. }
            )));

    // 2. Destination headroom circuit breaker: batch 500 MiB requires 600 MiB + 2 GiB!
    let expected_req_bytes = compute_autopilot_quarantine_required_bytes(500 * 1024 * 1024);
    assert_eq!(
        expected_req_bytes,
        600 * 1024 * 1024 + AUTOPILOT_QUARANTINE_HEADROOM_FLOOR_BYTES
    );
    let tight_vols = MockVolumeProbe::new(vec![
        VolumeCandidate::fixed(&vol, 20 * 1024 * 1024 * 1024),
        VolumeCandidate::fixed(other_vol, expected_req_bytes - 1),
    ]);
    let headroom_report =
        evaluate_autopilot_run(&saved, &req, &candidates, &guard, &rm_free, &tight_vols).unwrap();
    assert_eq!(headroom_report.status, AutopilotRunStatus::Blocked);
    assert_eq!(headroom_report.effective_mode, AutopilotRunMode::DryRun);
    assert!(headroom_report.downgraded_to_preflight);
    assert_eq!(
        headroom_report.cli_exit_code(),
        autopilot_exit_codes::POLICY_OR_GUARD_DENIED
    );
    assert!(matches!(
        headroom_report.block_reason,
        Some(AutopilotBlockReason::InsufficientQuarantineHeadroom { .. })
    ));

    // 3. Single-drive host MUST downgrade auto_execute to preflight_only + Blocked (NEVER direct delete or same-drive staging).
    let single_vol = MockVolumeProbe::single_drive(&vol, 50 * 1024 * 1024 * 1024);
    let single_report =
        evaluate_autopilot_run(&saved, &req, &candidates, &guard, &rm_free, &single_vol).unwrap();
    assert_eq!(single_report.status, AutopilotRunStatus::Blocked);
    assert_eq!(single_report.effective_mode, AutopilotRunMode::DryRun);
    assert!(single_report.downgraded_to_preflight);
    assert!(matches!(
        single_report.block_reason,
        Some(AutopilotBlockReason::NoCrossDriveQuarantineVolume { .. })
    ));

    // 4. Restart Manager locked process -> conservatively skipped without closing any process.
    let rm_locked = MockLockInspector::locked_with(vec![LockingProcess {
        pid: 4242,
        process_start_time_100ns: 1,
        app_name: "code.exe".to_string(),
        service_short_name: None,
        app_type: LockingAppType::MainWindow,
        session_id: 1,
        restartable: true,
        executable_path: None,
    }]);
    let locked_report = evaluate_autopilot_run(
        &saved,
        &req,
        &candidates[..1],
        &guard,
        &rm_locked,
        &plenty_vols,
    )
    .unwrap();
    assert!(locked_report.approved_candidates.is_empty());
    assert!(matches!(
        locked_report.skipped_candidates[0].reason,
        AutopilotSkipReason::LockedByProcesses {
            process_count: 1,
            ..
        }
    ));

    // 5. Restart Manager truncated == true (even with 0 detected processes) -> conservatively skipped!
    let rm_truncated = TruncatedLockInspector { scanned: 4096 };
    let truncated_report = evaluate_autopilot_run(
        &saved,
        &req,
        &candidates[..1],
        &guard,
        &rm_truncated,
        &plenty_vols,
    )
    .unwrap();
    assert!(truncated_report.approved_candidates.is_empty());
    assert!(matches!(
        truncated_report.skipped_candidates[0].reason,
        AutopilotSkipReason::RestartManagerTruncated {
            scanned_file_count: 4096
        }
    ));
}

#[test]
fn schedule_due_math_respects_enabled_and_interval_hours() {
    let mut store = AutopilotLedgerStore::open_in_memory().unwrap();
    let mut draft = AutopilotScheduleDraft::default_for(
        "due-check",
        "到期检查",
        "C:",
        AutopilotScheduleKind::SafeCache,
    );
    draft.interval_hours = 12;
    draft.enabled = false;
    let disabled = store
        .upsert_schedule(&build_validated_autopilot_schedule(&draft).unwrap())
        .unwrap();
    assert!(!is_schedule_due(&disabled, 1_700_000_000_000));

    let base = 1_700_000_000_000i64;
    let next = compute_next_run_at_ms(12, base);
    assert_eq!(next, base + 12 * 3_600_000);

    draft.enabled = true;
    draft.last_run_at_ms = Some(base);
    draft.next_run_at_ms = Some(next);
    let enabled = store
        .upsert_schedule(&build_validated_autopilot_schedule(&draft).unwrap())
        .unwrap();
    assert!(!is_schedule_due(&enabled, next - 1));
    assert!(is_schedule_due(&enabled, next));
}

#[test]
fn p1_1_onedrive_autopilot_enforces_live_reparse_sync_root_and_rm_lock_checks() {
    let sandbox = TempSandbox::new("p1_1_onedrive_live");
    let vol = sandbox.drive_letter();
    let od_root = sandbox.path().join("OneDrive");
    let od_docs = od_root.join("Docs");
    let outside = sandbox.path().join("OutsideProjects");
    fs::create_dir_all(&od_docs).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let legit_file = od_docs.join("movie.mkv");
    fs::write(&legit_file, b"legit").unwrap();
    let outside_file = outside.join("secret.bin");
    fs::write(&outside_file, b"secret").unwrap();

    let junction_inside_od = od_root.join("LinkedOutside");
    create_junction(&junction_inside_od, &outside).unwrap();
    let escaped_file = junction_inside_od.join("secret.bin");

    let mut env = BTreeMap::new();
    env.insert(
        "ONEDRIVE".to_string(),
        od_root.to_string_lossy().into_owned(),
    );
    let guard = PathGuard::from_user_context(&UserContext {
        user_sid: "S-1-5-21-1001-1002-1003-1001".to_string(),
        user_profile: sandbox.path().to_string_lossy().into_owned(),
        local_app_data: sandbox
            .path()
            .join("AppData\\Local")
            .to_string_lossy()
            .into_owned(),
        username: Some("Alice".to_string()),
        user_env_overrides: env,
    });

    let mut store = AutopilotLedgerStore::open_in_memory().unwrap();
    let mut draft = AutopilotScheduleDraft::default_for(
        "od-live-guard",
        "OneDrive Live Guard",
        &vol,
        AutopilotScheduleKind::OneDriveDehydrate,
    );
    draft.mode = AutopilotScheduleMode::AutoExecute;
    draft.confirm_autopilot_auto_execute = true;
    draft.config.min_age_days = Some(30);
    let saved = store
        .upsert_schedule(&build_validated_autopilot_schedule(&draft).unwrap())
        .unwrap();

    let make_od = |id: &str, path: PathBuf| AutopilotCandidate {
        candidate_id: id.to_string(),
        path,
        size_bytes: 50 * 1024 * 1024,
        kind: AutopilotCandidateKind::OneDriveDehydrate,
        requires_elevation: false,
        is_verified_safe_cache: false,
        category: None,
        ecosystem: None,
        is_high_confidence_dormant: false,
        age_days: Some(45),
        is_onedrive_pinned: false,
        is_onedrive_in_sync: true,
        is_active_cloud_sync_root: true,
        skip_live_fs_checks_in_dry_run: true,
        children_only: false,
    };

    let req = AutopilotEvaluationRequest::auto_execute_with_hash(
        1_700_000_000_000,
        &saved.policy_fingerprint,
    );
    let vols = MockVolumeProbe::single_drive(&vol, 20 * 1024 * 1024 * 1024);
    let rm_ok = MockLockInspector::unlocked();

    // 1. Junction escape inside OneDrive root MUST be blocked even when sync root returns true.
    let rep_escape = evaluate_autopilot_run_with_sync_root_verifier(
        &saved,
        &req,
        &[make_od("od-escape", escaped_file)],
        &guard,
        &rm_ok,
        &vols,
        |_| true,
    )
    .unwrap();
    assert!(rep_escape.approved_candidates.is_empty());
    assert!(matches!(
        rep_escape.skipped_candidates[0].reason,
        AutopilotSkipReason::GuardBlocked { .. }
    ));

    // 2. Inactive Cloud Filter sync root MUST fail closed even if caller lied `is_active_cloud_sync_root: true`.
    let rep_inactive = evaluate_autopilot_run_with_sync_root_verifier(
        &saved,
        &req,
        &[make_od("od-inactive", legit_file.clone())],
        &guard,
        &rm_ok,
        &vols,
        |_| false,
    )
    .unwrap();
    assert!(rep_inactive.approved_candidates.is_empty());
    assert!(matches!(
        rep_inactive.skipped_candidates[0].reason,
        AutopilotSkipReason::GuardBlocked { .. }
    ));

    // 3. Locked OneDrive file MUST be conservatively skipped by Restart Manager.
    let rm_locked = MockLockInspector::locked_with(vec![LockingProcess {
        pid: 8888,
        process_start_time_100ns: 1,
        app_name: "vlc.exe".to_string(),
        service_short_name: None,
        app_type: LockingAppType::MainWindow,
        session_id: 1,
        restartable: true,
        executable_path: None,
    }]);
    let rep_locked = evaluate_autopilot_run_with_sync_root_verifier(
        &saved,
        &req,
        &[make_od("od-locked", legit_file.clone())],
        &guard,
        &rm_locked,
        &vols,
        |_| true,
    )
    .unwrap();
    assert!(rep_locked.approved_candidates.is_empty());
    assert!(matches!(
        rep_locked.skipped_candidates[0].reason,
        AutopilotSkipReason::LockedByProcesses {
            process_count: 1,
            ..
        }
    ));

    // 4. Truncated Restart Manager report MUST conservatively skip.
    let rm_trunc = TruncatedLockInspector { scanned: 4096 };
    let rep_trunc = evaluate_autopilot_run_with_sync_root_verifier(
        &saved,
        &req,
        &[make_od("od-trunc", legit_file)],
        &guard,
        &rm_trunc,
        &vols,
        |_| true,
    )
    .unwrap();
    assert!(rep_trunc.approved_candidates.is_empty());
    assert!(matches!(
        rep_trunc.skipped_candidates[0].reason,
        AutopilotSkipReason::RestartManagerTruncated {
            scanned_file_count: 4096
        }
    ));

    let _ = fs::remove_dir(&junction_inside_od);
}

#[test]
fn p1_2_safe_cache_and_dormant_enforce_children_only_reparse_and_anti_cheat_guards() {
    let sandbox = TempSandbox::new("p1_2_safe_cache_guards");
    let vol = sandbox.drive_letter();
    let other_vol = if vol == "C:" { "D:" } else { "C:" };

    let profile = sandbox.path().join("Profile");
    let user_temp = profile.join("AppData\\Local\\Temp");
    fs::create_dir_all(&user_temp).unwrap();
    fs::write(user_temp.join("junk.tmp"), b"123").unwrap();

    let real_work = sandbox.path().join("WorkProjects");
    fs::create_dir_all(&real_work).unwrap();
    let junction_cache = sandbox.path().join("FakeCacheJunction");
    create_junction(&junction_cache, &real_work).unwrap();

    let anti_cheat_dir = sandbox.path().join("MyGame\\EasyAntiCheat\\cache");
    fs::create_dir_all(&anti_cheat_dir).unwrap();
    let link_to_ac = sandbox.path().join("BenignCache\\sub");
    fs::create_dir_all(link_to_ac.parent().unwrap()).unwrap();
    create_junction(&link_to_ac, &anti_cheat_dir).unwrap();
    let inner_via_ac_junction = link_to_ac.join("nested");
    fs::create_dir_all(&inner_via_ac_junction).unwrap();

    let guard = PathGuard::from_user_context(&UserContext {
        user_sid: "S-1-5-21-1001-1002-1003-1001".to_string(),
        user_profile: profile.to_string_lossy().into_owned(),
        local_app_data: profile
            .join("AppData\\Local")
            .to_string_lossy()
            .into_owned(),
        username: Some("Alice".to_string()),
        user_env_overrides: BTreeMap::new(),
    });

    let mut store = AutopilotLedgerStore::open_in_memory().unwrap();
    let mut draft = AutopilotScheduleDraft::default_for(
        "p1-2-safe",
        "P1-2 Safe Cache",
        &vol,
        AutopilotScheduleKind::SafeCache,
    );
    draft.mode = AutopilotScheduleMode::AutoExecute;
    draft.confirm_autopilot_auto_execute = true;
    let saved = store
        .upsert_schedule(&build_validated_autopilot_schedule(&draft).unwrap())
        .unwrap();

    let mut temp_without_children_only =
        make_safe_cache_candidate("temp-root-bad", user_temp.clone(), 4096);
    temp_without_children_only.children_only = false;

    let mut temp_with_children_only =
        make_safe_cache_candidate("temp-children-ok", user_temp.clone(), 4096);
    temp_with_children_only.children_only = true;

    let junction_cand = make_safe_cache_candidate("junction-to-work", junction_cache.clone(), 4096);
    let ac_lexical = make_safe_cache_candidate("ac-lexical", anti_cheat_dir.clone(), 4096);
    let ac_via_anc = make_safe_cache_candidate(
        "ac-via-ancestor-junction",
        inner_via_ac_junction.clone(),
        4096,
    );

    let candidates = vec![
        temp_without_children_only,
        temp_with_children_only,
        junction_cand,
        ac_lexical,
        ac_via_anc,
    ];

    let rm = MockLockInspector::unlocked();
    let vols = MockVolumeProbe::new(vec![
        VolumeCandidate::fixed(&vol, 20 * 1024 * 1024 * 1024),
        VolumeCandidate::fixed(other_vol, 50 * 1024 * 1024 * 1024),
    ]);
    let req = AutopilotEvaluationRequest::auto_execute_with_hash(
        1_700_000_000_000,
        &saved.policy_fingerprint,
    );
    let rep = evaluate_autopilot_run(&saved, &req, &candidates, &guard, &rm, &vols).unwrap();

    // Only `temp-children-ok` (with `children_only: true`) may be approved!
    assert_eq!(rep.approved_candidates.len(), 1);
    assert_eq!(rep.approved_candidates[0].candidate_id, "temp-children-ok");
    assert!(rep.approved_candidates[0].children_only);

    for blocked_id in [
        "temp-root-bad",
        "junction-to-work",
        "ac-lexical",
        "ac-via-ancestor-junction",
    ] {
        assert!(
            rep.skipped_candidates
                .iter()
                .any(|s| s.candidate_id == blocked_id
                    && matches!(s.reason, AutopilotSkipReason::GuardBlocked { .. })),
            "expected GuardBlocked for {blocked_id}, got: {:?}",
            rep.skipped_candidates
        );
    }

    let _ = fs::remove_dir(&junction_cache);
    let _ = fs::remove_dir(&link_to_ac);
}
