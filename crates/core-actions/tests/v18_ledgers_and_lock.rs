use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use core_actions::{
    compute_usn_advisory_cooldown_key, generate_autopilot_run_id, generate_autopilot_schedule_id,
    generate_uninstall_session_id, ActionError, AuditActionType, AuditLogFilter, AuditLogStore,
    AutopilotFileLock, AutopilotLedgerStore, AutopilotRunCompletion, AutopilotRunFilter,
    AutopilotRunMode, AutopilotRunStatus, AutopilotRunTriggerSource, AutopilotScheduleKind,
    AutopilotScheduleMode, NewAutopilotRun, NewUninstallSession, UninstallInstallKind,
    UninstallLaunchMethod, UninstallSessionFilter, UninstallSessionStatus, UninstallSessionStore,
    UpsertAutopilotSchedule, UpsertUsnAdvisoryCooldown, UsnAdvisoryActionTaken,
    UsnAdvisoryCooldownStore,
};
use core_protocol::{DataDirMode, DataDirResolution};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDataDir {
    root: PathBuf,
}

impl TempDataDir {
    fn new(label: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "diskpulse_v18_ledgers_{label}_{}_{}_{}",
            std::process::id(),
            nanos,
            seq
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("failed to create temp test data dir");
        Self { root }
    }

    fn resolution(&self) -> DataDirResolution {
        DataDirResolution {
            root: self.root.clone(),
            mode: DataDirMode::Portable,
            portable_candidate: self.root.clone(),
            fallback_reason: None,
        }
    }
}

impl Drop for TempDataDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn v18_audit_action_types_roundtrip_canonical_snake_case() {
    let cases = [
        (AuditActionType::UninstallLaunch, "uninstall_launch"),
        (
            AuditActionType::UninstallResidueReclaim,
            "uninstall_residue_reclaim",
        ),
        (AuditActionType::DuplicateQuarantine, "duplicate_quarantine"),
        (AuditActionType::AutopilotRun, "autopilot_run"),
        (AuditActionType::PlaybookExecute, "playbook_execute"),
        (AuditActionType::AiRecipeRecommend, "ai_recipe_recommend"),
    ];

    for (variant, wire) in cases {
        assert_eq!(variant.as_str(), wire);
        assert_eq!(AuditActionType::from_str(wire).unwrap(), variant);
        let encoded = serde_json::to_string(&variant).unwrap();
        assert_eq!(encoded, format!("\"{wire}\""));
        let decoded: AuditActionType = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, variant);
    }
}

#[test]
fn uninstall_sessions_lifecycle_commits_same_tx_audit_logs() {
    let tmp = TempDataDir::new("uninstall");
    let data_dir = tmp.resolution();

    let mut store = UninstallSessionStore::open_in_data_dir(&data_dir).unwrap();
    let session_id = generate_uninstall_session_id();
    let (created, launch_audit) = store
        .create_session(&NewUninstallSession {
            session_id: session_id.clone(),
            software_id: "win32:example-app".to_string(),
            display_name: "Example App".to_string(),
            publisher: Some("Example Corp".to_string()),
            install_kind: UninstallInstallKind::Win32,
            registry_key: Some(
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Example".to_string(),
            ),
            package_family_name: None,
            launch_method: UninstallLaunchMethod::MsSettings,
            before_paths_json:
                r#"["C:\\Program Files\\Example","C:\\Users\\Dev\\AppData\\Local\\Example"]"#
                    .to_string(),
            before_total_bytes: 512 * 1024 * 1024,
            created_at_ms: Some(1_700_000_000_000),
        })
        .unwrap();

    assert_eq!(created.status, UninstallSessionStatus::WaitingUninstall);
    assert_eq!(launch_audit.action_type, AuditActionType::UninstallLaunch);
    assert_eq!(launch_audit.reclaimed, 0);
    assert!(launch_audit.success);

    // Reject reclaiming while still waiting_uninstall
    let bad = store
        .mark_reclaimed(&session_id, 1024, 1024, None, Some(1_700_000_001_000))
        .unwrap_err();
    assert_eq!(bad.code(), "invalid_uninstall_session_state");

    // Transition waiting_uninstall -> still_installed -> residue_ready
    let still = store
        .update_scan_result(
            &session_id,
            UninstallSessionStatus::StillInstalled,
            None,
            Some(1_700_000_002_000),
        )
        .unwrap();
    assert_eq!(still.status, UninstallSessionStatus::StillInstalled);

    let ready = store
        .update_scan_result(
            &session_id,
            UninstallSessionStatus::ResidueReady,
            Some(r#"{"candidates":[{"path":"C:\\Users\\Dev\\AppData\\Local\\Example","bytes":4096}]}"#),
            Some(1_700_000_003_000),
        )
        .unwrap();
    assert_eq!(ready.status, UninstallSessionStatus::ResidueReady);
    assert_eq!(
        store
            .count_sessions(&UninstallSessionFilter {
                active_only: true,
                ..Default::default()
            })
            .unwrap(),
        1
    );

    let (reclaimed, reclaim_audit) = store
        .mark_reclaimed(
            &session_id,
            4096,
            4096,
            Some("cross-drive quarantine"),
            Some(1_700_000_004_000),
        )
        .unwrap();
    assert_eq!(reclaimed.status, UninstallSessionStatus::Reclaimed);
    assert_eq!(reclaimed.reclaimed_bytes, 4096);
    assert_eq!(
        reclaim_audit.action_type,
        AuditActionType::UninstallResidueReclaim
    );
    assert_eq!(reclaim_audit.reclaimed, 4096);

    // Verify both audit entries are persisted in shared diskpulse.db
    let audit_store = AuditLogStore::open_in_data_dir(&data_dir).unwrap();
    let launch_logs = audit_store
        .list(&AuditLogFilter {
            action_type: Some(AuditActionType::UninstallLaunch),
            ..Default::default()
        })
        .unwrap();
    let reclaim_logs = audit_store
        .list(&AuditLogFilter {
            action_type: Some(AuditActionType::UninstallResidueReclaim),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(launch_logs.len(), 1);
    assert_eq!(reclaim_logs.len(), 1);
}

#[test]
fn usn_advisory_cooldowns_key_normalization_mute_and_prune() {
    let k1 = compute_usn_advisory_cooldown_key(
        "c:\\",
        r"C:\Users\Dev\AppData\Local\npm-cache\",
        "software_safe_cache",
    );
    let k2 = compute_usn_advisory_cooldown_key(
        "C:",
        "c:/users/dev/appdata/local/npm-cache",
        "SOFTWARE_SAFE_CACHE",
    );
    assert_eq!(k1, k2);
    assert_eq!(k1.len(), 64);

    let mut store = UsnAdvisoryCooldownStore::open_in_memory().unwrap();
    let snoozed = store
        .upsert_cooldown(&UpsertUsnAdvisoryCooldown {
            cooldown_key: None,
            volume: "C:".to_string(),
            path_prefix: r"C:\Users\Dev\AppData\Local\npm-cache".to_string(),
            suggested_recipe_kind: "software_safe_cache".to_string(),
            action_taken: UsnAdvisoryActionTaken::Snoozed,
            cooldown_until_ms: 2_000,
            baseline_delta_bytes: 500 * 1024 * 1024,
            updated_at_ms: Some(1_000),
        })
        .unwrap();
    assert_eq!(snoozed.cooldown_key, k1);
    assert_eq!(snoozed.cooldown_until_ms, 2_000);

    let muted = store
        .upsert_cooldown(&UpsertUsnAdvisoryCooldown {
            cooldown_key: None,
            volume: "C:".to_string(),
            path_prefix: r"C:\Users\Dev\Downloads".to_string(),
            suggested_recipe_kind: "known_folder_redirect".to_string(),
            action_taken: UsnAdvisoryActionTaken::Muted,
            cooldown_until_ms: 123, // must be forced to i64::MAX for Muted
            baseline_delta_bytes: 1024,
            updated_at_ms: Some(1_500),
        })
        .unwrap();
    assert_eq!(muted.cooldown_until_ms, i64::MAX);
    assert_eq!(store.list_muted(Some("C:")).unwrap().len(), 1);

    // Pruning at t=5000 removes expired snooze but NEVER removes muted entries
    let pruned = store.prune_expired(5_000).unwrap();
    assert_eq!(pruned, 1);
    assert!(store.get(&snoozed.cooldown_key).unwrap().is_none());
    assert!(store.get(&muted.cooldown_key).unwrap().is_some());

    // Explicit unmute removes muted entry
    assert!(store.remove(&muted.cooldown_key).unwrap());
    assert!(store.list_muted(None).unwrap().is_empty());
}

#[test]
fn autopilot_schedules_runs_and_startup_interrupted_recovery() {
    let tmp = TempDataDir::new("autopilot");
    let data_dir = tmp.resolution();
    let mut store = AutopilotLedgerStore::open_in_data_dir(&data_dir).unwrap();

    // Canonical serde for OneDriveDehydrate schedule kind
    assert_eq!(
        serde_json::to_string(&AutopilotScheduleKind::OneDriveDehydrate).unwrap(),
        "\"onedrive_dehydrate\""
    );
    assert_eq!(
        serde_json::from_str::<AutopilotScheduleKind>("\"one_drive_dehydrate\"").unwrap(),
        AutopilotScheduleKind::OneDriveDehydrate
    );

    // Reject playbook_preflight with auto_execute
    let err = store
        .upsert_schedule(&UpsertAutopilotSchedule {
            schedule_id: "sched-bad".to_string(),
            name: "Bad Playbook".to_string(),
            volume: "C:".to_string(),
            schedule_kind: AutopilotScheduleKind::PlaybookPreflight,
            playbook_id: Some("weekly-dev".to_string()),
            mode: AutopilotScheduleMode::AutoExecute,
            enabled: true,
            interval_hours: 24,
            max_reclaim_bytes: 1024 * 1024 * 1024,
            max_items: 50,
            config_json: "{}".to_string(),
            policy_fingerprint: "sha256-deadbeef".to_string(),
            os_task_registered: false,
            last_run_at_ms: None,
            next_run_at_ms: None,
            now_ms: Some(1_000),
        })
        .unwrap_err();
    assert_eq!(err.code(), "invalid_autopilot_schedule");

    // Persist valid schedule
    let sched_id = generate_autopilot_schedule_id();
    let sched = store
        .upsert_schedule(&UpsertAutopilotSchedule {
            schedule_id: sched_id.clone(),
            name: "Daily Safe Cache Preflight".to_string(),
            volume: "C:".to_string(),
            schedule_kind: AutopilotScheduleKind::SafeCache,
            playbook_id: None,
            mode: AutopilotScheduleMode::PreflightOnly,
            enabled: true,
            interval_hours: 24,
            max_reclaim_bytes: 5 * 1024 * 1024 * 1024,
            max_items: 50,
            config_json: r#"{"categories":["dev","ai"]}"#.to_string(),
            policy_fingerprint: "sha256-abcdef01".to_string(),
            os_task_registered: false,
            last_run_at_ms: None,
            next_run_at_ms: Some(2_000),
            now_ms: Some(1_000),
        })
        .unwrap();
    assert_eq!(sched.schedule_id, sched_id);

    // Dry-run completion must record 0 reclaimed bytes in audit_logs even if reclaimed_bytes passed
    let run1_id = generate_autopilot_run_id();
    let (r1, a1_start) = store
        .begin_run(&NewAutopilotRun {
            run_id: run1_id.clone(),
            schedule_id: Some(sched_id.clone()),
            trigger_source: AutopilotRunTriggerSource::DesktopScheduler,
            mode: AutopilotRunMode::DryRun,
            summary: "Running dry-run preflight".to_string(),
            started_at_ms: Some(2_000),
        })
        .unwrap();
    assert_eq!(r1.status, AutopilotRunStatus::Running);
    assert_eq!(a1_start.action_type, AuditActionType::AutopilotRun);

    let (r1_done, a1_done) = store
        .finish_run(
            &run1_id,
            &AutopilotRunCompletion {
                status: AutopilotRunStatus::Succeeded,
                candidates_found: 7,
                items_processed: 0,
                reclaimed_bytes: 0,
                cross_volume_moved_bytes: 0,
                same_volume_staged_bytes: 0,
                pending_async_bytes: 0,
                summary: "Preflight found 7 candidates".to_string(),
                report_json: Some(r#"{"candidates":7}"#.to_string()),
                finished_at_ms: Some(2_500),
            },
        )
        .unwrap();
    assert_eq!(r1_done.status, AutopilotRunStatus::Succeeded);
    assert_eq!(a1_done.reclaimed, 0);

    // Seed two running runs: one stale (crashed), one live (active_run_ids)
    let stale_id = "aprun-stale-crash".to_string();
    let live_id = "aprun-live-active".to_string();
    store
        .begin_run(&NewAutopilotRun {
            run_id: stale_id.clone(),
            schedule_id: Some(sched_id.clone()),
            trigger_source: AutopilotRunTriggerSource::CliHeadless,
            mode: AutopilotRunMode::AutoExecute,
            summary: "CLI auto run".to_string(),
            started_at_ms: Some(3_000),
        })
        .unwrap();
    store
        .begin_run(&NewAutopilotRun {
            run_id: live_id.clone(),
            schedule_id: Some(sched_id.clone()),
            trigger_source: AutopilotRunTriggerSource::ManualTest,
            mode: AutopilotRunMode::DryRun,
            summary: "Active run".to_string(),
            started_at_ms: Some(3_100),
        })
        .unwrap();

    let mut active = HashSet::new();
    active.insert(live_id.clone());
    let recovered = store
        .mark_stale_running_as_interrupted(&active, Some(4_000))
        .unwrap();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].run_id, stale_id);
    assert_eq!(recovered[0].status, AutopilotRunStatus::Interrupted);
    assert_eq!(recovered[0].finished_at_ms, Some(4_000));

    // Active run remains running
    assert_eq!(
        store.get_run(&live_id).unwrap().unwrap().status,
        AutopilotRunStatus::Running
    );

    // Check summary & filtered list
    let summary = store.summary().unwrap();
    assert_eq!(summary.total_schedules, 1);
    assert_eq!(summary.enabled_schedules, 1);
    assert_eq!(summary.total_runs, 3);
    assert_eq!(summary.succeeded_runs, 1);
    assert_eq!(summary.interrupted_runs, 1);
    assert_eq!(summary.total_reclaimed_bytes, 0);

    let interrupted_only = store
        .list_runs(&AutopilotRunFilter {
            status: Some(AutopilotRunStatus::Interrupted),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(interrupted_only.len(), 1);

    // Verify same-transaction audit log entries exist in diskpulse.db
    let audit_store = AuditLogStore::open_in_data_dir(&data_dir).unwrap();
    let autopilot_audits = audit_store
        .list(&AuditLogFilter {
            action_type: Some(AuditActionType::AutopilotRun),
            ..Default::default()
        })
        .unwrap();
    // 3 begin_run + 1 finish_run + 1 startup_crash_recovery = 5
    assert_eq!(autopilot_audits.len(), 5);
}

#[test]
fn autopilot_file_lock_enforces_exclusivity_and_releases_on_drop() {
    let tmp = TempDataDir::new("lock");
    let data_dir = tmp.resolution();

    let guard1 = AutopilotFileLock::try_acquire_in_data_dir(&data_dir).unwrap();
    assert_eq!(guard1.lock_path(), data_dir.autopilot_lock_path().as_path());
    assert!(data_dir.autopilot_lock_path().exists());

    // Second acquisition while guard1 is alive must fail immediately with AutopilotLockBusy
    let err = AutopilotFileLock::try_acquire_in_data_dir(&data_dir).unwrap_err();
    assert!(matches!(err, ActionError::AutopilotLockBusy { .. }));
    assert_eq!(err.code(), "autopilot_lock_busy");

    // Dropping guard1 immediately releases the OS lock
    drop(guard1);
    let guard2 = AutopilotFileLock::try_acquire_in_data_dir(&data_dir).unwrap();
    drop(guard2);

    // Directory at lock path must be rejected
    let dir_lock_path = tmp.root.join("lock_as_dir");
    fs::create_dir_all(&dir_lock_path).unwrap();
    let dir_err = AutopilotFileLock::try_acquire(&dir_lock_path).unwrap_err();
    assert_eq!(dir_err.code(), "invalid_path");
}
