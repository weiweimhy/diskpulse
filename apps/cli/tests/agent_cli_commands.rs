//! Integration tests for DiskPulse Agent-ready CLI commands (`summary`, `tree`, `inspect`,
//! `large-files`, `software`, `snapshots`, `diff`, `quarantine list`, `plan`, `apply`).

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use core_actions::{
    ActionError, AuditActionType, AuditLogFilter, AuditLogStore, LockCheckOptions, LockCheckReport,
    LockInspector, LockingAppType, LockingProcess, MockCfFileBehavior, MockCloudFilterRuntime,
    MockLockInspector, MockVolumeProbe, OneDriveAccountKind, OneDriveSyncRootInfo, VolumeCandidate,
    ONEDRIVE_WIN_ATTR_PINNED,
};
use core_mft::{encode_tree_binary, walk_directory_tree, WalkOptions};
use core_protocol::{
    BackendKind, DataDirMode, DataDirResolution, GhostBreakdown, HelperConnectionState,
    HelperStatus, InstalledSoftwareInventoryPayload, IpcError, IpcErrorCode, PongInfo,
    PrivilegedBackend, ScanMode, ScanVolumeIpcOutput, ScanVolumeIpcRequest, ScanVolumeMeta,
    SnapshotTrigger, UserContext, VolumeSummary,
};
use core_rules::{
    AppxPackageEntry, AppxSource, EnvContext, InstalledSoftwareInventory, UninstallEntry,
    UninstallSource,
};
use core_snapshot::{PruneOptions, SnapshotStore};
use diskpulse_cli::agent_inspect::{
    DiffReportDto, HotspotsReportDto, InspectReportDto, LargeFilesReportDto,
    QuarantineListReportDto, SnapshotCreateReportDto, SnapshotsReportDto, SoftwareReportDto,
    SummaryReportDto, TreeReportDto,
};
use diskpulse_cli::agent_plan::{
    compute_cli_plan_hash, CliActionPlan, CliApplyReport, CliPlanItem, QuarantinePurgeReportDto,
};
use diskpulse_cli::args::CliPlanActionKind;
use diskpulse_cli::engine::CliRuntimeOverrides;
use diskpulse_cli::output::PreflightReport;
use diskpulse_cli::{exit_codes, run_with_args};

fn temp_sandbox(label: &str) -> PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "diskpulse_agent_cli_{label}_{}_{}",
        std::process::id(),
        ts
    ));
    fs::create_dir_all(&dir).unwrap();
    fs::canonicalize(&dir)
        .ok()
        .and_then(|p| {
            p.to_str()
                .map(|s| PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(s)))
        })
        .unwrap_or(dir)
}

fn rules_dir_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("rules")
}

fn make_user_context(profile: &str) -> UserContext {
    UserContext {
        user_sid: "S-1-5-21-1000-2000-3000-1001".to_string(),
        username: Some("Alice".to_string()),
        user_profile: profile.to_string(),
        local_app_data: format!(r"{profile}\AppData\Local"),
        user_env_overrides: std::collections::BTreeMap::new(),
    }
}

fn make_env(profile: &str) -> EnvContext {
    let mut env = EnvContext::new();
    env.set("USERPROFILE", profile);
    env.set("LOCALAPPDATA", format!(r"{profile}\AppData\Local"));
    env.set("APPDATA", format!(r"{profile}\AppData\Roaming"));
    env.set("TEMP", format!(r"{profile}\AppData\Local\Temp"));
    env.set("SYSTEMROOT", r"C:\Windows");
    env
}

#[test]
fn agent_readonly_commands_cover_summary_tree_inspect_large_files_software_snapshots_diff() {
    let root = temp_sandbox("readonly");
    let data_dir = root.join("data");
    let vol_root = root.join("vol_c");
    fs::create_dir_all(&data_dir).unwrap();

    let npm_dir = vol_root.join(r"Users\Alice\AppData\Local\npm-cache");
    let acme_install = vol_root.join(r"Program Files\Acme Studio");
    let acme_data = vol_root.join(r"Users\Alice\AppData\Local\Acme Studio\RenderCache");
    let big_dir = vol_root.join(r"Users\Alice\Downloads");
    fs::create_dir_all(&npm_dir).unwrap();
    fs::create_dir_all(&acme_install).unwrap();
    fs::create_dir_all(&acme_data).unwrap();
    fs::create_dir_all(&big_dir).unwrap();

    fs::write(npm_dir.join("pkg.tgz"), vec![1u8; 400_000]).unwrap();
    fs::write(acme_install.join("acme.exe"), vec![2u8; 250_000]).unwrap();
    fs::write(acme_data.join("frame.cache"), vec![3u8; 600_000]).unwrap();
    fs::write(big_dir.join("installer.iso"), vec![4u8; 2_500_000]).unwrap();

    let mut inv = InstalledSoftwareInventory::default();
    inv.uninstall_entries.push(UninstallEntry {
        source: UninstallSource::Hklm64,
        registry_key: "AcmeStudio".to_string(),
        display_name: Some("Acme Studio".to_string()),
        publisher: Some("Acme Corp".to_string()),
        install_location: Some(r"C:\Program Files\Acme Studio".to_string()),
        display_icon: None,
        uninstall_string: None,
        is_system_component: false,
    });

    let overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(r"C:\Users\Alice")),
        env_context: Some(make_env(r"C:\Users\Alice")),
        lock_inspector: Some(Arc::new(MockLockInspector::default())),
        software_inventory: Some(inv),
        now_ms: Some(1_765_000_000_000),
        ..CliRuntimeOverrides::default()
    };

    let data_arg = data_dir.to_string_lossy().to_string();
    let walk_arg = vol_root.to_string_lossy().to_string();
    let rules_arg = rules_dir_path().to_string_lossy().to_string();

    // 1. summary --json --redact-paths
    let res = run_with_args(
        [
            "summary",
            "--volume",
            "C:",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--redact-paths",
            "--json",
        ],
        &overrides,
    );
    assert_eq!(res.exit_code, exit_codes::SUCCESS, "stderr={}", res.stderr);
    let summary: SummaryReportDto = serde_json::from_str(&res.stdout).unwrap();
    assert!(summary.read_only);
    assert!(summary.paths_redacted);
    assert_eq!(summary.total_files, 4);
    assert!(!res.stdout.contains("Alice"));

    // 2. tree --depth 3 --json --redact-paths
    let res = run_with_args(
        [
            "tree",
            "--volume",
            "C:",
            "--path",
            r"C:\Users\Alice\AppData\Local",
            "--depth",
            "2",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--redact-paths",
            "--json",
        ],
        &overrides,
    );
    assert_eq!(res.exit_code, exit_codes::SUCCESS, "stderr={}", res.stderr);
    let tree_rep: TreeReportDto = serde_json::from_str(&res.stdout).unwrap();
    assert!(tree_rep.root_path.contains("%USERPROFILE%"));
    assert!(tree_rep.entries.iter().any(|e| e.name == "npm-cache"));
    assert!(!res.stdout.contains("Alice"));

    // 3. inspect --path <dir> --json --redact-paths
    let res = run_with_args(
        [
            "inspect",
            "--path",
            r"C:\Users\Alice\AppData\Local\Acme Studio\RenderCache",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--redact-paths",
            "--json",
        ],
        &overrides,
    );
    assert_eq!(res.exit_code, exit_codes::SUCCESS, "stderr={}", res.stderr);
    let inspect: InspectReportDto = serde_json::from_str(&res.stdout).unwrap();
    assert_eq!(inspect.schema_version, 2);
    assert!(!inspect.file_contents_read);
    assert!(inspect.paths_redacted);
    assert_eq!(inspect.items.len(), 1);
    let target = &inspect.items[0];
    assert_eq!(target.status, "ok");
    assert!(target
        .path
        .as_deref()
        .unwrap_or("")
        .contains("%USERPROFILE%"));
    assert_eq!(target.facts.as_ref().unwrap().file_count, 1);
    assert!(target
        .evidence
        .as_ref()
        .unwrap()
        .profile
        .as_ref()
        .unwrap()
        .extensions_top
        .iter()
        .any(|e| e.extension == ".cache"));
    assert!(target
        .evidence
        .as_ref()
        .unwrap()
        .software_attribution
        .as_ref()
        .is_some_and(|a| a.display_name.contains("Acme Studio")));

    // 4. large-files --min-size-mb 1 --ext iso --json
    let res = run_with_args(
        [
            "large-files",
            "--volume",
            "C:",
            "--min-size-mb",
            "1",
            "--ext",
            "iso",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--redact-paths",
            "--json",
        ],
        &overrides,
    );
    assert_eq!(res.exit_code, exit_codes::SUCCESS, "stderr={}", res.stderr);
    let large: LargeFilesReportDto = serde_json::from_str(&res.stdout).unwrap();
    assert_eq!(large.items.len(), 1);
    assert_eq!(large.items[0].name, "installer.iso");
    assert!(large.items[0].path.contains("%USERPROFILE%"));
    assert!(large.items[0].facts.filesystem.is_some());

    // 5. software --search acme --json
    let res = run_with_args(
        [
            "software",
            "--volume",
            "C:",
            "--search",
            "acme",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--redact-paths",
            "--json",
        ],
        &overrides,
    );
    assert_eq!(res.exit_code, exit_codes::SUCCESS, "stderr={}", res.stderr);
    let sw: SoftwareReportDto = serde_json::from_str(&res.stdout).unwrap();
    assert_eq!(sw.items.len(), 1);
    assert_eq!(sw.items[0].display_name, "Acme Studio");
    assert!(sw.items[0].install_body_bytes >= 250_000);
    assert!(sw.items[0].other_attributed_bytes >= 600_000);
    assert!(sw.items[0].paths_total >= 2);

    // 6. Seed a baseline snapshot, add a 2 MiB file, then test `snapshots` and `diff`.
    let tree_before = walk_directory_tree(&vol_root, "C:", &WalkOptions::default()).unwrap();
    let res_dir = DataDirResolution {
        root: data_dir.clone(),
        mode: DataDirMode::Portable,
        portable_candidate: data_dir.clone(),
        fallback_reason: None,
    };
    let mut snap_store = SnapshotStore::open_in_data_dir(&res_dir).unwrap();
    let base_summary = VolumeSummary {
        volume: "C:".to_string(),
        label: None,
        filesystem: Some("NTFS".to_string()),
        scan_mode: ScanMode::WalkFallback,
        total_capacity: 100_000_000,
        free_bytes: 50_000_000,
        total_used: tree_before.root().allocated_bytes,
        file_allocated: tree_before.root().allocated_bytes,
        ghost_bytes: 0,
        meta_file_bytes: 0,
        total_files: tree_before.root().file_count,
        total_dirs: tree_before.root().dir_count,
        scanned_at: 1_764_900_000_000,
        scan_duration_ms: 10,
        ghost_breakdown: GhostBreakdown::from_ghost_and_vss(0, None),
        system_highlights: Vec::new(),
    };
    let meta = core_protocol::SnapshotMeta::from_volume_summary(
        "snap_baseline_001".to_string(),
        SnapshotTrigger::Manual,
        "baseline".to_string(),
        &base_summary,
    );
    snap_store
        .save_directory_tree(meta, &tree_before, &PruneOptions::default())
        .unwrap();

    fs::write(npm_dir.join("new_surge.tgz"), vec![9u8; 3_000_000]).unwrap();

    let snaps_res = run_with_args(
        [
            "snapshots",
            "--volume",
            "C:",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(snaps_res.exit_code, exit_codes::SUCCESS);
    let snaps: SnapshotsReportDto = serde_json::from_str(&snaps_res.stdout).unwrap();
    assert_eq!(snaps.items.len(), 1);

    let diff_res = run_with_args(
        [
            "diff",
            "--volume",
            "C:",
            "--min-delta-mb",
            "1",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--redact-paths",
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        diff_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        diff_res.stderr
    );
    let diff: DiffReportDto = serde_json::from_str(&diff_res.stdout).unwrap();
    assert!(diff.delta_file_allocated > 2_000_000);
    assert!(diff.items.iter().any(|it| it.path.contains("npm-cache")));
    assert!(!diff_res.stdout.contains("Alice"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn agent_two_stage_plan_and_apply_enforces_hash_blacklist_no_direct_delete_and_honest_quarantine() {
    let root = temp_sandbox("plan_apply");
    let data_dir = root.join("data");
    let fake_user = root.join("profile_alice");
    let cache_dir = fake_user.join("AppData").join("Local").join("MyToolCache");
    let quarantine_root = root.join("quarantine_d");
    let plan_file = root.join("plan.json");

    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&quarantine_root).unwrap();
    fs::write(cache_dir.join("blob.bin"), vec![7u8; 64 * 1024]).unwrap();

    let source_drive = format!(
        "{}:",
        cache_dir
            .to_string_lossy()
            .chars()
            .next()
            .unwrap()
            .to_ascii_uppercase()
    );
    let other_drive = if source_drive == "D:" { "E:" } else { "D:" };
    let vp = MockVolumeProbe::new(vec![
        VolumeCandidate::fixed(&source_drive, 50 * 1024 * 1024 * 1024),
        VolumeCandidate::fixed(other_drive, 50 * 1024 * 1024 * 1024)
            .with_root_override(&quarantine_root),
    ]);

    let overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(&fake_user.to_string_lossy())),
        env_context: Some(make_env(&fake_user.to_string_lossy())),
        lock_inspector: Some(Arc::new(MockLockInspector::default())),
        volume_probe: Some(Arc::new(vp)),
        quarantine_cross_drive_root_override: Some(quarantine_root.clone()),
        now_ms: Some(1_765_100_000_000),
        ..CliRuntimeOverrides::default()
    };

    let data_arg = data_dir.to_string_lossy().to_string();
    let cache_arg = cache_dir.to_string_lossy().to_string();
    let plan_arg = plan_file.to_string_lossy().to_string();

    // 1. Direct delete MUST be rejected at parse time with exit code 3 (POLICY_OR_GUARD_DENIED).
    let del_res = run_with_args(
        [
            "plan",
            "--action",
            "direct-delete",
            "--volume",
            &source_drive,
            "--target",
            &cache_arg,
            "--data-dir",
            &data_arg,
        ],
        &overrides,
    );
    assert_eq!(del_res.exit_code, exit_codes::POLICY_OR_GUARD_DENIED);

    // 2. Blacklisted C:\Windows\System32 MUST be marked blocked in plan (exit code 3).
    let sys_res = run_with_args(
        [
            "plan",
            "--action",
            "quarantine",
            "--volume",
            "C:",
            "--target",
            r"C:\Windows\System32",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(sys_res.exit_code, exit_codes::POLICY_OR_GUARD_DENIED);
    let sys_plan: CliActionPlan = serde_json::from_str(&sys_res.stdout).unwrap();
    assert_eq!(sys_plan.allowed_count, 0);
    assert!(!sys_plan.executable);

    // 3. Valid plan writes plan.json with deterministic SHA-256 `plan_hash`.
    let plan_res = run_with_args(
        [
            "plan",
            "--action",
            "quarantine",
            "--volume",
            &source_drive,
            "--target",
            &cache_arg,
            "--quarantine-drive",
            other_drive,
            "--output",
            &plan_arg,
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        plan_res.exit_code,
        exit_codes::SUCCESS,
        "stdout={} stderr={}",
        plan_res.stdout,
        plan_res.stderr
    );
    let plan: CliActionPlan = serde_json::from_str(&plan_res.stdout).unwrap();
    assert!(plan.executable);
    assert_eq!(plan.allowed_count, 1);
    assert_eq!(plan.plan_hash.len(), 64);

    // 4. `apply` with wrong hash MUST be rejected (exit code 3).
    let bad_hash = run_with_args(
        [
            "apply",
            "--plan-file",
            &plan_arg,
            "--confirm-plan-hash",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--execute",
            "--data-dir",
            &data_arg,
        ],
        &overrides,
    );
    assert_eq!(bad_hash.exit_code, exit_codes::POLICY_OR_GUARD_DENIED);
    assert!(
        cache_dir.exists(),
        "cache_dir must remain untouched on hash mismatch"
    );

    // 5. `apply` without `--execute` defaults to dry-run (leaves disk untouched).
    let dry_res = run_with_args(
        [
            "apply",
            "--plan-file",
            &plan_arg,
            "--confirm-plan-hash",
            &plan.plan_hash,
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        dry_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        dry_res.stderr
    );
    let dry_rep: CliApplyReport = serde_json::from_str(&dry_res.stdout).unwrap();
    assert!(dry_rep.dry_run);
    assert!(cache_dir.exists(), "dry-run must NOT mutate disk");

    // 6. `apply --execute` with matching `--confirm-plan-hash` quarantines target & records ledger.
    let exec_res = run_with_args(
        [
            "apply",
            "--plan-file",
            &plan_arg,
            "--confirm-plan-hash",
            &plan.plan_hash,
            "--execute",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        exec_res.exit_code,
        exit_codes::SUCCESS,
        "stdout={} stderr={}",
        exec_res.stdout,
        exec_res.stderr
    );
    let exec_rep: CliApplyReport = serde_json::from_str(&exec_res.stdout).unwrap();
    assert!(!exec_rep.dry_run);
    assert_eq!(exec_rep.executed_count, 1);
    assert!(
        !cache_dir.exists(),
        "source directory should be moved to quarantine"
    );

    // 7. `quarantine list` reflects the quarantined item honestly.
    let q_list_res = run_with_args(
        ["quarantine", "list", "--data-dir", &data_arg, "--json"],
        &overrides,
    );
    assert_eq!(
        q_list_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        q_list_res.stderr
    );
    let q_list: QuarantineListReportDto = serde_json::from_str(&q_list_res.stdout).unwrap();
    assert_eq!(q_list.items.len(), 1);
    assert_eq!(q_list.summary.active_count, 1);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn agent_dehydrate_plan_and_apply_validates_sync_root_reparse_and_writes_audit() {
    let root = temp_sandbox("dehydrate");
    let data_dir = root.join("data");
    let fake_user = root.join("profile_alice");
    let onedrive_root = fake_user.join("OneDrive");
    let outside_dir = fake_user.join("Downloads");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&onedrive_root).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    let outside_file = outside_dir.join("local.iso");
    let valid_cloud_file = onedrive_root.join("archive.zip");
    let pinned_cloud_file = onedrive_root.join("pinned.pdf");
    let excluded_pst_file = onedrive_root.join("mail.pst");
    fs::write(&outside_file, vec![1u8; 32 * 1024]).unwrap();
    fs::write(&valid_cloud_file, vec![2u8; 64 * 1024]).unwrap();
    fs::write(&pinned_cloud_file, vec![3u8; 32 * 1024]).unwrap();
    fs::write(&excluded_pst_file, vec![4u8; 16 * 1024]).unwrap();

    let source_drive = format!(
        "{}:",
        onedrive_root
            .to_string_lossy()
            .chars()
            .next()
            .unwrap()
            .to_ascii_uppercase()
    );

    let mock_cf =
        Arc::new(MockCloudFilterRuntime::new().add_sync_root(onedrive_root.to_string_lossy(), 42));
    mock_cf.insert_file(
        &valid_cloud_file,
        MockCfFileBehavior::hydrated_in_sync(65_536),
    );
    let mut pinned_behavior = MockCfFileBehavior::hydrated_in_sync(32_768);
    pinned_behavior.file_attributes |= ONEDRIVE_WIN_ATTR_PINNED;
    mock_cf.insert_file(&pinned_cloud_file, pinned_behavior);
    mock_cf.insert_file(
        &excluded_pst_file,
        MockCfFileBehavior::hydrated_in_sync(16_384),
    );

    let sync_root = OneDriveSyncRootInfo {
        path: onedrive_root.to_string_lossy().to_string(),
        canonical_path: onedrive_root.to_string_lossy().to_ascii_lowercase(),
        account_kind: OneDriveAccountKind::Personal,
        label: "OneDrive - Personal".to_string(),
        source: "registry_hkcu".to_string(),
        is_active_cloud_sync_root: true,
        sync_root_file_id: Some(42),
        provider_name: Some("OneDrive".to_string()),
    };

    let overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(&fake_user.to_string_lossy())),
        env_context: Some(make_env(&fake_user.to_string_lossy())),
        lock_inspector: Some(Arc::new(MockLockInspector::default())),
        onedrive_sync_roots: Some(vec![sync_root]),
        cloud_filter_runtime: Some(Arc::clone(&mock_cf)),
        now_ms: Some(1_765_200_000_000),
        ..CliRuntimeOverrides::default()
    };

    let data_arg = data_dir.to_string_lossy().to_string();
    let outside_arg = outside_file.to_string_lossy().to_string();
    let valid_arg = valid_cloud_file.to_string_lossy().to_string();
    let pinned_arg = pinned_cloud_file.to_string_lossy().to_string();
    let pst_arg = excluded_pst_file.to_string_lossy().to_string();
    let plan_file = root.join("dehydrate_plan.json");
    let plan_arg = plan_file.to_string_lossy().to_string();

    // 1. Non-OneDrive regular file MUST be blocked in `plan --action dehydrate`.
    let outside_res = run_with_args(
        [
            "plan",
            "--action",
            "dehydrate",
            "--volume",
            &source_drive,
            "--target",
            &outside_arg,
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(outside_res.exit_code, exit_codes::POLICY_OR_GUARD_DENIED);
    let outside_plan: CliActionPlan = serde_json::from_str(&outside_res.stdout).unwrap();
    assert_eq!(outside_plan.allowed_count, 0);
    assert!(!outside_plan.executable);

    // 2. Mixed batch: valid IN_SYNC file allowed; pinned & .pst files blocked with explicit codes.
    let plan_res = run_with_args(
        [
            "plan",
            "--action",
            "dehydrate",
            "--volume",
            &source_drive,
            "--target",
            &valid_arg,
            "--target",
            &pinned_arg,
            "--target",
            &pst_arg,
            "--output",
            &plan_arg,
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        plan_res.exit_code,
        exit_codes::PARTIAL,
        "stderr={}",
        plan_res.stderr
    );
    let plan: CliActionPlan = serde_json::from_str(&plan_res.stdout).unwrap();
    assert!(plan.executable);
    assert_eq!(plan.allowed_count, 1);
    assert_eq!(plan.blocked_count, 2);
    assert_eq!(plan.estimated_async_dehydrate_bytes, 65_536);
    assert!(plan.items[0].allowed);
    assert_eq!(
        plan.items[1].blocked_code.as_deref(),
        Some("onedrive_pinned_protected")
    );
    assert_eq!(
        plan.items[2].blocked_code.as_deref(),
        Some("excluded_risky_extension")
    );

    // 3. Dry-run re-validates live CloudFilterRuntime and totals async_dehydrate_bytes consistently.
    let dry_res = run_with_args(
        [
            "apply",
            "--plan-file",
            &plan_arg,
            "--confirm-plan-hash",
            &plan.plan_hash,
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        dry_res.exit_code,
        exit_codes::PARTIAL,
        "stderr={}",
        dry_res.stderr
    );
    let dry_rep: CliApplyReport = serde_json::from_str(&dry_res.stdout).unwrap();
    assert!(dry_rep.dry_run);
    assert_eq!(dry_rep.executed_count, 1);
    assert_eq!(dry_rep.skipped_count, 2);
    assert_eq!(dry_rep.async_dehydrate_bytes, 65_536);

    // 4. Execute dehydrates the allowed file and writes an AuditActionType::OneDriveDehydrate entry.
    let exec_res = run_with_args(
        [
            "apply",
            "--plan-file",
            &plan_arg,
            "--confirm-plan-hash",
            &plan.plan_hash,
            "--execute",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        exec_res.exit_code,
        exit_codes::PARTIAL,
        "stderr={}",
        exec_res.stderr
    );
    let exec_rep: CliApplyReport = serde_json::from_str(&exec_res.stdout).unwrap();
    assert!(!exec_rep.dry_run);
    assert_eq!(exec_rep.executed_count, 1);
    assert_eq!(exec_rep.failed_count, 0);
    assert_eq!(exec_rep.immediate_reclaim_bytes, 65_536);

    let res_dir = DataDirResolution {
        root: data_dir.clone(),
        mode: DataDirMode::Portable,
        portable_candidate: data_dir.clone(),
        fallback_reason: None,
    };
    let audit = AuditLogStore::open_in_data_dir(&res_dir).unwrap();
    let logs = audit
        .list(&AuditLogFilter {
            action_type: Some(AuditActionType::OneDriveDehydrate),
            ..AuditLogFilter::default()
        })
        .unwrap();
    assert_eq!(
        logs.len(),
        1,
        "CLI apply --execute dehydrate MUST persist an immutable audit log entry"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn agent_children_only_temp_dir_plan_dry_run_and_apply_preserve_root_dir() {
    let root = temp_sandbox("children_only");
    let data_dir = root.join("data");
    let fake_user = root.join("Profile_Alice");
    let temp_dir = fake_user.join("AppData").join("Local").join("Temp");
    let quarantine_root = root.join("quarantine_d");
    let plan_file = root.join("temp_plan.json");

    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&temp_dir).unwrap();
    fs::create_dir_all(&quarantine_root).unwrap();
    let stale_child = temp_dir.join("stale_build.tmp");
    fs::write(&stale_child, vec![5u8; 48 * 1024]).unwrap();

    let source_drive = format!(
        "{}:",
        temp_dir
            .to_string_lossy()
            .chars()
            .next()
            .unwrap()
            .to_ascii_uppercase()
    );
    let other_drive = if source_drive == "D:" { "E:" } else { "D:" };
    let vp = MockVolumeProbe::new(vec![
        VolumeCandidate::fixed(&source_drive, 50 * 1024 * 1024 * 1024),
        VolumeCandidate::fixed(other_drive, 50 * 1024 * 1024 * 1024)
            .with_root_override(&quarantine_root),
    ]);

    let overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(&fake_user.to_string_lossy())),
        env_context: Some(make_env(&fake_user.to_string_lossy())),
        lock_inspector: Some(Arc::new(MockLockInspector::default())),
        volume_probe: Some(Arc::new(vp)),
        quarantine_cross_drive_root_override: Some(quarantine_root.clone()),
        now_ms: Some(1_765_300_000_000),
        ..CliRuntimeOverrides::default()
    };

    let data_arg = data_dir.to_string_lossy().to_string();
    let temp_arg = temp_dir.to_string_lossy().to_string();
    let plan_arg = plan_file.to_string_lossy().to_string();

    // Mixed-case %TEMP% MUST be recognized as children_only=true and allowed.
    let plan_res = run_with_args(
        [
            "plan",
            "--action",
            "quarantine",
            "--volume",
            &source_drive,
            "--target",
            &temp_arg,
            "--quarantine-drive",
            other_drive,
            "--quarantine-policy",
            "auto",
            "--output",
            &plan_arg,
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        plan_res.exit_code,
        exit_codes::SUCCESS,
        "stdout={} stderr={}",
        plan_res.stdout,
        plan_res.stderr
    );
    let plan: CliActionPlan = serde_json::from_str(&plan_res.stdout).unwrap();
    assert!(plan.executable);
    assert_eq!(plan.items.len(), 1);
    assert!(
        plan.items[0].children_only,
        "mixed-case AppData\\Local\\Temp MUST set children_only=true"
    );

    // Dry-run succeeds and surfaces top-level estimated bytes matching outcomes.
    let dry_res = run_with_args(
        [
            "apply",
            "--plan-file",
            &plan_arg,
            "--confirm-plan-hash",
            &plan.plan_hash,
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        dry_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        dry_res.stderr
    );
    let dry_rep: CliApplyReport = serde_json::from_str(&dry_res.stdout).unwrap();
    assert!(
        dry_rep.immediate_reclaim_bytes + dry_rep.same_volume_staged_bytes >= 48 * 1024,
        "dry-run report totals must match planned outcomes: {dry_rep:?}"
    );

    // Execute quarantines children while preserving the %TEMP% root directory itself.
    let exec_res = run_with_args(
        [
            "apply",
            "--plan-file",
            &plan_arg,
            "--confirm-plan-hash",
            &plan.plan_hash,
            "--execute",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        exec_res.exit_code,
        exit_codes::SUCCESS,
        "stdout={} stderr={}",
        exec_res.stdout,
        exec_res.stderr
    );
    let exec_rep: CliApplyReport = serde_json::from_str(&exec_res.stdout).unwrap();
    assert_eq!(exec_rep.executed_count, 1);
    assert!(
        temp_dir.exists(),
        "%TEMP% container directory MUST be preserved"
    );
    assert!(
        !stale_child.exists(),
        "unlocked child inside %TEMP% should be quarantined"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn agent_inspect_expands_userprofile_enforces_redaction_and_diff_ordering_and_plan_guards() {
    let root = temp_sandbox("inspect_redaction_diff");
    let data_dir = root.join("data");
    let vol_root = root.join("sandbox_vol");
    fs::create_dir_all(&data_dir).unwrap();

    let acme_data = vol_root.join(r"Users\Alice\AppData\Local\Acme Studio\RenderCache");
    let acme_prog = vol_root.join(r"Program Files\Acme Studio");
    let public_dir = vol_root.join(r"Users\Public\Shared");
    fs::create_dir_all(&acme_data).unwrap();
    fs::create_dir_all(&acme_prog).unwrap();
    fs::create_dir_all(&public_dir).unwrap();

    fs::write(acme_data.join("blob.cache"), vec![1u8; 200_000]).unwrap();
    fs::write(acme_prog.join("acme.exe"), vec![2u8; 100_000]).unwrap();
    fs::write(public_dir.join("readme.txt"), vec![3u8; 10_000]).unwrap();

    struct StubLockInspector {
        processes: Vec<LockingProcess>,
    }
    impl LockInspector for StubLockInspector {
        fn inspect_path(
            &self,
            path: &std::path::Path,
            _options: &LockCheckOptions,
        ) -> Result<LockCheckReport, ActionError> {
            Ok(LockCheckReport {
                target_path: path.to_path_buf(),
                scanned_file_count: 1,
                truncated: false,
                processes: self.processes.clone(),
                reboot_reasons: 0,
            })
        }
        fn inspect_files(
            &self,
            target_path: &std::path::Path,
            files: &[PathBuf],
            _options: &LockCheckOptions,
        ) -> Result<LockCheckReport, ActionError> {
            Ok(LockCheckReport {
                target_path: target_path.to_path_buf(),
                scanned_file_count: files.len(),
                truncated: false,
                processes: self.processes.clone(),
                reboot_reasons: 0,
            })
        }
    }

    let locking_proc = LockingProcess {
        pid: 4242,
        process_start_time_100ns: 123456,
        app_name: "Code.exe".to_string(),
        service_short_name: None,
        app_type: LockingAppType::MainWindow,
        session_id: 1,
        restartable: true,
        executable_path: Some(
            r"C:\Users\Alice\AppData\Local\Programs\Microsoft VS Code\Code.exe".to_string(),
        ),
    };
    let mock_locks = StubLockInspector {
        processes: vec![locking_proc],
    };

    let overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(r"C:\Users\Alice")),
        env_context: Some(make_env(r"C:\Users\Alice")),
        lock_inspector: Some(Arc::new(mock_locks)),
        now_ms: Some(1_765_400_000_000),
        ..CliRuntimeOverrides::default()
    };

    let data_arg = data_dir.to_string_lossy().to_string();
    let walk_arg = vol_root.to_string_lossy().to_string();
    let rules_arg = rules_dir_path().to_string_lossy().to_string();

    // 1. Exact command shape copied by InspectorDrawer.tsx: `%USERPROFILE%\...` without `--volume`.
    let inspect_res = run_with_args(
        [
            "inspect",
            "--path",
            r"%USERPROFILE%\AppData\Local\Acme Studio\RenderCache",
            "--check-locks",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--redact-paths",
            "--format",
            "json",
        ],
        &overrides,
    );
    assert_eq!(
        inspect_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        inspect_res.stderr
    );
    assert!(
        !inspect_res.stdout.contains("Alice"),
        "redacted inspect output MUST NOT leak username in tree_source/locking_processes: {}",
        inspect_res.stdout
    );
    let inspect: InspectReportDto = serde_json::from_str(&inspect_res.stdout).unwrap();
    assert!(
        inspect.tree_source.starts_with("walk_dir:%USERPROFILE%"),
        "walk_dir tree_source under user profile MUST be redacted, got: {}",
        inspect.tree_source
    );
    let policy = inspect.items[0].policy.as_ref().unwrap();
    let locks = policy.locks.as_ref().unwrap();
    assert_eq!(locks.status, "checked");
    let procs = locks.processes.as_ref().unwrap();
    assert_eq!(procs.len(), 1);
    assert!(procs[0]
        .executable_path
        .as_deref()
        .unwrap_or("")
        .starts_with("%USERPROFILE%"));
    assert_eq!(
        policy.cli_capabilities.as_ref().unwrap().quarantine.status,
        "denied",
        "locked non-children_only directory MUST be marked denied in cli_capabilities"
    );

    // 2. Elevation-required directory (`C:\Program Files\Acme Studio`) MUST deny normal CLI quarantine.
    let prog_res = run_with_args(
        [
            "inspect",
            "--path",
            r"C:\Program Files\Acme Studio",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(prog_res.exit_code, exit_codes::SUCCESS);
    let prog_inspect: InspectReportDto = serde_json::from_str(&prog_res.stdout).unwrap();
    let prog_policy = prog_inspect.items[0].policy.as_ref().unwrap();
    assert!(prog_policy.requires_elevation);
    assert_eq!(
        prog_policy
            .cli_capabilities
            .as_ref()
            .unwrap()
            .quarantine
            .status,
        "denied"
    );

    // 3. `tree --path C:\Users --redact-paths` and `inspect --path C:\Users --redact-paths` MUST NOT leak `Alice`.
    let users_tree_res = run_with_args(
        [
            "tree",
            "--volume",
            "C:",
            "--path",
            r"C:\Users",
            "--depth",
            "1",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--redact-paths",
            "--json",
        ],
        &overrides,
    );
    assert_eq!(users_tree_res.exit_code, exit_codes::SUCCESS);
    assert!(!users_tree_res.stdout.contains("Alice"));
    let users_tree: TreeReportDto = serde_json::from_str(&users_tree_res.stdout).unwrap();
    assert!(users_tree.entries.iter().any(|e| e.name == "%USERPROFILE%"));
    assert!(users_tree.entries.iter().any(|e| e.name == "Public"));

    let users_inspect_res = run_with_args(
        [
            "inspect",
            "--path",
            r"C:\Users",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--redact-paths",
            "--json",
        ],
        &overrides,
    );
    assert_eq!(users_inspect_res.exit_code, exit_codes::SUCCESS);
    assert!(!users_inspect_res.stdout.contains("Alice"));

    // 4. `plan --redact-paths` on blocked/locked targets MUST NOT leak `Alice` in blocked_reason.
    let redacted_plan_res = run_with_args(
        [
            "plan",
            "--action",
            "quarantine",
            "--volume",
            "C:",
            "--target",
            r"C:\Users\Alice\AppData\Local\Packages\DemoPkg",
            "--redact-paths",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        redacted_plan_res.exit_code,
        exit_codes::POLICY_OR_GUARD_DENIED
    );
    assert!(!redacted_plan_res.stdout.contains("Alice"));

    // 5. `plan` rejects cross-volume mismatch, duplicate/nested targets, and accepts `force-same-drive`.
    let dup_target = acme_data.to_string_lossy().to_string();
    let dup_child = acme_data.join("blob.cache").to_string_lossy().to_string();
    let target_drive = format!(
        "{}:",
        dup_target.chars().next().unwrap().to_ascii_uppercase()
    );
    let wrong_drive = if target_drive == "C:" { "D:" } else { "C:" };

    let mismatch_res = run_with_args(
        [
            "plan",
            "--action",
            "quarantine",
            "--volume",
            wrong_drive,
            "--target",
            &dup_target,
            "--quarantine-policy",
            "force-same-drive",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(mismatch_res.exit_code, exit_codes::POLICY_OR_GUARD_DENIED);
    let mismatch_plan: CliActionPlan = serde_json::from_str(&mismatch_res.stdout).unwrap();
    assert_eq!(
        mismatch_plan.items[0].blocked_code.as_deref(),
        Some("volume_mismatch")
    );

    let nested_overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(
            &vol_root.join(r"Users\Alice").to_string_lossy(),
        )),
        env_context: Some(make_env(&vol_root.join(r"Users\Alice").to_string_lossy())),
        lock_inspector: Some(Arc::new(MockLockInspector::default())),
        now_ms: Some(1_765_400_000_000),
        ..CliRuntimeOverrides::default()
    };
    let nested_res = run_with_args(
        [
            "plan",
            "--action",
            "quarantine",
            "--volume",
            &target_drive,
            "--target",
            &dup_target,
            "--target",
            &dup_child,
            "--quarantine-policy",
            "force-same-drive",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &nested_overrides,
    );
    assert_eq!(nested_res.exit_code, exit_codes::PARTIAL);
    let nested_plan: CliActionPlan = serde_json::from_str(&nested_res.stdout).unwrap();
    assert_eq!(nested_plan.allowed_count, 1);
    assert_eq!(nested_plan.blocked_count, 1);
    assert_eq!(
        nested_plan.items[1].blocked_code.as_deref(),
        Some("duplicate_or_overlapping_target")
    );

    // 6. Three snapshots (`snap_1` < `snap_2` < `snap_3`): `diff --target snap_2` without `--base`
    //    MUST pick `snap_1` (older), NOT `snap_3` (newer).
    let res_dir = DataDirResolution {
        root: data_dir.clone(),
        mode: DataDirMode::Portable,
        portable_candidate: data_dir.clone(),
        fallback_reason: None,
    };
    let mut snap_store = SnapshotStore::open_in_data_dir(&res_dir).unwrap();
    let save_snap = |store: &mut SnapshotStore, id: &str, ts: i64| {
        let t = walk_directory_tree(&vol_root, "C:", &WalkOptions::default()).unwrap();
        let vs = VolumeSummary {
            volume: "C:".to_string(),
            label: None,
            filesystem: Some("NTFS".to_string()),
            scan_mode: ScanMode::WalkFallback,
            total_capacity: 100_000_000,
            free_bytes: 50_000_000,
            total_used: t.root().allocated_bytes,
            file_allocated: t.root().allocated_bytes,
            ghost_bytes: 0,
            meta_file_bytes: 0,
            total_files: t.root().file_count,
            total_dirs: t.root().dir_count,
            scanned_at: ts,
            scan_duration_ms: 5,
            ghost_breakdown: GhostBreakdown::from_ghost_and_vss(0, None),
            system_highlights: Vec::new(),
        };
        let meta = core_protocol::SnapshotMeta::from_volume_summary(
            id.to_string(),
            SnapshotTrigger::Manual,
            id.to_string(),
            &vs,
        );
        store
            .save_directory_tree(meta, &t, &PruneOptions::default())
            .unwrap();
    };
    save_snap(&mut snap_store, "snap_1", 1_765_000_000_000);
    fs::write(acme_data.join("step2.bin"), vec![8u8; 2_000_000]).unwrap();
    save_snap(&mut snap_store, "snap_2", 1_765_100_000_000);
    fs::write(acme_data.join("step3.bin"), vec![9u8; 3_000_000]).unwrap();
    save_snap(&mut snap_store, "snap_3", 1_765_200_000_000);

    let mid_diff_res = run_with_args(
        [
            "diff",
            "--volume",
            "C:",
            "--target",
            "snap_2",
            "--min-delta-mb",
            "1",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        mid_diff_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        mid_diff_res.stderr
    );
    let mid_diff: DiffReportDto = serde_json::from_str(&mid_diff_res.stdout).unwrap();
    assert_eq!(
        mid_diff.base_snapshot_id, "snap_1",
        "diff --target snap_2 without --base MUST select older snap_1, not newer snap_3"
    );
    assert!(
        mid_diff.delta_file_allocated > 1_500_000,
        "snap_1 -> snap_2 delta should be positive, got {}",
        mid_diff.delta_file_allocated
    );

    // 7. `apply` rejects a plan file residing beneath a Windows Junction ancestor directory.
    #[cfg(windows)]
    {
        let real_plans_dir = root.join("real_plans");
        let junction_plans_dir = root.join("junction_plans");
        fs::create_dir_all(&real_plans_dir).unwrap();
        fs::write(real_plans_dir.join("p.json"), "{}").unwrap();
        let st = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction_plans_dir.to_string_lossy(),
                &real_plans_dir.to_string_lossy(),
            ])
            .status();
        if st.is_ok_and(|s| s.success()) {
            let j_plan = junction_plans_dir
                .join("p.json")
                .to_string_lossy()
                .to_string();
            let j_res = run_with_args(
                [
                    "apply",
                    "--plan-file",
                    &j_plan,
                    "--confirm-plan-hash",
                    "0000000000000000000000000000000000000000000000000000000000000000",
                    "--data-dir",
                    &data_arg,
                ],
                &overrides,
            );
            assert_eq!(j_res.exit_code, exit_codes::POLICY_OR_GUARD_DENIED);
            let _ = fs::remove_dir(&junction_plans_dir);
        }
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn agent_cli_hardening_covers_apply_gates_live_dry_run_onedrive_inspect_redaction_and_diff_from_snapshot(
) {
    let root = temp_sandbox("hardening_fixes");
    let data_dir = root.join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let data_arg = data_dir.to_string_lossy().to_string();

    // ------------------------------------------------------------------------
    // 1. `apply` live dry-run accounting + structural guards against hand-crafted plans
    // ------------------------------------------------------------------------
    let profile_dir = root.join("Profiles").join("John Doe");
    let cache_dir = profile_dir
        .join("AppData")
        .join("Local")
        .join("LiveDryCache");
    let child_file = cache_dir.join("payload.bin");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::write(&child_file, vec![3u8; 4096]).unwrap();

    let src_drive = format!(
        "{}:",
        cache_dir
            .to_string_lossy()
            .chars()
            .next()
            .unwrap()
            .to_ascii_uppercase()
    );
    let wrong_drive = if src_drive == "C:" { "D:" } else { "C:" };
    let vp_same_only = MockVolumeProbe::new(vec![VolumeCandidate::fixed(
        &src_drive,
        50 * 1024 * 1024 * 1024,
    )]);
    let apply_overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(&profile_dir.to_string_lossy())),
        env_context: Some(make_env(&profile_dir.to_string_lossy())),
        lock_inspector: Some(Arc::new(MockLockInspector::default())),
        volume_probe: Some(Arc::new(vp_same_only)),
        now_ms: Some(1_765_500_000_000),
        ..CliRuntimeOverrides::default()
    };

    let plan_path = root.join("tampered_estimates_plan.json");
    let plan_arg = plan_path.to_string_lossy().to_string();
    let cache_arg = cache_dir.to_string_lossy().to_string();
    let plan_res = run_with_args(
        [
            "plan",
            "--action",
            "quarantine",
            "--volume",
            &src_drive,
            "--target",
            &cache_arg,
            "--quarantine-policy",
            "force-same-drive",
            "--output",
            &plan_arg,
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &apply_overrides,
    );
    assert_eq!(
        plan_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        plan_res.stderr
    );

    // Tamper unsigned display estimate fields (fake cross-drive immediate reclaim & inflated size)
    // WITHOUT changing the signed fields so `plan_hash` remains unchanged.
    let mut tampered: CliActionPlan =
        serde_json::from_str(&fs::read_to_string(&plan_path).unwrap()).unwrap();
    tampered.items[0].estimated_bytes = 999_999_999;
    tampered.items[0].reclaims_source_immediately = true;
    tampered.items[0].planned_location_mode = Some("cross_drive".to_string());
    fs::write(&plan_path, serde_json::to_string_pretty(&tampered).unwrap()).unwrap();

    let dry_res = run_with_args(
        [
            "apply",
            "--plan-file",
            &plan_arg,
            "--confirm-plan-hash",
            &tampered.plan_hash,
            "--dry-run",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &apply_overrides,
    );
    assert_eq!(
        dry_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        dry_res.stderr
    );
    let dry_rep: CliApplyReport = serde_json::from_str(&dry_res.stdout).unwrap();
    assert_eq!(
        dry_rep.immediate_reclaim_bytes, 0,
        "dry-run MUST recompute live same-drive staging instead of trusting tampered JSON flag"
    );
    assert_eq!(
        dry_rep.same_volume_staged_bytes, 4096,
        "dry-run MUST measure real bytes on disk instead of trusting tampered JSON estimate"
    );
    assert_eq!(
        dry_rep.outcomes[0].location_mode.as_deref(),
        Some("same_drive")
    );

    // Helper to build a self-signed plan JSON and assert `apply --execute` rejects with exit code 3.
    let assert_crafted_plan_rejected = |label: &str, volume: &str, paths: Vec<String>| {
        let mut crafted = CliActionPlan {
            schema_version: 1,
            action: CliPlanActionKind::Quarantine,
            volume: volume.to_string(),
            created_at_ms: 1_765_500_000_000,
            executable: true,
            paths_redacted: false,
            quarantine_drive: None,
            quarantine_policy: core_actions::QuarantineModePolicy::ForceSameDrive,
            items: paths
                .into_iter()
                .map(|p| CliPlanItem {
                    target_path: p,
                    exists: true,
                    is_dir: true,
                    estimated_bytes: 1024,
                    allocated_bytes: 1024,
                    logical_bytes: 1024,
                    estimate_basis: "physical_allocated".to_string(),
                    estimate_complete: true,
                    children_only: false,
                    rule_children_only: false,
                    guard_children_only: false,
                    allowed: true,
                    blocked_code: None,
                    blocked_reason: None,
                    lock_check_status: "checked".to_string(),
                    locking_processes: Vec::new(),
                    planned_location_mode: Some("same_drive".to_string()),
                    reclaims_source_immediately: false,
                })
                .collect(),
            allowed_count: 1,
            blocked_count: 0,
            estimated_immediate_reclaim_bytes: 0,
            estimated_same_volume_staged_bytes: 1024,
            estimated_async_dehydrate_bytes: 0,
            plan_hash: String::new(),
            apply_dry_run_command: None,
            apply_execute_command: None,
            warnings: Vec::new(),
        };
        crafted.allowed_count = crafted.items.len();
        crafted.plan_hash = compute_cli_plan_hash(&crafted);
        let p_file = root.join(format!("crafted_{label}.json"));
        fs::write(&p_file, serde_json::to_string_pretty(&crafted).unwrap()).unwrap();
        let res = run_with_args(
            [
                "apply",
                "--plan-file",
                &p_file.to_string_lossy(),
                "--confirm-plan-hash",
                &crafted.plan_hash,
                "--execute",
                "--data-dir",
                &data_arg,
            ],
            &apply_overrides,
        );
        assert_eq!(
            res.exit_code,
            exit_codes::POLICY_OR_GUARD_DENIED,
            "crafted plan '{label}' MUST be rejected, stdout={} stderr={}",
            res.stdout,
            res.stderr
        );
    };

    // (a) Over 64 targets rejected even with valid self-computed SHA-256
    let too_many: Vec<String> = (0..65)
        .map(|idx| {
            profile_dir
                .join(format!("item_{idx}"))
                .to_string_lossy()
                .to_string()
        })
        .collect();
    assert_crafted_plan_rejected("too_many_65", &src_drive, too_many);

    // (b) Cross-volume target mismatch rejected
    assert_crafted_plan_rejected("volume_mismatch", wrong_drive, vec![cache_arg.clone()]);

    // (c) Parent/child nested targets rejected
    assert_crafted_plan_rejected(
        "nested_targets",
        &src_drive,
        vec![cache_arg.clone(), child_file.to_string_lossy().to_string()],
    );
    assert!(
        cache_dir.exists() && child_file.exists(),
        "rejected crafted plans must not touch disk"
    );

    // ------------------------------------------------------------------------
    // 2. `preflight --redact-paths` redacts `tree_source` + custom USERPROFILE `depth2_subdirs`
    // ------------------------------------------------------------------------
    let preflight_walk_root = profile_dir.join("WalkSandbox");
    fs::create_dir_all(preflight_walk_root.join("AppData\\Local\\npm-cache")).unwrap();
    fs::write(
        preflight_walk_root.join("AppData\\Local\\npm-cache\\a.tgz"),
        vec![1u8; 8192],
    )
    .unwrap();
    let preflight_res = run_with_args(
        [
            "preflight",
            "--volume",
            &src_drive,
            "--profile",
            "safe-cache",
            "--walk-dir",
            &preflight_walk_root.to_string_lossy(),
            "--data-dir",
            &data_arg,
            "--redact-paths",
            "--json",
        ],
        &apply_overrides,
    );
    assert_eq!(
        preflight_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        preflight_res.stderr
    );
    let preflight_rep: PreflightReport = serde_json::from_str(&preflight_res.stdout).unwrap();
    assert!(
        preflight_rep
            .tree_source
            .starts_with("walk_dir:%USERPROFILE%"),
        "preflight --redact-paths MUST redact walk_dir tree_source, got: {}",
        preflight_rep.tree_source
    );
    assert!(
        !preflight_res.stdout.contains("John Doe"),
        "preflight --redact-paths MUST NOT leak custom USERPROFILE username"
    );

    // Custom non-C:\Users profile root: `D:\Profiles` containing `John Doe`
    let custom_vol_root = root.join("vol_d");
    let custom_suite_cache =
        custom_vol_root.join(r"Profiles\John Doe\AppData\Local\AcmeSuite\Cache");
    let custom_onedrive_work = custom_vol_root.join(r"Sync\OneDrive - Contoso\Work");
    fs::create_dir_all(&custom_suite_cache).unwrap();
    fs::create_dir_all(&custom_onedrive_work).unwrap();
    fs::write(custom_suite_cache.join("x.dat"), vec![2u8; 4096]).unwrap();
    fs::write(custom_onedrive_work.join("deck.pptx"), vec![4u8; 8192]).unwrap();

    let custom_onedrive_root = OneDriveSyncRootInfo {
        path: r"D:\Sync\OneDrive - Contoso".to_string(),
        canonical_path: r"d:\sync\onedrive - contoso".to_string(),
        account_kind: OneDriveAccountKind::Business,
        label: "OneDrive - Contoso".to_string(),
        source: "registry_hkcu".to_string(),
        is_active_cloud_sync_root: true,
        sync_root_file_id: Some(99),
        provider_name: Some("OneDrive".to_string()),
    };
    let custom_overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(r"D:\Profiles\John Doe")),
        env_context: Some(make_env(r"D:\Profiles\John Doe")),
        onedrive_sync_roots: Some(vec![custom_onedrive_root]),
        lock_inspector: Some(Arc::new(MockLockInspector::default())),
        now_ms: Some(1_765_500_000_000),
        ..CliRuntimeOverrides::default()
    };

    let prof_parent_inspect = run_with_args(
        [
            "inspect",
            "--path",
            r"D:\Profiles",
            "--walk-dir",
            &custom_vol_root.to_string_lossy(),
            "--data-dir",
            &data_arg,
            "--redact-paths",
            "--json",
        ],
        &custom_overrides,
    );
    assert_eq!(
        prof_parent_inspect.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        prof_parent_inspect.stderr
    );
    assert!(
        !prof_parent_inspect.stdout.contains("John Doe"),
        "inspect --redact-paths on non-C:\\Users profile parent MUST redact depth2_subdirs: {}",
        prof_parent_inspect.stdout
    );

    // ------------------------------------------------------------------------
    // 3. `inspect` loads OneDrive sync roots and refuses `quarantine` on custom OneDrive paths
    // ------------------------------------------------------------------------
    let od_inspect = run_with_args(
        [
            "inspect",
            "--path",
            r"D:\Sync\OneDrive - Contoso\Work",
            "--walk-dir",
            &custom_vol_root.to_string_lossy(),
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &custom_overrides,
    );
    assert_eq!(
        od_inspect.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        od_inspect.stderr
    );
    let od_rep: InspectReportDto = serde_json::from_str(&od_inspect.stdout).unwrap();
    let od_policy = od_rep.items[0].policy.as_ref().unwrap();
    assert_eq!(
        od_policy.delete_policy, "forbidden",
        "custom OneDrive path MUST be delete-protected"
    );
    assert_eq!(
        od_policy.junction_policy, "forbidden",
        "custom OneDrive path MUST be junction-protected"
    );
    assert_eq!(od_policy.protection_kind.as_deref(), Some("one_drive_root"));
    assert_eq!(
        od_policy
            .cli_capabilities
            .as_ref()
            .unwrap()
            .quarantine
            .status,
        "denied",
        "custom OneDrive path MUST NOT advertise quarantine action"
    );

    // ------------------------------------------------------------------------
    // 4. `summary` per-risk dedup preserves child `safe` cache under a parent `migrate` rule
    // ------------------------------------------------------------------------
    let custom_rules_dir = root.join("custom_rules");
    fs::create_dir_all(&custom_rules_dir).unwrap();
    fs::write(
        custom_rules_dir.join("nested.yaml"),
        r#"rules:
  - id: test-parent-migrate
    name: Parent Suite
    category: dev
    risk_level: migrate
    match:
      paths:
        - "%LOCALAPPDATA%\\AcmeSuite"
    explain:
      summary: "Parent app data"
      impact: "Migrate carefully"
    actions:
      - type: migrate
        label: "无损搬家"
  - id: test-child-safe
    name: Child Safe Cache
    category: dev
    risk_level: safe
    match:
      paths:
        - "%LOCALAPPDATA%\\AcmeSuite\\Cache"
    explain:
      summary: "Safe rebuildable cache"
      impact: "Rebuilds automatically"
    actions:
      - type: quarantine
        label: "移入隔离区"
"#,
    )
    .unwrap();
    let summary_res = run_with_args(
        [
            "summary",
            "--volume",
            "D:",
            "--walk-dir",
            &custom_vol_root.to_string_lossy(),
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &custom_rules_dir.to_string_lossy(),
            "--json",
        ],
        &custom_overrides,
    );
    assert_eq!(
        summary_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        summary_res.stderr
    );
    let summary_rep: SummaryReportDto = serde_json::from_str(&summary_res.stdout).unwrap();
    assert!(
        summary_rep
            .risk_breakdown
            .iter()
            .any(|b| b.risk_hint == "safe" && b.allocated_bytes >= 4096),
        "child safe rule under parent migrate rule MUST NOT be swallowed: {:?}",
        summary_rep.risk_breakdown
    );

    // ------------------------------------------------------------------------
    // 5. `quarantine list --volume` rejects invalid volume arguments with INVALID_ARGS (2)
    // ------------------------------------------------------------------------
    let bad_q_vol = run_with_args(
        [
            "quarantine",
            "list",
            "--volume",
            "not-a-drive",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &custom_overrides,
    );
    assert_eq!(bad_q_vol.exit_code, exit_codes::INVALID_ARGS);

    // ------------------------------------------------------------------------
    // 6. `diff --from-snapshot` stays purely snapshot-to-snapshot without mixing live volume space
    // ------------------------------------------------------------------------
    let diff_data_dir = root.join("diff_data");
    fs::create_dir_all(&diff_data_dir).unwrap();
    let diff_data_arg = diff_data_dir.to_string_lossy().to_string();
    let res_dir = DataDirResolution {
        root: diff_data_dir.clone(),
        mode: DataDirMode::Portable,
        portable_candidate: diff_data_dir.clone(),
        fallback_reason: None,
    };
    let mut snap_store = SnapshotStore::open_in_data_dir(&res_dir).unwrap();
    let save_snap_with_used = |store: &mut SnapshotStore, id: &str, ts: i64, total_used: u64| {
        let t = walk_directory_tree(&custom_vol_root, "D:", &WalkOptions::default()).unwrap();
        let vs = VolumeSummary {
            volume: "D:".to_string(),
            label: None,
            filesystem: Some("NTFS".to_string()),
            scan_mode: ScanMode::WalkFallback,
            total_capacity: 100_000_000,
            free_bytes: 100_000_000 - total_used,
            total_used,
            file_allocated: t.root().allocated_bytes,
            ghost_bytes: 0,
            meta_file_bytes: 0,
            total_files: t.root().file_count,
            total_dirs: t.root().dir_count,
            scanned_at: ts,
            scan_duration_ms: 5,
            ghost_breakdown: GhostBreakdown::from_ghost_and_vss(0, None),
            system_highlights: Vec::new(),
        };
        let meta = core_protocol::SnapshotMeta::from_volume_summary(
            id.to_string(),
            SnapshotTrigger::Manual,
            id.to_string(),
            &vs,
        );
        store
            .save_directory_tree(meta, &t, &PruneOptions::default())
            .unwrap();
    };

    save_snap_with_used(
        &mut snap_store,
        "snap_only_1",
        1_765_000_000_000,
        10_000_000,
    );
    // Only 1 snapshot -> `--from-snapshot` MUST return LOCK_BUSY_OR_UNAVAILABLE (4)
    let single_snap_diff = run_with_args(
        [
            "diff",
            "--volume",
            "D:",
            "--from-snapshot",
            "--data-dir",
            &diff_data_arg,
            "--json",
        ],
        &custom_overrides,
    );
    assert_eq!(
        single_snap_diff.exit_code,
        exit_codes::LOCK_BUSY_OR_UNAVAILABLE
    );

    // Add a 2 MiB file and save a 2nd snapshot -> `--from-snapshot` diffs snap_only_1 -> snap_only_2
    // purely from SQLite snapshot metadata (`delta_total_used == 2_500_000`, never live disk stats).
    fs::write(custom_suite_cache.join("growth.bin"), vec![9u8; 2_000_000]).unwrap();
    save_snap_with_used(
        &mut snap_store,
        "snap_only_2",
        1_765_100_000_000,
        12_500_000,
    );
    let two_snap_diff = run_with_args(
        [
            "diff",
            "--volume",
            "D:",
            "--from-snapshot",
            "--min-delta-mb",
            "1",
            "--data-dir",
            &diff_data_arg,
            "--json",
        ],
        &custom_overrides,
    );
    assert_eq!(
        two_snap_diff.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        two_snap_diff.stderr
    );
    let two_snap_rep: DiffReportDto = serde_json::from_str(&two_snap_diff.stdout).unwrap();
    assert_eq!(two_snap_rep.base_snapshot_id, "snap_only_1");
    assert_eq!(two_snap_rep.target_source, "snapshot:snap_only_2");
    assert_eq!(two_snap_rep.delta_total_used, 2_500_000);
    assert!(two_snap_rep.delta_file_allocated >= 1_900_000);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn agent_schema_v2_covers_batch_inspect_snapshot_nulls_lock_errors_containers_and_privacy_preflight(
) {
    let root = temp_sandbox("schema_v2_metadata");
    let data_dir = root.join("data");
    let vol_root = root.join("vol_c");
    fs::create_dir_all(&data_dir).unwrap();

    let appdata_local = vol_root.join(r"Users\Alice\AppData\Local");
    let npm_dir = appdata_local.join("npm-cache");
    let onedrive_dir = vol_root.join(r"Users\Alice\OneDrive\Docs");
    let downloads_dir = vol_root.join(r"Users\Alice\Downloads");
    let videos_dir = vol_root.join(r"Users\Alice\Videos");
    let sys32_dir = vol_root.join(r"Windows\System32");
    fs::create_dir_all(&npm_dir).unwrap();
    fs::create_dir_all(&onedrive_dir).unwrap();
    fs::create_dir_all(&downloads_dir).unwrap();
    fs::create_dir_all(&videos_dir).unwrap();
    fs::create_dir_all(&sys32_dir).unwrap();

    fs::write(npm_dir.join("a.tgz"), vec![1u8; 256 * 1024]).unwrap();
    fs::write(onedrive_dir.join("report.pptx"), vec![2u8; 512 * 1024]).unwrap();
    // Two identical 1.2 MiB files for duplicate metadata vs opt-in SHA-256 verification.
    fs::write(downloads_dir.join("dup_a.bin"), vec![0x42u8; 1_250_000]).unwrap();
    fs::write(videos_dir.join("dup_b.bin"), vec![0x42u8; 1_250_000]).unwrap();
    fs::write(sys32_dir.join("kernel.bin"), vec![0x99u8; 64 * 1024]).unwrap();

    struct FailingLockInspector;
    impl LockInspector for FailingLockInspector {
        fn inspect_path(
            &self,
            _path: &std::path::Path,
            _options: &LockCheckOptions,
        ) -> Result<LockCheckReport, ActionError> {
            Err(ActionError::RestartManagerFailed {
                operation: "RmStartSession",
                win32_code: 5,
                message: "simulated RM session failure".to_string(),
            })
        }
        fn inspect_files(
            &self,
            _target_path: &std::path::Path,
            _files: &[PathBuf],
            _options: &LockCheckOptions,
        ) -> Result<LockCheckReport, ActionError> {
            Err(ActionError::RestartManagerFailed {
                operation: "RmStartSession",
                win32_code: 5,
                message: "simulated RM session failure".to_string(),
            })
        }
    }

    let od_root = OneDriveSyncRootInfo {
        path: r"C:\Users\Alice\OneDrive".to_string(),
        canonical_path: r"c:\users\alice\onedrive".to_string(),
        account_kind: OneDriveAccountKind::Personal,
        label: "OneDrive".to_string(),
        source: "registry_hkcu".to_string(),
        is_active_cloud_sync_root: true,
        sync_root_file_id: Some(77),
        provider_name: Some("OneDrive".to_string()),
    };

    let overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(r"C:\Users\Alice")),
        env_context: Some(make_env(r"C:\Users\Alice")),
        onedrive_sync_roots: Some(vec![od_root]),
        lock_inspector: Some(Arc::new(FailingLockInspector)),
        now_ms: Some(1_766_000_000_000),
        ..CliRuntimeOverrides::default()
    };

    let data_arg = data_dir.to_string_lossy().to_string();
    let walk_arg = vol_root.to_string_lossy().to_string();
    let rules_arg = rules_dir_path().to_string_lossy().to_string();

    // 1. Batch `inspect`: structural container (AppData\Local), OS forbidden (System32),
    //    OneDrive single file (dehydrate candidate), and one missing path -> exit code PARTIAL (5).
    let batch_res = run_with_args(
        [
            "inspect",
            "--path",
            r"C:\Users\Alice\AppData\Local",
            "--path",
            r"C:\Windows\System32",
            "--path",
            r"C:\Users\Alice\OneDrive\Docs\report.pptx",
            "--path",
            r"C:\Users\Alice\DoesNotExist",
            "--check-locks",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--compact-json",
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        batch_res.exit_code,
        exit_codes::PARTIAL,
        "stderr={}",
        batch_res.stderr
    );
    assert!(
        !batch_res.stdout.trim_end().contains('\n'),
        "--compact-json MUST emit single-line compact JSON"
    );
    let batch: InspectReportDto = serde_json::from_str(&batch_res.stdout).unwrap();
    assert_eq!(batch.total_requested, 4);
    assert_eq!(batch.found_count, 3);
    assert_eq!(batch.not_found_count, 1);

    // (a) AppData\Local MUST expose structural_container with drilldown_recommended=true + lock status=error
    let appdata_pol = batch.items[0].policy.as_ref().unwrap();
    assert_eq!(appdata_pol.delete_policy, "forbidden");
    let sc = appdata_pol
        .structural_container
        .as_ref()
        .expect("AppData\\Local must expose structural_container");
    assert!(sc.drilldown_recommended);
    let appdata_locks = appdata_pol.locks.as_ref().unwrap();
    assert_eq!(
        appdata_locks.status, "error",
        "lock probe error MUST NOT be folded into empty checked list"
    );
    assert!(appdata_locks.processes.is_none());

    // (b) C:\Windows\System32 MUST be OS forbidden with NO structural_container
    let sys_pol = batch.items[1].policy.as_ref().unwrap();
    assert_eq!(sys_pol.delete_policy, "forbidden");
    assert_eq!(sys_pol.protection_kind.as_deref(), Some("system32"));
    assert!(sys_pol.structural_container.is_none());

    // (c) Single file under OneDrive MUST report dehydrate=candidate and single-file facts
    let od_item = &batch.items[2];
    assert_eq!(od_item.status, "ok");
    let od_facts = od_item.facts.as_ref().unwrap();
    assert!(!od_facts.is_dir);
    assert_eq!(od_facts.extension.as_deref(), Some(".pptx"));
    let od_caps = od_item
        .policy
        .as_ref()
        .unwrap()
        .cli_capabilities
        .as_ref()
        .unwrap();
    assert_eq!(od_caps.quarantine.status, "denied");
    assert_eq!(od_caps.dehydrate.status, "candidate");

    // (d) Missing item reported explicitly
    assert_eq!(batch.items[3].status, "not_found");

    // 2. Snapshot `--from-snapshot`: unavailable fields MUST be null and listed in source.unavailable_fields.
    let live_tree = walk_directory_tree(&vol_root, "C:", &WalkOptions::default()).unwrap();
    let res_dir = DataDirResolution {
        root: data_dir.clone(),
        mode: DataDirMode::Portable,
        portable_candidate: data_dir.clone(),
        fallback_reason: None,
    };
    let mut snap_store = SnapshotStore::open_in_data_dir(&res_dir).unwrap();
    let vs = VolumeSummary {
        volume: "C:".to_string(),
        label: None,
        filesystem: Some("NTFS".to_string()),
        scan_mode: ScanMode::WalkFallback,
        total_capacity: 100_000_000,
        free_bytes: 50_000_000,
        total_used: live_tree.root().allocated_bytes,
        file_allocated: live_tree.root().allocated_bytes,
        ghost_bytes: 0,
        meta_file_bytes: 0,
        total_files: live_tree.root().file_count,
        total_dirs: live_tree.root().dir_count,
        scanned_at: 1_765_900_000_000,
        scan_duration_ms: 5,
        ghost_breakdown: GhostBreakdown::from_ghost_and_vss(0, None),
        system_highlights: Vec::new(),
    };
    let smeta = core_protocol::SnapshotMeta::from_volume_summary(
        "snap_null_check".to_string(),
        SnapshotTrigger::Manual,
        "null-check".to_string(),
        &vs,
    );
    snap_store
        .save_directory_tree(smeta, &live_tree, &PruneOptions::default())
        .unwrap();

    let snap_inspect_res = run_with_args(
        [
            "inspect",
            "--path",
            r"C:\Users\Alice\AppData\Local\npm-cache",
            "--from-snapshot",
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        snap_inspect_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        snap_inspect_res.stderr
    );
    let snap_inspect: InspectReportDto = serde_json::from_str(&snap_inspect_res.stdout).unwrap();
    assert!(snap_inspect.source.is_pruned_snapshot);
    assert!(snap_inspect
        .source
        .unavailable_fields
        .iter()
        .any(|f| f == "is_cloud_placeholder"));
    let snap_fs = snap_inspect.items[0]
        .facts
        .as_ref()
        .unwrap()
        .filesystem
        .as_ref()
        .unwrap();
    assert!(snap_fs.is_reparse_point.is_none());
    assert!(snap_fs.is_cloud_placeholder.is_none());
    assert!(snap_fs.hard_link_count.is_none());
    assert!(snap_inspect.items[0]
        .facts
        .as_ref()
        .unwrap()
        .modified_time_ms
        .is_none());

    // 3. `preflight --profile all` defaults to pure metadata (`file_contents_read == false`,
    //    `identity_verified == false`) and returns ALL duplicate candidate members.
    let pf_meta_res = run_with_args(
        [
            "preflight",
            "--volume",
            "C:",
            "--profile",
            "all",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        pf_meta_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        pf_meta_res.stderr
    );
    let pf_meta: PreflightReport = serde_json::from_str(&pf_meta_res.stdout).unwrap();
    assert!(!pf_meta.file_contents_read);
    assert!(!pf_meta.duplicate_hashes_verified);
    assert_eq!(pf_meta.duplicate_groups.len(), 1);
    assert!(!pf_meta.duplicate_groups[0].identity_verified);
    assert!(pf_meta.duplicate_groups[0].sha256.is_none());
    assert_eq!(pf_meta.duplicate_groups[0].members.len(), 2);

    // 3b. Opt-in `--verify-duplicate-hashes --retention-policy manual` reads file bytes honestly
    //     (`file_contents_read == true`, `identity_verified == true`) and returns all members without
    //     forcing a primary choice.
    let pf_hash_res = run_with_args(
        [
            "preflight",
            "--volume",
            "C:",
            "--profile",
            "duplicates",
            "--verify-duplicate-hashes",
            "--retention-policy",
            "manual",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        pf_hash_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        pf_hash_res.stderr
    );
    let pf_hash: PreflightReport = serde_json::from_str(&pf_hash_res.stdout).unwrap();
    assert!(pf_hash.file_contents_read);
    assert!(pf_hash.privacy.file_contents_read);
    assert!(pf_hash.duplicate_hashes_verified);
    // Verify real on-disk SHA-256 duplicate hashing end-to-end by seeding a snapshot whose paths
    // point directly to two real 1.25 MiB identical files in the temp sandbox.
    let real_dup_root = root.join("real_dup_sandbox");
    fs::create_dir_all(real_dup_root.join("FolderA")).unwrap();
    fs::create_dir_all(real_dup_root.join("FolderB")).unwrap();
    let f1 = real_dup_root.join("FolderA").join("same_1.bin");
    let f2 = real_dup_root.join("FolderB").join("same_2.bin");
    fs::write(&f1, vec![0x5Au8; 1_250_000]).unwrap();
    fs::write(&f2, vec![0x5Au8; 1_250_000]).unwrap();
    let real_dup_drive = format!(
        "{}:",
        real_dup_root
            .to_string_lossy()
            .chars()
            .next()
            .unwrap()
            .to_ascii_uppercase()
    );
    let dup_data_dir = root.join("dup_snap_data");
    fs::create_dir_all(&dup_data_dir).unwrap();
    let dup_res_dir = DataDirResolution {
        root: dup_data_dir.clone(),
        mode: DataDirMode::Portable,
        portable_candidate: dup_data_dir.clone(),
        fallback_reason: None,
    };
    let mut dup_snap_store = SnapshotStore::open_in_data_dir(&dup_res_dir).unwrap();
    let mut snap_nodes: Vec<core_protocol::SnapshotNode> = Vec::new();
    let mut seen_hashes = std::collections::HashSet::new();
    let root_norm = core_protocol::normalize_path_for_hash(&real_dup_drive);
    let root_hash = core_protocol::compute_path_hash(&root_norm);
    seen_hashes.insert(root_hash);
    snap_nodes.push(core_protocol::SnapshotNode {
        path_hash: root_hash,
        parent_hash: core_protocol::ROOT_PARENT_HASH,
        name: real_dup_drive.clone(),
        is_dir: true,
        allocated_bytes: 2_500_000,
        logical_bytes: 2_500_000,
        file_count: 2,
    });
    for file_path in [&f1, &f2] {
        let mut cur_path = real_dup_drive.clone();
        let mut parent_hash = root_hash;
        let comps: Vec<String> = file_path
            .components()
            .filter_map(|c| match c {
                std::path::Component::Normal(s) => Some(s.to_string_lossy().to_string()),
                _ => None,
            })
            .collect();
        for (idx, seg) in comps.iter().enumerate() {
            let is_last = idx + 1 == comps.len();
            cur_path = format!(r"{cur_path}\{seg}");
            let norm = core_protocol::normalize_path_for_hash(&cur_path);
            let h = core_protocol::compute_path_hash(&norm);
            if seen_hashes.insert(h) {
                snap_nodes.push(core_protocol::SnapshotNode {
                    path_hash: h,
                    parent_hash,
                    name: seg.clone(),
                    is_dir: !is_last,
                    allocated_bytes: 1_250_000,
                    logical_bytes: 1_250_000,
                    file_count: 1,
                });
            }
            parent_hash = h;
        }
    }
    let real_tree =
        core_mft::DirectoryTree::from_snapshot_nodes(&real_dup_drive, &snap_nodes).unwrap();
    let dup_vs = VolumeSummary {
        volume: real_dup_drive.clone(),
        label: None,
        filesystem: Some("NTFS".to_string()),
        scan_mode: ScanMode::WalkFallback,
        total_capacity: 100_000_000,
        free_bytes: 50_000_000,
        total_used: real_tree.root().allocated_bytes,
        file_allocated: real_tree.root().allocated_bytes,
        ghost_bytes: 0,
        meta_file_bytes: 0,
        total_files: real_tree.root().file_count,
        total_dirs: real_tree.root().dir_count,
        scanned_at: 1_765_900_000_000,
        scan_duration_ms: 5,
        ghost_breakdown: GhostBreakdown::from_ghost_and_vss(0, None),
        system_highlights: Vec::new(),
    };
    let dup_meta = core_protocol::SnapshotMeta::from_volume_summary(
        "snap_real_dup".to_string(),
        SnapshotTrigger::Manual,
        "real-dup".to_string(),
        &dup_vs,
    );
    dup_snap_store
        .save_directory_tree(
            dup_meta,
            &real_tree,
            &PruneOptions {
                min_file_bytes: 1_000_000,
            },
        )
        .unwrap();

    let pf_real_hash_res = run_with_args(
        [
            "preflight",
            "--volume",
            &real_dup_drive,
            "--profile",
            "duplicates",
            "--verify-duplicate-hashes",
            "--retention-policy",
            "manual",
            "--from-snapshot",
            "--data-dir",
            &dup_data_dir.to_string_lossy(),
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        pf_real_hash_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        pf_real_hash_res.stderr
    );
    let pf_real_hash: PreflightReport = serde_json::from_str(&pf_real_hash_res.stdout).unwrap();
    assert!(pf_real_hash.file_contents_read);
    assert!(pf_real_hash.duplicate_hashes_verified);
    assert_eq!(pf_real_hash.duplicate_groups.len(), 1);
    assert!(pf_real_hash.duplicate_groups[0].identity_verified);
    assert!(pf_real_hash.duplicate_groups[0].sha256.is_some());
    assert!(pf_real_hash.duplicate_groups[0].primary_path.is_none());
    assert_eq!(pf_real_hash.duplicate_groups[0].members.len(), 2);
    assert!(
        pf_real_hash.duplicate_groups[0]
            .members
            .iter()
            .all(|m| !m.is_policy_primary
                && m.retention_reason.is_none()
                && m.hard_link_count.is_none()),
        "manual retention policy in snapshot mode MUST NOT mark policy primary or fake hard_link_count: {:?}",
        pf_real_hash.duplicate_groups[0].members
    );

    // 4. `plan` with failing LockInspector MUST fail-closed (`lock_check_failed`), NOT allow.
    let real_cache = root.join("live_cache");
    fs::create_dir_all(&real_cache).unwrap();
    fs::write(real_cache.join("x.tmp"), vec![1u8; 4096]).unwrap();
    let real_drive = format!(
        "{}:",
        real_cache
            .to_string_lossy()
            .chars()
            .next()
            .unwrap()
            .to_ascii_uppercase()
    );
    let plan_fail_overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(&root.to_string_lossy())),
        env_context: Some(make_env(&root.to_string_lossy())),
        lock_inspector: Some(Arc::new(FailingLockInspector)),
        now_ms: Some(1_766_000_000_000),
        ..CliRuntimeOverrides::default()
    };
    let plan_fail_res = run_with_args(
        [
            "plan",
            "--action",
            "quarantine",
            "--volume",
            &real_drive,
            "--target",
            &real_cache.to_string_lossy(),
            "--quarantine-policy",
            "force-same-drive",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &plan_fail_overrides,
    );
    assert_eq!(plan_fail_res.exit_code, exit_codes::POLICY_OR_GUARD_DENIED);
    let plan_fail: CliActionPlan = serde_json::from_str(&plan_fail_res.stdout).unwrap();
    assert_eq!(plan_fail.items[0].lock_check_status, "error");
    assert_eq!(
        plan_fail.items[0].blocked_code.as_deref(),
        Some("lock_check_failed")
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn agent_review_fixes_cover_preflight_rule_error_redaction_junction_plan_and_large_files_policy() {
    let root = temp_sandbox("review_fixes");
    let user_profile = root.join(r"Users\SecretAlice");
    let data_dir = user_profile.join(r"AppData\Local\DiskPulse");
    let user_rules_dir = data_dir.join("rules");
    let vol_root = root.join("vol_c");
    let temp_dir = vol_root.join(r"Users\SecretAlice\AppData\Local\Temp");
    let downloads_dir = vol_root.join(r"Users\SecretAlice\Downloads");
    fs::create_dir_all(&user_rules_dir).unwrap();
    fs::create_dir_all(&temp_dir).unwrap();
    fs::create_dir_all(&downloads_dir).unwrap();

    // Seed a broken user YAML rule under SecretAlice's profile so `rule_engine.error` contains the
    // raw user path before redaction.
    fs::write(user_rules_dir.join("broken.yaml"), "not: [valid: yaml").unwrap();

    // Seed a >1 MiB file inside `%TEMP%` (a `children_only` protected cache container) and two
    // duplicate files for compact vs `--include members` verification.
    fs::write(temp_dir.join("big_temp.bin"), vec![0x11u8; 1_500_000]).unwrap();
    fs::write(downloads_dir.join("dup1.bin"), vec![0x22u8; 1_200_000]).unwrap();
    fs::write(downloads_dir.join("dup2.bin"), vec![0x22u8; 1_200_000]).unwrap();

    let overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(&user_profile.to_string_lossy())),
        env_context: Some(make_env(&user_profile.to_string_lossy())),
        now_ms: Some(1_766_000_000_000),
        ..CliRuntimeOverrides::default()
    };
    let data_arg = data_dir.to_string_lossy().to_string();
    let walk_arg = vol_root.to_string_lossy().to_string();
    let rules_arg = rules_dir_path().to_string_lossy().to_string();

    // 1. `preflight --redact-paths` MUST redact `rule_engine.error` and `rule_engine.warnings`
    //    and respect `--detail compact` vs `--detail compact --include members`.
    let pf_compact = run_with_args(
        [
            "preflight",
            "--volume",
            "C:",
            "--profile",
            "all",
            "--detail",
            "compact",
            "--redact-paths",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        pf_compact.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        pf_compact.stderr
    );
    assert!(
        !pf_compact.stdout.contains("SecretAlice"),
        "preflight --redact-paths MUST NOT leak username in rule_engine.error/warnings: {}",
        pf_compact.stdout
    );
    let pf_compact_rep: PreflightReport = serde_json::from_str(&pf_compact.stdout).unwrap();
    assert!(!pf_compact_rep.rule_engine.loaded);
    assert!(pf_compact_rep.rule_engine.error.is_some());
    assert_eq!(pf_compact_rep.duplicate_groups.len(), 1);
    assert!(
        pf_compact_rep.duplicate_groups[0].members.is_empty(),
        "--detail compact without --include members must omit member arrays"
    );

    let pf_with_members = run_with_args(
        [
            "preflight",
            "--volume",
            "C:",
            "--profile",
            "duplicates",
            "--detail",
            "compact",
            "--include",
            "members",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(pf_with_members.exit_code, exit_codes::SUCCESS);
    let pf_members_rep: PreflightReport = serde_json::from_str(&pf_with_members.stdout).unwrap();
    assert_eq!(pf_members_rep.duplicate_groups[0].members.len(), 2);

    // 2. Remove the broken rule so rules load cleanly, then verify `large-files` for a leaf file
    //    inside `%TEMP%` (`children_only` directory) does NOT mark the leaf file `children_only`
    //    and explicitly populates `rule_match.inherited_from`.
    let _ = fs::remove_file(user_rules_dir.join("broken.yaml"));
    let lf_overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(r"C:\Users\SecretAlice")),
        env_context: Some(make_env(r"C:\Users\SecretAlice")),
        now_ms: Some(1_766_000_000_000),
        ..CliRuntimeOverrides::default()
    };
    let lf_res = run_with_args(
        [
            "large-files",
            "--volume",
            "C:",
            "--min-size-mb",
            "1",
            "--redact-paths",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &lf_overrides,
    );
    assert_eq!(
        lf_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        lf_res.stderr
    );
    let lf_rep: LargeFilesReportDto = serde_json::from_str(&lf_res.stdout).unwrap();
    let temp_file = lf_rep
        .items
        .iter()
        .find(|it| it.name == "big_temp.bin")
        .expect("big_temp.bin must be returned by large-files");
    assert_ne!(
        temp_file.policy.delete_policy, "children_only",
        "single leaf file under %TEMP% must NEVER be marked delete_policy=children_only"
    );
    assert!(!temp_file.policy.children_only_required);
    if let Some(ref rm) = temp_file.evidence.rule_match {
        assert!(
            rm.inherited_from
                .as_deref()
                .is_some_and(|anc| anc.contains("%USERPROFILE%") && anc.ends_with("Temp")),
            "inherited ancestor rule must declare redacted inherited_from, got: {:?}",
            rm.inherited_from
        );
    }

    // 3. `plan --action quarantine --target <NTFS_Junction_Dir>` MUST NOT traverse into the
    //    junction target when measuring bytes (`allocated_bytes == 0 && logical_bytes == 0`).
    #[cfg(windows)]
    {
        let junction_target = root.join("junction_real_target");
        let junction_link = root.join("junction_link");
        fs::create_dir_all(&junction_target).unwrap();
        fs::write(
            junction_target.join("huge.bin"),
            vec![0x77u8; 2 * 1024 * 1024],
        )
        .unwrap();

        let mk = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction_link.to_string_lossy(),
                &junction_target.to_string_lossy(),
            ])
            .output()
            .unwrap();
        assert!(
            mk.status.success(),
            "mklink /J failed: {}",
            String::from_utf8_lossy(&mk.stderr)
        );

        let real_drive = format!(
            "{}:",
            junction_link
                .to_string_lossy()
                .chars()
                .next()
                .unwrap()
                .to_ascii_uppercase()
        );
        let j_plan_res = run_with_args(
            [
                "plan",
                "--action",
                "quarantine",
                "--volume",
                &real_drive,
                "--target",
                &junction_link.to_string_lossy(),
                "--quarantine-policy",
                "force-same-drive",
                "--data-dir",
                &data_arg,
                "--json",
            ],
            &overrides,
        );
        assert_eq!(j_plan_res.exit_code, exit_codes::POLICY_OR_GUARD_DENIED);
        let j_plan: CliActionPlan = serde_json::from_str(&j_plan_res.stdout).unwrap();
        assert!(!j_plan.items[0].allowed);
        assert_eq!(
            j_plan.items[0].blocked_code.as_deref(),
            Some("reparse_point_blocked")
        );
        assert_eq!(
            j_plan.items[0].allocated_bytes, 0,
            "plan MUST NOT traverse top-level NTFS junction into target directory"
        );
        assert_eq!(j_plan.items[0].logical_bytes, 0);
        let _ = fs::remove_dir(&junction_link);
    }

    let _ = fs::remove_dir_all(&root);
}

struct MockLiveServiceBackend {
    summary: VolumeSummary,
    binary_tree: Vec<u8>,
    node_count: u32,
}

impl PrivilegedBackend for MockLiveServiceBackend {
    fn backend_kind(&self) -> BackendKind {
        BackendKind::WindowsService
    }

    fn status(&self) -> HelperStatus {
        HelperStatus {
            backend_kind: BackendKind::WindowsService,
            state: HelperConnectionState::Connected,
            helper_pid: Some(4242),
            is_elevated: true,
            pipe_name: None,
            uptime_ms: Some(10_000),
            idle_timeout_ms: 0,
            remaining_idle_ms: None,
            last_error: None,
        }
    }

    fn ping(&self, _user_ctx: &UserContext) -> Result<PongInfo, IpcError> {
        Ok(PongInfo {
            helper_pid: 4242,
            helper_version: "1.8.0-test".to_string(),
            is_elevated: true,
            uptime_ms: 10_000,
            idle_timeout_ms: 0,
            remaining_idle_ms: 0,
            capabilities: Vec::new(),
        })
    }

    fn scan_volume(
        &self,
        _user_ctx: &UserContext,
        _req: &ScanVolumeIpcRequest,
    ) -> Result<ScanVolumeIpcOutput, IpcError> {
        Ok(ScanVolumeIpcOutput {
            meta: ScanVolumeMeta {
                summary: self.summary.clone(),
                fallback_reason: None,
                mft_record_count: Some(self.node_count as u64),
                binary_node_count: self.node_count,
                binary_byte_len: self.binary_tree.len() as u64,
            },
            binary_tree_payload: self.binary_tree.clone(),
        })
    }

    fn get_live_tree_snapshot(
        &self,
        _user_ctx: &UserContext,
        _volume: &str,
        _force_rescan: bool,
    ) -> Result<ScanVolumeIpcOutput, IpcError> {
        Ok(ScanVolumeIpcOutput {
            meta: ScanVolumeMeta {
                summary: self.summary.clone(),
                fallback_reason: None,
                mft_record_count: Some(self.node_count as u64),
                binary_node_count: self.node_count,
                binary_byte_len: self.binary_tree.len() as u64,
            },
            binary_tree_payload: self.binary_tree.clone(),
        })
    }

    fn collect_software_inventory(
        &self,
        _user_ctx: &UserContext,
    ) -> Result<InstalledSoftwareInventoryPayload, IpcError> {
        Err(IpcError::new(
            IpcErrorCode::UnsupportedCommand,
            "not needed in test",
        ))
    }

    fn shutdown(&self) -> Result<(), IpcError> {
        Ok(())
    }
}

#[test]
fn snapshots_create_persists_pruned_snapshot_supports_aliases_retention_and_diff_roundtrip() {
    let root = temp_sandbox("snap_create_roundtrip");
    let data_dir = root.join("data");
    let vol_root = root.join(r"Users\Alice\sandbox_vol");
    let big_dir = vol_root.join(r"Users\Alice\Downloads");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&big_dir).unwrap();

    // 1 small file (100 KiB, should be pruned at --min-file-mb 1) + 1 large file (2 MiB, retained)
    fs::write(big_dir.join("small.txt"), vec![0x11u8; 100 * 1024]).unwrap();
    fs::write(
        big_dir.join("large_base.bin"),
        vec![0x22u8; 2 * 1024 * 1024],
    )
    .unwrap();

    let data_arg = data_dir.to_string_lossy().to_string();
    let walk_arg = vol_root.to_string_lossy().to_string();
    let out_file = root.join("snap_create_report.json");
    let out_arg = out_file.to_string_lossy().to_string();
    let profile_root = root.join(r"Users\Alice").to_string_lossy().to_string();

    let mut overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(&profile_root)),
        env_context: Some(make_env(&profile_root)),
        now_ms: Some(1_765_100_000_000),
        ..CliRuntimeOverrides::default()
    };

    // 1. Create pinned baseline snapshot with --min-file-mb 1, --redact-paths, --output
    let create_res = run_with_args(
        [
            "snapshots",
            "create",
            "--volume",
            "c:",
            "--label",
            "清理前钉选基线",
            "--pin",
            "--min-file-mb",
            "1",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--redact-paths",
            "--output",
            &out_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        create_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        create_res.stderr
    );
    assert!(!create_res.stdout.contains("Alice"));
    let created: SnapshotCreateReportDto = serde_json::from_str(&create_res.stdout).unwrap();
    assert_eq!(created.schema_version, 2);
    assert_eq!(created.volume, "C:");
    assert!(!created.privacy.read_only);
    assert!(!created.privacy.file_contents_read);
    assert!(created.privacy.paths_redacted);
    assert!(created.tree_source.contains("%USERPROFILE%"));
    assert_eq!(created.snapshot.volume, "C:");
    assert_eq!(created.snapshot.label, "清理前钉选基线");
    assert!(created.snapshot.is_pinned);
    assert_eq!(created.snapshot.trigger_type, SnapshotTrigger::Manual);
    assert_eq!(created.min_file_bytes, 1024 * 1024);
    assert_eq!(created.stored_file_count, 1);
    assert_eq!(created.pruned_file_count, 1);
    assert!(created.retention.is_none());
    assert!(out_file.is_file());
    let file_dto: SnapshotCreateReportDto =
        serde_json::from_str(&fs::read_to_string(&out_file).unwrap()).unwrap();
    assert_eq!(file_dto.snapshot.id, created.snapshot.id);

    // 2. Verify `snapshots list`, legacy `snapshots`, and singular `snapshot list` all see it
    for argv in [
        vec![
            "snapshots",
            "list",
            "--volume",
            "C:",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        vec![
            "snapshots",
            "--volume",
            "C:",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        vec![
            "snapshot",
            "list",
            "--volume",
            "C:",
            "--data-dir",
            &data_arg,
            "--json",
        ],
    ] {
        let list_res = run_with_args(argv, &overrides);
        assert_eq!(
            list_res.exit_code,
            exit_codes::SUCCESS,
            "stderr={}",
            list_res.stderr
        );
        let list_dto: SnapshotsReportDto = serde_json::from_str(&list_res.stdout).unwrap();
        assert_eq!(list_dto.items.len(), 1);
        assert_eq!(list_dto.items[0].id, created.snapshot.id);
    }

    // 3. Add a 3 MiB file and run `diff` directly against the CLI-created baseline
    fs::write(
        big_dir.join("new_growth.bin"),
        vec![0x33u8; 3 * 1024 * 1024],
    )
    .unwrap();
    overrides.now_ms = Some(1_765_100_060_000);
    let diff_res = run_with_args(
        [
            "diff",
            "--volume",
            "C:",
            "--walk-dir",
            &walk_arg,
            "--min-delta-mb",
            "1",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        diff_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        diff_res.stderr
    );
    let diff_dto: DiffReportDto = serde_json::from_str(&diff_res.stdout).unwrap();
    assert_eq!(diff_dto.base_snapshot_id, created.snapshot.id);
    assert!(diff_dto.delta_file_allocated >= 3 * 1024 * 1024);

    // 4. Create 3 unpinned snapshots; the 3rd passes `--keep-unpinned 2` and must atomically prune
    //    only the oldest unpinned snapshot while preserving the pinned baseline.
    let mut unpinned_ids = Vec::new();
    for (idx, (ts, fmt, keep)) in [
        (1_765_100_120_000_i64, "json", None),
        (1_765_100_180_000_i64, "json", None),
        (1_765_100_240_000_i64, "json", Some("2")),
    ]
    .into_iter()
    .enumerate()
    {
        overrides.now_ms = Some(ts);
        let label = format!("unpinned-{idx}");
        let mut argv = vec![
            "snapshot",
            "create",
            "--volume",
            "C:",
            "--label",
            &label,
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--format",
            fmt,
        ];
        if let Some(k) = keep {
            argv.push("--keep-unpinned");
            argv.push(k);
        }
        let res = run_with_args(argv, &overrides);
        assert_eq!(res.exit_code, exit_codes::SUCCESS, "stderr={}", res.stderr);
        let dto: SnapshotCreateReportDto = serde_json::from_str(&res.stdout).unwrap();
        unpinned_ids.push(dto.snapshot.id.clone());
        if keep.is_some() {
            let ret = dto.retention.expect("retention report must be present");
            assert_eq!(ret.deleted_snapshot_ids, vec![unpinned_ids[0].clone()]);
            assert_eq!(ret.skipped_pinned_count, 1);
        }
    }

    let final_list = run_with_args(
        [
            "snapshots",
            "--volume",
            "C:",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(final_list.exit_code, exit_codes::SUCCESS);
    let final_dto: SnapshotsReportDto = serde_json::from_str(&final_list.stdout).unwrap();
    assert_eq!(final_dto.items.len(), 3);
    assert!(final_dto
        .items
        .iter()
        .any(|s| s.id == created.snapshot.id && s.is_pinned));
    assert!(!final_dto.items.iter().any(|s| s.id == unpinned_ids[0]));
    assert!(final_dto.items.iter().any(|s| s.id == unpinned_ids[1]));
    assert!(final_dto.items.iter().any(|s| s.id == unpinned_ids[2]));

    // 5. Verify Markdown and Table renderers succeed cleanly
    overrides.now_ms = Some(1_765_100_300_000);
    let md_res = run_with_args(
        [
            "snapshots",
            "create",
            "--volume",
            "C:",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--format",
            "markdown",
        ],
        &overrides,
    );
    assert_eq!(
        md_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        md_res.stderr
    );
    assert!(md_res.stdout.contains("# DiskPulse 快照已创建 (C:)"));

    overrides.now_ms = Some(1_765_100_360_000);
    let tbl_res = run_with_args(
        [
            "snapshots",
            "create",
            "--volume",
            "C:",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--format",
            "table",
        ],
        &overrides,
    );
    assert_eq!(
        tbl_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        tbl_res.stderr
    );
    assert!(tbl_res.stdout.contains("DiskPulse 快照已创建 [C:]"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn snapshots_create_via_service_backend_uses_reconciled_summary_and_rejects_invalid_args() {
    let root = temp_sandbox("snap_create_service");
    let data_dir = root.join("data");
    let vol_root = root.join("vol_c");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(vol_root.join("Work")).unwrap();
    fs::write(vol_root.join(r"Work\data.bin"), vec![0x55u8; 512 * 1024]).unwrap();

    let tree = walk_directory_tree(&vol_root, "C:", &WalkOptions::default()).unwrap();
    let file_alloc = tree.stats().file_allocated;
    let total_used = file_alloc + 128 * 1024 * 1024;
    let ghost = VolumeSummary::compute_ghost_bytes(total_used, file_alloc);
    let summary = VolumeSummary {
        volume: "C:".to_string(),
        label: Some("System".to_string()),
        filesystem: Some("NTFS".to_string()),
        scan_mode: ScanMode::MftRaw,
        total_capacity: 500 * 1024 * 1024 * 1024,
        free_bytes: 500 * 1024 * 1024 * 1024 - total_used,
        total_used,
        file_allocated: file_alloc,
        ghost_bytes: ghost,
        meta_file_bytes: 0,
        total_files: tree.root().file_count,
        total_dirs: tree.root().dir_count,
        scanned_at: 1_765_200_000_000,
        scan_duration_ms: 42,
        ghost_breakdown: GhostBreakdown::from_ghost_and_vss(ghost, None),
        system_highlights: Vec::new(),
    };
    let binary_tree = encode_tree_binary(&tree).unwrap();
    let node_count = tree.len() as u32;

    let overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(r"C:\Users\Alice")),
        env_context: Some(make_env(r"C:\Users\Alice")),
        service_backend: Some(Arc::new(MockLiveServiceBackend {
            summary: summary.clone(),
            binary_tree,
            node_count,
        })),
        now_ms: Some(1_765_200_010_000),
        ..CliRuntimeOverrides::default()
    };

    let data_arg = data_dir.to_string_lossy().to_string();
    let res = run_with_args(
        [
            "snapshots",
            "create",
            "--volume",
            "C:",
            "--trigger",
            "scheduled",
            "--data-dir",
            &data_arg,
            "--json",
            "--compact-json",
        ],
        &overrides,
    );
    assert_eq!(res.exit_code, exit_codes::SUCCESS, "stderr={}", res.stderr);
    assert!(!res.stdout.trim().contains('\n'));
    let dto: SnapshotCreateReportDto = serde_json::from_str(&res.stdout).unwrap();
    assert_eq!(dto.tree_source, "sentinel_service_live");
    assert_eq!(dto.snapshot.trigger_type, SnapshotTrigger::Scheduled);
    assert!(dto.snapshot.label.starts_with("CLI 定时快照 ("));
    assert_eq!(dto.snapshot.total_used, total_used);
    assert_eq!(dto.snapshot.file_allocated, file_alloc);
    assert_eq!(dto.snapshot.ghost_bytes, ghost);
    assert!(dto.snapshot.is_accounting_consistent());
    assert_eq!(dto.snapshot.created_at, 1_765_200_010_000);

    // Invalid argument rejection cases (all exit code 2)
    for bad_args in [
        vec!["snapshots", "create", "--volume", "C:", "--from-snapshot"],
        vec!["snapshots", "create"],
        vec![
            "snapshots",
            "create",
            "--volume",
            "C:",
            "--trigger",
            "bogus",
        ],
        vec![
            "snapshots",
            "create",
            "--volume",
            "C:",
            "--keep-unpinned",
            "0",
        ],
        vec![
            "snapshots",
            "create",
            "--volume",
            "C:",
            "--min-file-mb",
            "99999",
        ],
        vec!["snapshots", "drop", "--volume", "C:"],
    ] {
        let err_res = run_with_args(bad_args.clone(), &overrides);
        assert_eq!(
            err_res.exit_code,
            exit_codes::INVALID_ARGS,
            "expected exit 2 for {:?}, got {} (stderr={})",
            bad_args,
            err_res.exit_code,
            err_res.stderr
        );
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn agent_subcommand_help_volume_aliases_tree_risk_batch_hotspots_and_age_stats() {
    let root = temp_sandbox("cli_v2_enhancements");
    let data_dir = root.join("data");
    let vol_root = root.join("vol_c");
    fs::create_dir_all(&data_dir).unwrap();

    // Deep nested structure mimicking real Windows C: drive:
    // - C:\Users\Alice\.gemini\antigravity-cli\brain\{old_sess, fresh_sess}
    // - C:\Users\Alice\AppData\Local\JetBrains\Toolbox\cache\download
    // - C:\Users\Alice\go\pkg\mod (matches `dev-go-mod-cache` -> risk_hint=command + go clean)
    // - C:\Users\Alice\AppData\Local\Programs\MyApp\dup.dll vs C:\Program Files\MyApp\dup.dll
    // - C:\Users\Alice\Downloads\{dup_a.bin, dup_b.bin}
    let old_sess = vol_root.join(r"Users\Alice\.gemini\antigravity-cli\brain\sess-old");
    let fresh_sess = vol_root.join(r"Users\Alice\.gemini\antigravity-cli\brain\sess-fresh");
    let toolbox_dl = vol_root.join(r"Users\Alice\AppData\Local\JetBrains\Toolbox\cache\download");
    let go_mod = vol_root.join(r"Users\Alice\go\pkg\mod");
    let app_prog = vol_root.join(r"Users\Alice\AppData\Local\Programs\MyApp");
    let pf_app = vol_root.join(r"Program Files\MyApp");
    let downloads = vol_root.join(r"Users\Alice\Downloads");
    for d in [
        &old_sess,
        &fresh_sess,
        &toolbox_dl,
        &go_mod,
        &app_prog,
        &pf_app,
        &downloads,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    fs::write(old_sess.join("trace.bin"), vec![1u8; 2 * 1024 * 1024]).unwrap();
    fs::write(fresh_sess.join("trace.bin"), vec![2u8; 1024 * 1024]).unwrap();
    fs::write(toolbox_dl.join("idea.exe"), vec![3u8; 3 * 1024 * 1024]).unwrap();
    fs::write(go_mod.join("mod.zip"), vec![4u8; 2 * 1024 * 1024]).unwrap();
    // Same-size pair inside app install dirs (should be excluded from preflight duplicates by default)
    fs::write(app_prog.join("runtime.dll"), vec![5u8; 2_500_000]).unwrap();
    fs::write(pf_app.join("runtime.dll"), vec![5u8; 2_500_000]).unwrap();
    // Same-size pair inside user Downloads (should be included by default)
    fs::write(downloads.join("copy1.iso"), vec![6u8; 3_500_000]).unwrap();
    fs::write(downloads.join("copy2.iso"), vec![6u8; 3_500_000]).unwrap();

    // Set `old_sess/trace.bin` mtime to 45 days in the past relative to real now.
    let now_sys = SystemTime::now();
    let old_time = now_sys - std::time::Duration::from_secs(45 * 86_400);
    let old_file = fs::OpenOptions::new()
        .write(true)
        .open(old_sess.join("trace.bin"))
        .unwrap();
    old_file.set_modified(old_time).unwrap();
    drop(old_file);

    let now_ms = now_sys.duration_since(UNIX_EPOCH).unwrap().as_millis() as i64;

    let overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(r"C:\Users\Alice")),
        env_context: Some(make_env(r"C:\Users\Alice")),
        now_ms: Some(now_ms),
        ..CliRuntimeOverrides::default()
    };

    let data_arg = data_dir.to_string_lossy().to_string();
    let walk_arg = vol_root.to_string_lossy().to_string();
    let rules_arg = rules_dir_path().to_string_lossy().to_string();

    // 1. Subcommand-specific `--help` & `help <subcommand>` must NOT fall back to generic top-level help.
    for (args, expected_needle) in [
        (vec!["summary", "--help"], "diskpulse-cli summary --volume"),
        (vec!["tree", "--help"], "--older-than"),
        (vec!["hotspots", "--help"], "diskpulse-cli hotspots"),
        (vec!["help", "snapshots"], "snapshots create"),
        (vec!["snapshots", "create", "--help"], "--tag"),
        (
            vec!["quarantine", "purge", "--help"],
            "--confirm-purge-hash",
        ),
    ] {
        let h = run_with_args(args.clone(), &overrides);
        assert_eq!(h.exit_code, exit_codes::SUCCESS, "help failed for {args:?}");
        assert!(
            h.stdout.contains(expected_needle),
            "subcommand help for {args:?} missing '{expected_needle}':\n{}",
            h.stdout
        );
    }

    // 2. `--drive C` and positional `C:` work as `--volume` aliases, and `snapshots create --tag` works.
    let sum_pos = run_with_args(
        [
            "summary",
            "C:",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        sum_pos.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        sum_pos.stderr
    );
    let sum_drive = run_with_args(
        [
            "summary",
            "--drive",
            "C",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        sum_drive.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        sum_drive.stderr
    );

    let snap_tag = run_with_args(
        [
            "snapshots",
            "create",
            "C:",
            "--tag",
            "基线标签测试",
            "--pin",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        snap_tag.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        snap_tag.stderr
    );
    let snap_dto: SnapshotCreateReportDto = serde_json::from_str(&snap_tag.stdout).unwrap();
    assert_eq!(snap_dto.snapshot.label, "基线标签测试");
    assert!(snap_dto.snapshot.is_pinned);

    // 3. `tree --risk command` without explicit `--depth` penetrates deep paths and finds `go\pkg\mod`!
    let tree_risk = run_with_args(
        [
            "tree",
            "C:",
            "--risk",
            "command",
            "--detail",
            "standard",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        tree_risk.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        tree_risk.stderr
    );
    let tree_risk_dto: TreeReportDto = serde_json::from_str(&tree_risk.stdout).unwrap();
    let go_entry = tree_risk_dto
        .entries
        .iter()
        .find(|e| e.path.eq_ignore_ascii_case(r"C:\Users\Alice\go\pkg\mod"))
        .expect("tree --risk command MUST penetrate deep and find C:\\Users\\Alice\\go\\pkg\\mod");
    assert!(
        go_entry
            .evidence
            .rule_match
            .as_ref()
            .unwrap()
            .command_examples
            .iter()
            .any(|c| c.contains("go clean")),
        "command rule MUST expose executable native command_example"
    );

    // 4. `tree` batch multi-`--path` + `--older-than 15d` + `--include age_buckets` (with 1 missing path -> exit 5)
    let tree_batch = run_with_args(
        [
            "tree",
            "--path",
            r"C:\Users\Alice\.gemini\antigravity-cli\brain",
            "--path",
            r"C:\Users\Alice\NoSuchDir",
            "--depth",
            "1",
            "--older-than",
            "15d",
            "--include",
            "age_buckets",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        tree_batch.exit_code,
        exit_codes::PARTIAL,
        "stderr={}",
        tree_batch.stderr
    );
    let tree_batch_dto: TreeReportDto = serde_json::from_str(&tree_batch.stdout).unwrap();
    assert_eq!(tree_batch_dto.missing_roots.len(), 1);
    assert_eq!(tree_batch_dto.entries.len(), 1);
    assert!(tree_batch_dto.entries[0].path.ends_with("sess-old"));
    assert!(tree_batch_dto.entries[0].evidence.older_than.is_some());
    assert!(tree_batch_dto.entries[0].evidence.age_buckets.is_some());

    // 5. `hotspots` penetrates Users/Alice/AppData/Local/JetBrains and .gemini/antigravity-cli shells in one shot
    let hs_res = run_with_args(
        [
            "hotspots",
            "C:",
            "--min-size-mb",
            "1",
            "--limit",
            "20",
            "--detail",
            "standard",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        hs_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        hs_res.stderr
    );
    let hs_dto: HotspotsReportDto = serde_json::from_str(&hs_res.stdout).unwrap();
    assert!(
        hs_dto.entries.iter().any(|e| e
            .path
            .eq_ignore_ascii_case(r"C:\Users\Alice\.gemini\antigravity-cli\brain")),
        "hotspots MUST auto-penetrate .gemini shell to brain; got: {:?}",
        hs_dto.entries.iter().map(|e| &e.path).collect::<Vec<_>>()
    );
    assert!(
        hs_dto
            .entries
            .iter()
            .any(|e| e.path.eq_ignore_ascii_case(r"C:\Users\Alice\AppData\Local\JetBrains\Toolbox\cache\download")),
        "hotspots MUST auto-penetrate AppData\\Local\\JetBrains shell to Toolbox\\cache\\download; got: {:?}",
        hs_dto.entries.iter().map(|e| &e.path).collect::<Vec<_>>()
    );

    // 6. `inspect --older-than 15d --include age_buckets` + `large-files --older-than 15d`
    let insp_res = run_with_args(
        [
            "inspect",
            "--path",
            r"C:\Users\Alice\.gemini\antigravity-cli\brain",
            "--older-than",
            "15d",
            "--include",
            "age_buckets",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        insp_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        insp_res.stderr
    );
    let insp_dto: InspectReportDto = serde_json::from_str(&insp_res.stdout).unwrap();
    let ev = insp_dto.items[0].evidence.as_ref().unwrap();
    let older = ev.older_than.as_ref().unwrap();
    assert_eq!(older.file_count, 1);
    assert!(older.allocated_bytes >= 2 * 1024 * 1024);
    let buckets = ev.age_buckets.as_ref().unwrap();
    assert_eq!(buckets.buckets.len(), 5);
    assert_eq!(buckets.buckets[0].file_count, 1); // <7d fresh_sess
    assert_eq!(buckets.buckets[3].file_count, 1); // 30d-90d old_sess (45d)

    let lf_res = run_with_args(
        [
            "large-files",
            "C:",
            "--min-size-mb",
            "1",
            "--older-than",
            "15d",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        lf_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        lf_res.stderr
    );
    let lf_dto: LargeFilesReportDto = serde_json::from_str(&lf_res.stdout).unwrap();
    assert_eq!(lf_dto.items.len(), 1);
    assert!(lf_dto.items[0].path.ends_with(r"sess-old\trace.bin"));

    // 7. `preflight --profile duplicates`: excludes Program Files / AppData\Local\Programs by default,
    //    and includes them when `--include-system` is explicitly passed.
    let pf_default = run_with_args(
        [
            "preflight",
            "C:",
            "--profile",
            "duplicates",
            "--min-dup-mb",
            "1",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        pf_default.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        pf_default.stderr
    );
    let pf_def_rep: PreflightReport = serde_json::from_str(&pf_default.stdout).unwrap();
    assert_eq!(pf_def_rep.duplicate_group_count, 1);
    assert!(
        pf_def_rep.duplicate_groups[0]
            .members
            .iter()
            .all(|m| m.path.contains(r"\Downloads\")),
        "default preflight duplicates MUST exclude Program Files & AppData\\Local\\Programs"
    );

    let pf_sys = run_with_args(
        [
            "preflight",
            "C:",
            "--profile",
            "duplicates",
            "--min-dup-mb",
            "1",
            "--include-system",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        pf_sys.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        pf_sys.stderr
    );
    let pf_sys_rep: PreflightReport = serde_json::from_str(&pf_sys.stdout).unwrap();
    assert!(
        pf_sys_rep
            .duplicate_groups
            .iter()
            .flat_map(|g| g.members.iter())
            .any(|m| m.path.contains(r"\Program Files\") || m.path.contains(r"\Local\Programs\")),
        "preflight --include-system MUST include app/system directories"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn agent_software_dedups_win32_appx_disambiguates_versions_and_carves_rule_caches() {
    let root = temp_sandbox("software_v2");
    let data_dir = root.join("data");
    let vol_root = root.join("vol_c");
    fs::create_dir_all(&data_dir).unwrap();

    // 1. JetBrains: parent container `AppData\Local\JetBrains` has BOTH a Safe cache subdir
    //    (`Toolbox\cache\download`) and an unclassified data subdir (`CustomData`).
    let jb_cache = vol_root.join(r"Users\Alice\AppData\Local\JetBrains\Toolbox\cache\download");
    let jb_other = vol_root.join(r"Users\Alice\AppData\Local\JetBrains\CustomData");
    fs::create_dir_all(&jb_cache).unwrap();
    fs::create_dir_all(&jb_other).unwrap();
    fs::write(jb_cache.join("pkg.zip"), vec![1u8; 3 * 1024 * 1024]).unwrap();
    fs::write(jb_other.join("db.dat"), vec![2u8; 1024 * 1024]).unwrap();

    // 2. Microsoft Edge: both Win32 install dir AND Appx install dir with same display name.
    let edge_win32 = vol_root.join(r"Program Files (x86)\Microsoft\Edge");
    let edge_appx = vol_root.join(r"Program Files\WindowsApps\Microsoft.MicrosoftEdge_1.0");
    fs::create_dir_all(&edge_win32).unwrap();
    fs::create_dir_all(&edge_appx).unwrap();
    fs::write(edge_win32.join("msedge.exe"), vec![3u8; 2 * 1024 * 1024]).unwrap();
    fs::write(edge_appx.join("edge_appx.dll"), vec![4u8; 1024 * 1024]).unwrap();

    // 3. Two side-by-side Appx runtimes with identical display_name ("Codex Primary Runtime").
    let codex_v1 =
        vol_root.join(r"Program Files\WindowsApps\OpenAI.CodexPrimaryRuntime.v26-1130-87-0");
    let codex_v2 =
        vol_root.join(r"Program Files\WindowsApps\OpenAI.CodexPrimaryRuntime.v26-1201-99-0");
    fs::create_dir_all(&codex_v1).unwrap();
    fs::create_dir_all(&codex_v2).unwrap();
    fs::write(codex_v1.join("rt.bin"), vec![5u8; 2 * 1024 * 1024]).unwrap();
    fs::write(codex_v2.join("rt.bin"), vec![6u8; 1024 * 1024]).unwrap();

    let inv = InstalledSoftwareInventory::from_entries(
        vec![
            UninstallEntry {
                registry_key: "JetBrainsToolbox".to_string(),
                source: UninstallSource::Hkcu,
                display_name: Some("JetBrains Toolbox".to_string()),
                publisher: Some("JetBrains s.r.o.".to_string()),
                install_location: None,
                uninstall_string: None,
                display_icon: None,
                is_system_component: false,
            },
            UninstallEntry {
                registry_key: "Microsoft Edge".to_string(),
                source: UninstallSource::Hklm32,
                display_name: Some("Microsoft Edge".to_string()),
                publisher: Some("Microsoft Corporation".to_string()),
                install_location: Some(r"C:\Program Files (x86)\Microsoft\Edge".to_string()),
                uninstall_string: None,
                display_icon: None,
                is_system_component: false,
            },
        ],
        vec![
            AppxPackageEntry {
                package_full_name: "Microsoft.MicrosoftEdge_1.0_x64__8wekyb3d8bbwe".to_string(),
                package_name: "Microsoft.MicrosoftEdge".to_string(),
                package_family_name: "Microsoft.MicrosoftEdge_8wekyb3d8bbwe".to_string(),
                source: AppxSource::UserRepository,
                display_name: Some("Microsoft Edge".to_string()),
                install_location: Some(
                    r"C:\Program Files\WindowsApps\Microsoft.MicrosoftEdge_1.0".to_string(),
                ),
            },
            AppxPackageEntry {
                package_full_name:
                    "OpenAI.CodexPrimaryRuntime.v26-1130-87-0_1.0_x64__2p2nqsd0c76g0".to_string(),
                package_name: "OpenAI.CodexPrimaryRuntime.v26-1130-87-0".to_string(),
                package_family_name: "OpenAI.CodexPrimaryRuntime.v26-1130-87-0_2p2nqsd0c76g0"
                    .to_string(),
                source: AppxSource::UserRepository,
                display_name: Some("Codex Primary Runtime".to_string()),
                install_location: Some(
                    r"C:\Program Files\WindowsApps\OpenAI.CodexPrimaryRuntime.v26-1130-87-0"
                        .to_string(),
                ),
            },
            AppxPackageEntry {
                package_full_name:
                    "OpenAI.CodexPrimaryRuntime.v26-1201-99-0_1.0_x64__2p2nqsd0c76g0".to_string(),
                package_name: "OpenAI.CodexPrimaryRuntime.v26-1201-99-0".to_string(),
                package_family_name: "OpenAI.CodexPrimaryRuntime.v26-1201-99-0_2p2nqsd0c76g0"
                    .to_string(),
                source: AppxSource::UserRepository,
                display_name: Some("Codex Primary Runtime".to_string()),
                install_location: Some(
                    r"C:\Program Files\WindowsApps\OpenAI.CodexPrimaryRuntime.v26-1201-99-0"
                        .to_string(),
                ),
            },
        ],
    );

    let overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(r"C:\Users\Alice")),
        env_context: Some(make_env(r"C:\Users\Alice")),
        software_inventory: Some(inv),
        ..CliRuntimeOverrides::default()
    };

    let res = run_with_args(
        [
            "software",
            "C:",
            "--walk-dir",
            &vol_root.to_string_lossy(),
            "--data-dir",
            &data_dir.to_string_lossy(),
            "--rules-dir",
            &rules_dir_path().to_string_lossy(),
            "--include",
            "paths",
            "--json",
        ],
        &overrides,
    );
    assert_eq!(res.exit_code, exit_codes::SUCCESS, "stderr={}", res.stderr);
    let rep: SoftwareReportDto = serde_json::from_str(&res.stdout).unwrap();

    // A. JetBrains MUST carve `Toolbox\cache\download` (3 MiB) into `rule_safe_cache_bytes`
    //    and leave only ~1 MiB in `other_attributed_bytes` without double-counting!
    let jb = rep
        .items
        .iter()
        .find(|i| i.display_name.contains("JetBrains"))
        .expect("JetBrains group expected");
    assert!(
        jb.rule_safe_cache_bytes >= 3 * 1024 * 1024,
        "JetBrains cache MUST be carved into rule_safe_cache_bytes, got: {jb:?}"
    );
    assert!(
        jb.other_attributed_bytes >= 1024 * 1024 && jb.other_attributed_bytes < 2 * 1024 * 1024,
        "JetBrains other_attributed_bytes MUST exclude carved cache, got: {jb:?}"
    );
    assert_eq!(
        jb.total_bytes,
        jb.install_body_bytes
            + jb.rule_safe_cache_bytes
            + jb.rule_command_bytes
            + jb.rule_migrate_bytes
            + jb.other_attributed_bytes
    );

    // B. Microsoft Edge Win32 + Appx MUST be merged into a single `win32+appx` row.
    let edges: Vec<_> = rep
        .items
        .iter()
        .filter(|i| i.display_name.contains("Microsoft Edge"))
        .collect();
    assert_eq!(
        edges.len(),
        1,
        "Win32 + Appx Edge MUST merge into 1 row: {edges:?}"
    );
    assert_eq!(edges[0].install_kind, "win32+appx");
    assert!(edges[0].install_body_bytes >= 3 * 1024 * 1024);

    // C. Two Codex Primary Runtime Appx versions MUST be disambiguated with distinct names!
    let codex_rows: Vec<_> = rep
        .items
        .iter()
        .filter(|i| i.display_name.starts_with("Codex Primary Runtime"))
        .collect();
    assert_eq!(codex_rows.len(), 2);
    assert_ne!(codex_rows[0].display_name, codex_rows[1].display_name);
    assert!(
        codex_rows
            .iter()
            .any(|r| r.display_name.contains("v26-1130-87-0"))
            && codex_rows
                .iter()
                .any(|r| r.display_name.contains("v26-1201-99-0")),
        "multi-version Appx rows MUST show version/package qualifier: {:?}",
        codex_rows
            .iter()
            .map(|r| &r.display_name)
            .collect::<Vec<_>>()
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn agent_plan_target_file_older_than_and_two_stage_quarantine_purge() {
    let root = temp_sandbox("plan_older_purge");
    let data_dir = root.join("data");
    let q_root = root.join("quarantine_cross");
    let plan_file = root.join("batch_plan.json");
    let target_list_file = root.join("targets.txt");
    let sessions_root = root.join("sessions");
    let old_dir = sessions_root.join("sess_old");
    let new_dir = sessions_root.join("sess_new");
    let extra_old_file = root.join("extra_old.log");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&q_root).unwrap();
    fs::create_dir_all(&old_dir).unwrap();
    fs::create_dir_all(&new_dir).unwrap();

    fs::write(old_dir.join("a.bin"), vec![1u8; 32 * 1024]).unwrap();
    fs::write(new_dir.join("b.bin"), vec![2u8; 32 * 1024]).unwrap();
    fs::write(&extra_old_file, vec![3u8; 16 * 1024]).unwrap();

    let now_sys = SystemTime::now();
    let old_time = now_sys - std::time::Duration::from_secs(30 * 86_400);
    for p in [old_dir.join("a.bin"), extra_old_file.clone()] {
        let f = fs::OpenOptions::new().write(true).open(&p).unwrap();
        f.set_modified(old_time).unwrap();
    }

    fs::write(
        &target_list_file,
        format!(
            "# comment line\n\n{}\n{}\n",
            sessions_root.display(),
            extra_old_file.display()
        ),
    )
    .unwrap();

    let src_drive = root
        .to_string_lossy()
        .chars()
        .take(2)
        .collect::<String>()
        .to_ascii_uppercase();
    let other_drive = if src_drive == "C:" { "D:" } else { "C:" }.to_string();
    let now_ms = now_sys.duration_since(UNIX_EPOCH).unwrap().as_millis() as i64;

    let overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(r"C:\Users\Alice")),
        env_context: Some(make_env(r"C:\Users\Alice")),
        lock_inspector: Some(Arc::new(MockLockInspector::default())),
        volume_probe: Some(Arc::new(MockVolumeProbe::new(vec![
            VolumeCandidate {
                drive: src_drive.clone(),
                available_bytes: 20 * 1024 * 1024 * 1024,
                is_fixed: true,
                quarantine_root_override: None,
            },
            VolumeCandidate {
                drive: other_drive.clone(),
                available_bytes: 50 * 1024 * 1024 * 1024,
                is_fixed: true,
                quarantine_root_override: Some(q_root.clone()),
            },
        ]))),
        quarantine_cross_drive_root_override: Some(q_root.clone()),
        now_ms: Some(now_ms),
        ..CliRuntimeOverrides::default()
    };

    let data_arg = data_dir.to_string_lossy().to_string();
    let plan_arg = plan_file.to_string_lossy().to_string();
    let tf_arg = target_list_file.to_string_lossy().to_string();

    // 1. `plan --target-file ... --older-than 15d`: expands `sessions` -> `sess_old` only + `extra_old.log`
    let plan_res = run_with_args(
        [
            "plan",
            "--action",
            "quarantine",
            "--target-file",
            &tf_arg,
            "--older-than",
            "15d",
            "--output",
            &plan_arg,
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        plan_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        plan_res.stderr
    );
    let plan: CliActionPlan = serde_json::from_str(&plan_res.stdout).unwrap();
    assert!(plan.executable);
    assert_eq!(plan.allowed_count, 2, "plan items: {:?}", plan.items);
    assert!(plan
        .items
        .iter()
        .any(|i| i.target_path.ends_with("sess_old")));
    assert!(plan
        .items
        .iter()
        .any(|i| i.target_path.ends_with("extra_old.log")));
    assert!(!plan
        .items
        .iter()
        .any(|i| i.target_path.ends_with("sess_new")));

    // 2. Execute the plan to populate QuarantineStore.
    let apply_res = run_with_args(
        [
            "apply",
            "--plan-file",
            &plan_arg,
            "--confirm-plan-hash",
            &plan.plan_hash,
            "--execute",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        apply_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        apply_res.stderr
    );
    assert!(!old_dir.exists());
    assert!(!extra_old_file.exists());
    assert!(new_dir.exists(), "fresh directory MUST NOT be touched");

    // 3. `quarantine purge --all-active` (default dry-run) returns deterministic `purge_hash` without deleting.
    let purge_dry = run_with_args(
        [
            "quarantine",
            "purge",
            "--all-active",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        purge_dry.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        purge_dry.stderr
    );
    let dry_dto: QuarantinePurgeReportDto = serde_json::from_str(&purge_dry.stdout).unwrap();
    assert!(dry_dto.dry_run);
    assert_eq!(dry_dto.selected_count, 2);
    assert_eq!(dry_dto.purge_hash.len(), 64);
    assert!(dry_dto.quarantine_volume_freed_bytes >= 48 * 1024);

    // 4. `quarantine purge --execute` without hash or with wrong hash MUST fail with exit code 3.
    let purge_no_hash = run_with_args(
        [
            "quarantine",
            "purge",
            "--all-active",
            "--execute",
            "--data-dir",
            &data_arg,
        ],
        &overrides,
    );
    assert_eq!(purge_no_hash.exit_code, exit_codes::POLICY_OR_GUARD_DENIED);

    let purge_bad_hash = run_with_args(
        [
            "quarantine",
            "purge",
            "--all-active",
            "--confirm-purge-hash",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--execute",
            "--data-dir",
            &data_arg,
        ],
        &overrides,
    );
    assert_eq!(purge_bad_hash.exit_code, exit_codes::POLICY_OR_GUARD_DENIED);

    // 5. `quarantine purge --execute` with matching `--confirm-purge-hash` purges cleanly!
    let purge_exec = run_with_args(
        [
            "quarantine",
            "purge",
            "--all-active",
            "--confirm-purge-hash",
            &dry_dto.purge_hash,
            "--execute",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        purge_exec.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        purge_exec.stderr
    );
    let exec_dto: QuarantinePurgeReportDto = serde_json::from_str(&purge_exec.stdout).unwrap();
    assert!(!exec_dto.dry_run);
    assert_eq!(exec_dto.purged_count, 2);
    assert_eq!(exec_dto.failed_count, 0);
    assert!(exec_dto.quarantine_volume_freed_bytes >= 48 * 1024);

    // Active quarantine list should now be empty.
    let q_list_after = run_with_args(
        [
            "quarantine",
            "list",
            "--status",
            "active",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    let q_list_dto: QuarantineListReportDto = serde_json::from_str(&q_list_after.stdout).unwrap();
    assert_eq!(q_list_dto.items.len(), 0);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn preflight_excludes_db_shards_and_quarantine_and_quarantine_gc_reclaims_orphans() {
    use diskpulse_cli::agent_plan::QuarantineGcReportDto;

    let root = temp_sandbox("db_shards_and_quarantine_gc");
    let data_dir = root.join("data");
    let vol_d = root.join("vol_d");
    let q_root = vol_d.join(".DiskPulseQuarantine");

    // 1. PostgreSQL database directory with 4 identical-size 1.5 MiB relation segments + 4 WAL segments
    let pg_root = vol_d.join(r"AppDatas\postgresqlDB");
    let pg_base = pg_root.join(r"base\28074");
    let pg_wal = pg_root.join("pg_wal");
    fs::create_dir_all(&pg_base).unwrap();
    fs::create_dir_all(&pg_wal).unwrap();
    fs::write(pg_root.join("PG_VERSION"), b"18\n").unwrap();
    for i in 1..=4 {
        fs::write(pg_base.join(format!("28074.{i}")), vec![i as u8; 1_500_000]).unwrap();
        fs::write(
            pg_wal.join(format!("00000001000000000000000{i}")),
            vec![(i + 10) as u8; 1_200_000],
        )
        .unwrap();
    }

    // 2. Unmarked directory with 4 equal-sized extensionless shard files (tests size_only shard filter)
    let raw_shards = vol_d.join("CustomStore");
    fs::create_dir_all(&raw_shards).unwrap();
    for i in 1..=4 {
        fs::write(
            raw_shards.join(format!("0000{i}")),
            vec![(i + 20) as u8; 1_300_000],
        )
        .unwrap();
    }

    // 3. Genuine duplicate user archives (MUST still be reported!)
    let dl = vol_d.join("Downloads");
    fs::create_dir_all(&dl).unwrap();
    fs::write(dl.join("backup_a.zip"), vec![0xAAu8; 1_400_000]).unwrap();
    fs::write(dl.join("backup_b.zip"), vec![0xAAu8; 1_400_000]).unwrap();

    // 4. Orphan quarantine directory containing Chromium cache markers (MUST NOT show up in preflight!)
    let orphan_q = q_root.join("qrn-1798000618418-30588-2");
    let edge_prof = orphan_q.join("bili-pub-edge-profile");
    fs::create_dir_all(edge_prof.join(r"Cache\Cache_Data")).unwrap();
    fs::create_dir_all(edge_prof.join("GPUCache")).unwrap();
    fs::create_dir_all(edge_prof.join("Code Cache")).unwrap();
    fs::write(
        edge_prof.join(r"Cache\Cache_Data\data_0"),
        vec![0x33u8; 64 * 1024],
    )
    .unwrap();
    fs::write(edge_prof.join(r"GPUCache\index"), vec![0x34u8; 32 * 1024]).unwrap();
    fs::write(edge_prof.join(r"Code Cache\js"), vec![0x35u8; 32 * 1024]).unwrap();

    // 5. Two separate AI `.venv` projects with repeated heavy PyTorch/CUDA DLLs (>100 MiB? No,
    //    keep disk test fast and test `preflight` exclusion + `quarantine list`/`gc` cleanly!)
    fs::create_dir_all(&data_dir).unwrap();

    let overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(r"C:\Users\Alice")),
        env_context: Some(make_env(r"C:\Users\Alice")),
        quarantine_cross_drive_root_override: Some(q_root.clone()),
        now_ms: Some(1_766_000_000_000),
        ..CliRuntimeOverrides::default()
    };
    let data_arg = data_dir.to_string_lossy().to_string();
    let walk_arg = vol_d.to_string_lossy().to_string();
    let rules_arg = rules_dir_path().to_string_lossy().to_string();

    // A. `preflight --profile all` excludes PostgreSQL shards, unmarked fixed-size shards, AND
    //    quarantine-internal Chromium caches, while keeping genuine duplicate `.zip` files!
    let pf_res = run_with_args(
        [
            "preflight",
            "D:",
            "--profile",
            "all",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        pf_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        pf_res.stderr
    );
    let pf: PreflightReport = serde_json::from_str(&pf_res.stdout).unwrap();
    assert_eq!(
        pf.duplicate_groups.len(),
        1,
        "only the genuine backup_a/b.zip group should remain, got: {:?}",
        pf.duplicate_groups
    );
    assert!(pf.duplicate_groups[0]
        .members
        .iter()
        .all(|m| m.path.ends_with(".zip")));
    assert!(
        !pf.safe_cache_items
            .iter()
            .any(|i| i.path.to_ascii_lowercase().contains(".diskpulsequarantine")),
        "preflight MUST NOT scan inside .DiskPulseQuarantine: {:?}",
        pf.safe_cache_items
    );

    // B. `quarantine list` surfaces `qrn-1798000618418-30588-2` in `orphaned_quarantine_dirs`.
    let qlist_res = run_with_args(
        [
            "quarantine",
            "list",
            "--status",
            "active",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        qlist_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        qlist_res.stderr
    );
    let qlist: QuarantineListReportDto = serde_json::from_str(&qlist_res.stdout).unwrap();
    assert_eq!(qlist.items.len(), 0);
    assert_eq!(qlist.orphaned_dir_count, 1);
    assert_eq!(
        qlist.orphaned_quarantine_dirs[0].dir_name,
        "qrn-1798000618418-30588-2"
    );
    assert_eq!(
        qlist.orphaned_quarantine_dirs[0].ledger_status,
        "missing_from_ledger"
    );
    assert!(qlist.orphaned_total_bytes >= 100 * 1024);

    // C. `quarantine gc --all` (dry-run) computes `gc_hash`, rejects bad hash, then executes cleanly.
    let gc_dry = run_with_args(
        [
            "quarantine",
            "gc",
            "--all",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        gc_dry.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        gc_dry.stderr
    );
    let gc_dry_dto: QuarantineGcReportDto = serde_json::from_str(&gc_dry.stdout).unwrap();
    assert!(gc_dry_dto.dry_run);
    assert_eq!(gc_dry_dto.selected_count, 1);
    assert_eq!(gc_dry_dto.gc_hash.len(), 64);
    assert!(orphan_q.exists(), "dry-run must not delete orphan dir");

    let gc_bad = run_with_args(
        [
            "quarantine",
            "gc",
            "--all",
            "--confirm-gc-hash",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--execute",
            "--data-dir",
            &data_arg,
        ],
        &overrides,
    );
    assert_eq!(gc_bad.exit_code, exit_codes::POLICY_OR_GUARD_DENIED);
    assert!(orphan_q.exists());

    let gc_exec = run_with_args(
        [
            "quarantine",
            "gc",
            "--all",
            "--confirm-gc-hash",
            &gc_dry_dto.gc_hash,
            "--execute",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        gc_exec.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        gc_exec.stderr
    );
    let gc_exec_dto: QuarantineGcReportDto = serde_json::from_str(&gc_exec.stdout).unwrap();
    assert!(!gc_exec_dto.dry_run);
    assert_eq!(gc_exec_dto.removed_count, 1);
    assert_eq!(gc_exec_dto.failed_count, 0);
    assert!(
        !orphan_q.exists(),
        "orphan dir must be removed after confirmed gc"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn software_scoop_external_pointers_dedup_and_inspect_activity_anchors() {
    use diskpulse_cli::activity_probe::{
        HostActivitySnapshot, RunningProcessSnapshot, WindowsServiceSnapshot,
    };

    let root = temp_sandbox("scoop_external_activity");
    let data_dir = root.join("data");
    let vol_d = root.join("vol_d");

    // Scoop layout: `vscode` (with persist), `7zip` (helper dep), `broken_uv` (no current -> failed),
    // and `persist\bbdown` (no apps\bbdown -> orphan persist).
    fs::create_dir_all(vol_d.join(r"Scoop\apps\vscode\current")).unwrap();
    fs::write(
        vol_d.join(r"Scoop\apps\vscode\current\manifest.json"),
        r#"{"version":"1.98.0"}"#,
    )
    .unwrap();
    fs::write(
        vol_d.join(r"Scoop\apps\vscode\current\install.json"),
        r#"{"bucket":"extras"}"#,
    )
    .unwrap();
    fs::write(
        vol_d.join(r"Scoop\apps\vscode\current\Code.exe"),
        vec![0x11u8; 256 * 1024],
    )
    .unwrap();
    fs::create_dir_all(vol_d.join(r"Scoop\persist\vscode\data\user-data\CachedExtensionVSIXs"))
        .unwrap();
    fs::write(
        vol_d.join(r"Scoop\persist\vscode\data\user-data\CachedExtensionVSIXs\ext.vsix"),
        vec![0x12u8; 128 * 1024],
    )
    .unwrap();
    fs::create_dir_all(vol_d.join(r"Scoop\apps\7zip\current")).unwrap();
    fs::write(
        vol_d.join(r"Scoop\apps\7zip\current\7z.exe"),
        vec![0x13u8; 64 * 1024],
    )
    .unwrap();
    fs::create_dir_all(vol_d.join(r"Scoop\apps\broken_uv\0.5.0")).unwrap();
    fs::write(
        vol_d.join(r"Scoop\apps\broken_uv\0.5.0\partial.tmp"),
        vec![0x14u8; 32 * 1024],
    )
    .unwrap();
    fs::create_dir_all(vol_d.join(r"Scoop\persist\bbdown")).unwrap();
    fs::write(
        vol_d.join(r"Scoop\persist\bbdown\cookie.dat"),
        vec![0x15u8; 48 * 1024],
    )
    .unwrap();

    // Duplicate Win32 install dir (`WorkBuddy` & `WorkBuddy AI 5.12.3`)
    fs::create_dir_all(vol_d.join(r"Custom\WorkBuddy")).unwrap();
    fs::write(
        vol_d.join(r"Custom\WorkBuddy\app.bin"),
        vec![0x21u8; 512 * 1024],
    )
    .unwrap();

    // PostgreSQL install body + external data dir referenced by Windows Service `-D`
    fs::create_dir_all(vol_d.join(r"Apps\PostgreSQL\18\bin")).unwrap();
    fs::write(
        vol_d.join(r"Apps\PostgreSQL\18\bin\pg_ctl.exe"),
        vec![0x31u8; 100 * 1024],
    )
    .unwrap();
    fs::create_dir_all(vol_d.join(r"AppDatas\postgresqlDB")).unwrap();
    fs::write(
        vol_d.join(r"AppDatas\postgresqlDB\main.dat"),
        vec![0x32u8; 2 * 1024 * 1024],
    )
    .unwrap();

    // Ollama install body + external `OLLAMA_MODELS`
    fs::create_dir_all(vol_d.join(r"Apps\Ollama")).unwrap();
    fs::write(
        vol_d.join(r"Apps\Ollama\ollama.exe"),
        vec![0x41u8; 100 * 1024],
    )
    .unwrap();
    fs::create_dir_all(vol_d.join(r"AIModels\Ollama\blobs")).unwrap();
    fs::write(
        vol_d.join(r"AIModels\Ollama\blobs\sha256-test"),
        vec![0x42u8; 1_500_000],
    )
    .unwrap();
    fs::create_dir_all(&data_dir).unwrap();

    let inv = InstalledSoftwareInventory::from_entries(
        vec![
            UninstallEntry {
                registry_key: "WorkBuddy".to_string(),
                source: UninstallSource::Hkcu,
                display_name: Some("WorkBuddy".to_string()),
                publisher: Some("Tencent".to_string()),
                install_location: Some(r"D:\Custom\WorkBuddy".to_string()),
                uninstall_string: None,
                display_icon: None,
                is_system_component: false,
            },
            UninstallEntry {
                registry_key: "{GUID-WORKBUDDY-5123}".to_string(),
                source: UninstallSource::Hklm64,
                display_name: Some("WorkBuddy AI 5.12.3".to_string()),
                publisher: Some("Tencent".to_string()),
                install_location: Some(r"D:\Custom\WorkBuddy".to_string()),
                uninstall_string: None,
                display_icon: None,
                is_system_component: false,
            },
            UninstallEntry {
                registry_key: "PostgreSQL 18".to_string(),
                source: UninstallSource::Hklm64,
                display_name: Some("PostgreSQL 18".to_string()),
                publisher: Some("PostgreSQL Global Development Group".to_string()),
                install_location: Some(r"D:\Apps\PostgreSQL\18".to_string()),
                uninstall_string: None,
                display_icon: None,
                is_system_component: false,
            },
            UninstallEntry {
                registry_key: "Ollama".to_string(),
                source: UninstallSource::Hkcu,
                display_name: Some("Ollama".to_string()),
                publisher: Some("Ollama".to_string()),
                install_location: Some(r"D:\Apps\Ollama".to_string()),
                uninstall_string: None,
                display_icon: None,
                is_system_component: false,
            },
        ],
        Vec::new(),
    );

    let mut env_vars = std::collections::BTreeMap::new();
    env_vars.insert(
        "OLLAMA_MODELS".to_string(),
        r"D:\AIModels\Ollama".to_string(),
    );
    env_vars.insert(
        "OPENAI_API_KEY".to_string(),
        r"D:\AIModels\Ollama".to_string(),
    ); // secret name MUST be filtered!
    env_vars.insert(
        "PATH".to_string(),
        r"C:\Windows\System32;D:\Apps\PostgreSQL\18\bin".to_string(),
    );

    let host_snap = HostActivitySnapshot {
        processes: vec![RunningProcessSnapshot {
            pid: 4242,
            name: "Code.exe".to_string(),
            executable_path: r"D:\Scoop\apps\vscode\current\Code.exe".to_string(),
        }],
        services: vec![WindowsServiceSnapshot {
            service_name: "postgresql-x64-18".to_string(),
            display_name: Some("PostgreSQL 18 Server".to_string()),
            start_type: "auto".to_string(),
            image_path: r#""D:\Apps\PostgreSQL\18\bin\pg_ctl.exe" runservice -N "postgresql-x64-18" -D "D:\AppDatas\postgresqlDB""#.to_string(),
            executable_path: Some(r"D:\Apps\PostgreSQL\18\bin\pg_ctl.exe".to_string()),
            referenced_paths: vec![(r"D:\AppDatas\postgresqlDB".to_string(), "-D".to_string())],
        }],
        env_vars,
    };

    let overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(r"C:\Users\Alice")),
        env_context: Some(
            make_env(r"C:\Users\Alice")
                .with_var("SCOOP", r"D:\Scoop")
                .with_var("OLLAMA_MODELS", r"D:\AIModels\Ollama"),
        ),
        software_inventory: Some(inv),
        host_activity_snapshot: Some(host_snap),
        now_ms: Some(1_766_000_000_000),
        ..CliRuntimeOverrides::default()
    };
    let data_arg = data_dir.to_string_lossy().to_string();
    let walk_arg = vol_d.to_string_lossy().to_string();
    let rules_arg = rules_dir_path().to_string_lossy().to_string();

    // 1. `software D: --include paths,activity --json`
    let sw_res = run_with_args(
        [
            "software",
            "D:",
            "--include",
            "paths,activity",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        sw_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        sw_res.stderr
    );
    let sw: SoftwareReportDto = serde_json::from_str(&sw_res.stdout).unwrap();

    // Scoop diagnostics present with orphan persist (`bbdown`), failed install (`broken_uv`), helper dep (`7zip`)
    let sd = sw
        .scoop_diagnostics
        .as_ref()
        .expect("scoop_diagnostics must be populated");
    assert_eq!(sd.installed_apps_count, 2);
    assert!(sd
        .orphan_persist_dirs
        .iter()
        .any(|o| o.app_name == "bbdown"));
    assert!(sd.failed_installs.iter().any(|f| f.app_name == "broken_uv"));
    assert!(sd.helper_deps.iter().any(|h| h == "7zip"));

    // Scoop `vscode` discovered with install body + carved safe cache (`CachedExtensionVSIXs`)
    let vscode_sw = sw
        .items
        .iter()
        .find(|i| i.software_id == "scoop:vscode")
        .expect("scoop:vscode must appear in software report");
    assert!(vscode_sw.install_body_bytes >= 256 * 1024);
    assert!(vscode_sw.rule_safe_cache_bytes >= 128 * 1024);
    assert!(vscode_sw
        .activity_anchors
        .as_ref()
        .is_some_and(|a| a.running_processes.iter().any(|p| p.pid == 4242)));

    // WorkBuddy deduplicated to exactly 1 row (no double counting)
    let wb_rows: Vec<_> = sw
        .items
        .iter()
        .filter(|i| i.display_name.to_ascii_lowercase().contains("workbuddy"))
        .collect();
    assert_eq!(
        wb_rows.len(),
        1,
        "WorkBuddy must not double count: {wb_rows:?}"
    );

    // PostgreSQL 18 pulls in external `-D D:\AppDatas\postgresqlDB`
    let pg_sw = sw
        .items
        .iter()
        .find(|i| i.display_name.contains("PostgreSQL"))
        .expect("PostgreSQL 18 present");
    assert!(
        pg_sw.total_bytes >= 2 * 1024 * 1024,
        "PostgreSQL must include external data dir: {pg_sw:?}"
    );
    assert!(pg_sw
        .paths
        .iter()
        .any(|p| p.path.eq_ignore_ascii_case(r"D:\AppDatas\postgresqlDB")));

    // Ollama pulls in external `OLLAMA_MODELS`
    let ol_sw = sw
        .items
        .iter()
        .find(|i| i.display_name.contains("Ollama"))
        .expect("Ollama present");
    assert!(
        ol_sw.total_bytes >= 1_500_000,
        "Ollama must include external OLLAMA_MODELS dir: {ol_sw:?}"
    );

    // 2. `inspect --include activity` surfaces running_processes, bound_services, and env_refs
    //    (and NEVER surfaces sensitive env var names like OPENAI_API_KEY!)
    let insp_res = run_with_args(
        [
            "inspect",
            "--path",
            r"D:\AppDatas\postgresqlDB",
            "--path",
            r"D:\AIModels\Ollama",
            "--path",
            r"D:\Scoop\apps\vscode",
            "--include",
            "activity",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        insp_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        insp_res.stderr
    );
    assert!(
        !insp_res.stdout.contains("OPENAI_API_KEY"),
        "sensitive env var names must never appear in inspect activity output"
    );
    let insp: InspectReportDto = serde_json::from_str(&insp_res.stdout).unwrap();
    assert_eq!(insp.found_count, 3);

    let pg_anchors = insp.items[0]
        .evidence
        .as_ref()
        .unwrap()
        .activity_anchors
        .as_ref()
        .unwrap();
    assert!(pg_anchors.has_active_anchors);
    assert!(pg_anchors
        .bound_services
        .iter()
        .any(|s| s.service_name == "postgresql-x64-18" && s.matched_via == "data_dir_arg"));

    let ol_anchors = insp.items[1]
        .evidence
        .as_ref()
        .unwrap()
        .activity_anchors
        .as_ref()
        .unwrap();
    assert!(ol_anchors.has_active_anchors);
    assert!(ol_anchors
        .env_refs
        .iter()
        .any(|e| e.var_name == "OLLAMA_MODELS" && e.match_kind == "exact"));

    let vs_anchors = insp.items[2]
        .evidence
        .as_ref()
        .unwrap()
        .activity_anchors
        .as_ref()
        .unwrap();
    assert!(vs_anchors.has_active_anchors);
    assert!(vs_anchors
        .running_processes
        .iter()
        .any(|p| p.pid == 4242 && p.name == "Code.exe"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn review_fixes_cover_local_quarantine_gc_audit_locks_software_keywords_dedup_dehydrate_markdown_and_tree(
) {
    use core_actions::{AutopilotFileLock, USER_LOCAL_SAME_DRIVE_QUARANTINE_SUBDIR};
    use diskpulse_cli::activity_probe::HostActivitySnapshot;
    use diskpulse_cli::agent_plan::QuarantineGcReportDto;
    use std::time::{Duration, SystemTime};

    let root = temp_sandbox("review_fixes_all");
    let data_dir = root.join("data");
    let data_arg = data_dir.to_string_lossy().into_owned();
    let rules_arg = rules_dir_path().to_string_lossy().into_owned();

    let fake_local = root.join("FakeLocalAppData");
    let user_q_root = fake_local.join(USER_LOCAL_SAME_DRIVE_QUARANTINE_SUBDIR);
    let orphan_dir = user_q_root.join("qrn-userlocal-orphan-01");
    fs::create_dir_all(&orphan_dir).unwrap();
    fs::write(orphan_dir.join("stale.bin"), vec![7u8; 64 * 1024]).unwrap();

    let mut user_ctx = make_user_context(&root.to_string_lossy());
    user_ctx.local_app_data = fake_local.to_string_lossy().into_owned();
    let make_base_overrides = || CliRuntimeOverrides {
        user_context: Some(user_ctx.clone()),
        env_context: Some(make_env(&root.to_string_lossy())),
        volume_probe: Some(Arc::new(MockVolumeProbe::new(Vec::new()))),
        ..CliRuntimeOverrides::default()
    };

    // ------------------------------------------------------------------------
    // 1. P1-1 & P0-2: Real `%LOCALAPPDATA%\DiskPulse\.DiskPulseQuarantine` orphan discovery
    //    (WITHOUT `quarantine_cross_drive_root_override`), lock-blocked GC, busy autopilot.lock,
    //    and immutable AuditLogStore recording on execute.
    // ------------------------------------------------------------------------
    let qlist_res = run_with_args(
        ["quarantine", "list", "--data-dir", &data_arg, "--json"],
        &make_base_overrides(),
    );
    assert_eq!(
        qlist_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        qlist_res.stderr
    );
    let qlist: QuarantineListReportDto = serde_json::from_str(&qlist_res.stdout).unwrap();
    assert!(
        qlist
            .orphaned_quarantine_dirs
            .iter()
            .any(|o| o.dir_name == "qrn-userlocal-orphan-01"),
        "real USER_LOCAL_SAME_DRIVE_QUARANTINE_SUBDIR orphan must be discovered: {:?}",
        qlist.orphaned_quarantine_dirs
    );

    // Dry-run GC to get `gc_hash`.
    let gc_dry_res = run_with_args(
        [
            "quarantine",
            "gc",
            "--name",
            "qrn-userlocal-orphan-01",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &make_base_overrides(),
    );
    assert_eq!(
        gc_dry_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        gc_dry_res.stderr
    );
    let gc_dry: QuarantineGcReportDto = serde_json::from_str(&gc_dry_res.stdout).unwrap();
    assert_eq!(gc_dry.selected_count, 1);

    // Executing GC while `autopilot.lock` is held MUST fail BEFORE reading/deleting.
    {
        let data_res = DataDirResolution {
            root: data_dir.clone(),
            mode: DataDirMode::Portable,
            portable_candidate: data_dir.clone(),
            fallback_reason: None,
        };
        let _held_lock = AutopilotFileLock::try_acquire_in_data_dir(&data_res).unwrap();
        let gc_busy_res = run_with_args(
            [
                "quarantine",
                "gc",
                "--name",
                "qrn-userlocal-orphan-01",
                "--confirm-gc-hash",
                &gc_dry.gc_hash,
                "--execute",
                "--data-dir",
                &data_arg,
                "--json",
            ],
            &make_base_overrides(),
        );
        assert_eq!(gc_busy_res.exit_code, exit_codes::LOCK_BUSY_OR_UNAVAILABLE);
        assert!(orphan_dir.exists(), "orphan must survive when lock is busy");
    }

    // Executing GC while target is locked by a process MUST refuse deletion and write LockCheckBlocked audit.
    let mut locked_overrides = make_base_overrides();
    locked_overrides.lock_inspector = Some(Arc::new(MockLockInspector::locked_with(vec![
        LockingProcess {
            pid: 9999,
            process_start_time_100ns: 123456,
            app_name: "holder.exe".to_string(),
            executable_path: Some(r"C:\Tools\holder.exe".to_string()),
            service_short_name: None,
            app_type: LockingAppType::MainWindow,
            session_id: 1,
            restartable: true,
        },
    ])));
    let gc_locked_res = run_with_args(
        [
            "quarantine",
            "gc",
            "--name",
            "qrn-userlocal-orphan-01",
            "--confirm-gc-hash",
            &gc_dry.gc_hash,
            "--execute",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &locked_overrides,
    );
    assert_eq!(gc_locked_res.exit_code, exit_codes::POLICY_OR_GUARD_DENIED);
    assert!(orphan_dir.exists(), "locked orphan must not be deleted");

    // Unlocked GC execute removes the orphan and records an immutable QuarantinePurge audit entry.
    let mut unlocked_overrides = make_base_overrides();
    unlocked_overrides.lock_inspector = Some(Arc::new(MockLockInspector::unlocked()));
    let gc_exec_res = run_with_args(
        [
            "quarantine",
            "gc",
            "--name",
            "qrn-userlocal-orphan-01",
            "--confirm-gc-hash",
            &gc_dry.gc_hash,
            "--execute",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &unlocked_overrides,
    );
    assert_eq!(
        gc_exec_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        gc_exec_res.stderr
    );
    assert!(!orphan_dir.exists(), "unlocked orphan must be removed");

    let audit_store = AuditLogStore::open(data_dir.join("diskpulse.db")).unwrap();
    let logs = audit_store.list(&AuditLogFilter::default()).unwrap();
    assert!(
        logs.iter()
            .any(|l| l.action_type == AuditActionType::LockCheckBlocked),
        "locked gc attempt must be audited: {logs:?}"
    );
    assert!(
        logs.iter()
            .any(|l| l.action_type == AuditActionType::QuarantinePurge && l.success),
        "successful gc removal must be audited: {logs:?}"
    );

    // ------------------------------------------------------------------------
    // 2. P1-2 & P1-3: `software` external pointer token matching (`Google Chrome` must NOT hijack
    //    `GOPATH` from `Go Programming Language`) AND Scoop/Win32 parent-child merge zero double-count.
    // ------------------------------------------------------------------------
    let sw_walk = root.join("sw_walk");
    fs::create_dir_all(sw_walk.join(r"Apps\GoogleChrome")).unwrap();
    fs::write(
        sw_walk.join(r"Apps\GoogleChrome\chrome.dll"),
        vec![1u8; 4 * 1024 * 1024],
    )
    .unwrap();
    fs::create_dir_all(sw_walk.join(r"Apps\GoSDK")).unwrap();
    fs::write(sw_walk.join(r"Apps\GoSDK\go.exe"), vec![2u8; 512 * 1024]).unwrap();
    fs::create_dir_all(sw_walk.join(r"GoData\pkg\mod")).unwrap();
    fs::write(
        sw_walk.join(r"GoData\pkg\mod\cache.zip"),
        vec![3u8; 2 * 1024 * 1024],
    )
    .unwrap();
    let scoop_app_dir = sw_walk.join(r"Scoop\apps\mytool");
    let scoop_ver_dir = scoop_app_dir.join("1.95.0");
    fs::create_dir_all(&scoop_ver_dir).unwrap();
    fs::write(
        scoop_ver_dir.join("manifest.json"),
        r#"{"version":"1.95.0"}"#,
    )
    .unwrap();
    fs::write(scoop_ver_dir.join("mytool.exe"), vec![4u8; 1024 * 1024]).unwrap();
    fs::create_dir_all(scoop_app_dir.join("current")).unwrap();

    let inv = InstalledSoftwareInventory::from_entries(
        vec![
            UninstallEntry {
                source: UninstallSource::Hklm64,
                registry_key: "GoogleChrome".to_string(),
                display_name: Some("Google Chrome".to_string()),
                publisher: Some("Google LLC".to_string()),
                install_location: Some(r"D:\Apps\GoogleChrome".to_string()),
                uninstall_string: None,
                display_icon: None,
                is_system_component: false,
            },
            UninstallEntry {
                source: UninstallSource::Hklm64,
                registry_key: "GoLang".to_string(),
                display_name: Some("Go Programming Language amd64".to_string()),
                publisher: Some("Go Authors".to_string()),
                install_location: Some(r"D:\Apps\GoSDK".to_string()),
                uninstall_string: None,
                display_icon: None,
                is_system_component: false,
            },
            UninstallEntry {
                source: UninstallSource::Hkcu,
                registry_key: "MyToolWin32".to_string(),
                display_name: Some("MyTool".to_string()),
                publisher: Some("Acme".to_string()),
                install_location: Some(r"D:\Scoop\apps\mytool\1.95.0".to_string()),
                uninstall_string: None,
                display_icon: None,
                is_system_component: false,
            },
        ],
        Vec::new(),
    );
    let mut host_act = HostActivitySnapshot::default();
    host_act
        .env_vars
        .insert("GOPATH".to_string(), r"D:\GoData".to_string());

    let mut sw_overrides = make_base_overrides();
    sw_overrides.software_inventory = Some(inv);
    sw_overrides.host_activity_snapshot = Some(host_act);
    let sw_walk_arg = sw_walk.to_string_lossy().into_owned();
    let sw_res = run_with_args(
        [
            "software",
            "D:",
            "--walk-dir",
            &sw_walk_arg,
            "--include",
            "paths",
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &sw_overrides,
    );
    assert_eq!(
        sw_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        sw_res.stderr
    );
    let sw_rep: SoftwareReportDto = serde_json::from_str(&sw_res.stdout).unwrap();

    let chrome = sw_rep
        .items
        .iter()
        .find(|i| i.display_name == "Google Chrome")
        .expect("Google Chrome present");
    assert!(
        !chrome
            .paths
            .iter()
            .any(|p| p.path.eq_ignore_ascii_case(r"D:\GoData")),
        "Google Chrome MUST NEVER hijack GOPATH: {chrome:?}"
    );
    let golang = sw_rep
        .items
        .iter()
        .find(|i| i.display_name.contains("Go Programming Language"))
        .expect("Go Programming Language present");
    assert!(
        golang
            .paths
            .iter()
            .any(|p| p.path.eq_ignore_ascii_case(r"D:\GoData")),
        "Go Programming Language must receive GOPATH: {golang:?}"
    );

    let mytool = sw_rep
        .items
        .iter()
        .find(|i| i.display_name.to_ascii_lowercase().contains("mytool"))
        .expect("MyTool present");
    assert!(
        mytool.install_body_bytes < 1_500_000,
        "Scoop parent + Win32 child merge must NOT double-count 1 MiB body into ~2 MiB: {mytool:?}"
    );

    // ------------------------------------------------------------------------
    // 3. P2-1: `plan --action dehydrate --target <OneDriveDir> --older-than 15d` expands expired
    //    subdirectories into individual files (NOT directories) so dehydrate preflight accepts them.
    // ------------------------------------------------------------------------
    let od_root = root.join("OneDrive");
    let od_sub = od_root.join("Archive2024");
    fs::create_dir_all(&od_sub).unwrap();
    let od_old_file = od_sub.join("deck.pptx");
    fs::write(&od_old_file, vec![9u8; 64 * 1024]).unwrap();
    let old_time = SystemTime::now() - Duration::from_secs(40 * 86_400);
    fs::OpenOptions::new()
        .write(true)
        .open(&od_old_file)
        .unwrap()
        .set_modified(old_time)
        .unwrap();

    let mock_cf =
        Arc::new(MockCloudFilterRuntime::new().add_sync_root(od_root.to_string_lossy(), 77));
    mock_cf.insert_file(&od_old_file, MockCfFileBehavior::hydrated_in_sync(65_536));
    let mut od_overrides = make_base_overrides();
    od_overrides.onedrive_sync_roots = Some(vec![OneDriveSyncRootInfo {
        path: od_root.to_string_lossy().into_owned(),
        canonical_path: od_root.to_string_lossy().to_ascii_lowercase(),
        account_kind: OneDriveAccountKind::Personal,
        label: "OneDrive - Personal".to_string(),
        source: "registry_hkcu".to_string(),
        is_active_cloud_sync_root: true,
        sync_root_file_id: Some(77),
        provider_name: Some("OneDrive".to_string()),
    }]);
    od_overrides.cloud_filter_runtime = Some(mock_cf);
    let od_root_arg = od_root.to_string_lossy().into_owned();
    let plan_dehyd_res = run_with_args(
        [
            "plan",
            "--action",
            "dehydrate",
            "--target",
            &od_root_arg,
            "--older-than",
            "15d",
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &od_overrides,
    );
    assert_eq!(
        plan_dehyd_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={} stdout={}",
        plan_dehyd_res.stderr,
        plan_dehyd_res.stdout
    );
    let dehyd_plan: CliActionPlan = serde_json::from_str(&plan_dehyd_res.stdout).unwrap();
    assert_eq!(dehyd_plan.allowed_count, 1);
    assert!(!dehyd_plan.items[0].is_dir);
    assert!(dehyd_plan.items[0].target_path.ends_with("deck.pptx"));

    // ------------------------------------------------------------------------
    // 4. P2-2: `preflight --format markdown` with `ai_venv_duplication` + warnings must NOT leak
    //    the table-formatted `"  AI .venv   :"` line into the `## 提示` section.
    // ------------------------------------------------------------------------
    let pf_res = run_with_args(
        [
            "preflight",
            "D:",
            "--walk-dir",
            &sw_walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &make_base_overrides(),
    );
    assert_eq!(
        pf_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        pf_res.stderr
    );
    let mut pf_report: PreflightReport = serde_json::from_str(&pf_res.stdout).unwrap();
    pf_report.ai_venv_duplication = Some(diskpulse_cli::output::PreflightAiVenvDuplicationDto {
        env_count: 2,
        total_venv_bytes: 400 * 1024 * 1024,
        total_heavy_ai_libs_bytes: 300 * 1024 * 1024,
        estimated_redundant_ai_libs_bytes: 150 * 1024 * 1024,
        environments: Vec::new(),
        recommendation: "test rec".to_string(),
    });
    if pf_report.warnings.is_empty() {
        pf_report.warnings.push("metadata only warning".to_string());
    }
    let md_out = diskpulse_cli::output::format_preflight_report(
        &pf_report,
        diskpulse_cli::args::OutputFormat::Markdown,
        false,
    )
    .expect("format markdown preflight");
    assert!(md_out.contains("## 🤖 跨项目重复 PyTorch / CUDA 虚拟环境"));
    assert!(
        !md_out.contains("  AI .venv   :"),
        "markdown preflight output must not leak table summary into warnings section:\n{md_out}"
    );

    // ------------------------------------------------------------------------
    // 5. P2-3: `tree` rejects mixed cross-volume `--path` arguments explicitly instead of silently
    //    reporting other-drive paths as `missing_roots`.
    // ------------------------------------------------------------------------
    let cross_tree_res = run_with_args(
        [
            "tree",
            "--path",
            r"C:\Users\Alice",
            "--path",
            r"D:\Projects",
            "--json",
        ],
        &make_base_overrides(),
    );
    assert_eq!(cross_tree_res.exit_code, exit_codes::INVALID_ARGS);
    assert!(
        cross_tree_res.stderr.contains("同卷") || cross_tree_res.stderr.contains("D:"),
        "cross-volume tree must return explicit error: {}",
        cross_tree_res.stderr
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn review_round2_fixes_cover_gc_fail_closed_junction_older_than_collapse_software_merge_cross_drive_large_plan_and_purge_lock(
) {
    use core_actions::AutopilotFileLock;
    use diskpulse_cli::activity_probe::{HostActivitySnapshot, WindowsServiceSnapshot};
    use diskpulse_cli::agent_plan::{CliApplyReport, QuarantineGcReportDto};
    use std::time::Duration;

    let root = temp_sandbox("review_round2_fixes");
    let data_dir = root.join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let data_arg = data_dir.to_string_lossy().into_owned();
    let rules_arg = rules_dir_path().to_string_lossy().into_owned();
    let src_drive = root
        .to_string_lossy()
        .chars()
        .take(2)
        .collect::<String>()
        .to_ascii_uppercase();
    let other_drive = if src_drive == "C:" { "D:" } else { "C:" }.to_string();

    // ------------------------------------------------------------------------
    // 1. P0-1: `discover_orphaned_quarantine_dirs` MUST Fail-Closed when SQLite `store.list()`
    //    returns an error, NEVER treating active quarantine dirs as `missing_from_ledger` orphans.
    // ------------------------------------------------------------------------
    let fail_closed_data = root.join("fail_closed_data");
    let fail_closed_q = root.join("fail_closed_q");
    let fail_closed_src = root.join("fail_closed_src");
    fs::create_dir_all(&fail_closed_data).unwrap();
    fs::create_dir_all(&fail_closed_q).unwrap();
    fs::create_dir_all(&fail_closed_src).unwrap();
    let important_src = fail_closed_src.join("important.dat");
    fs::write(&important_src, vec![0xABu8; 32 * 1024]).unwrap();

    let fc_overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(r"C:\Users\Alice")),
        env_context: Some(make_env(r"C:\Users\Alice")),
        lock_inspector: Some(Arc::new(MockLockInspector::unlocked())),
        volume_probe: Some(Arc::new(MockVolumeProbe::new(vec![
            VolumeCandidate {
                drive: src_drive.clone(),
                available_bytes: 20 * 1024 * 1024 * 1024,
                is_fixed: true,
                quarantine_root_override: None,
            },
            VolumeCandidate {
                drive: other_drive.clone(),
                available_bytes: 50 * 1024 * 1024 * 1024,
                is_fixed: true,
                quarantine_root_override: Some(fail_closed_q.clone()),
            },
        ]))),
        quarantine_cross_drive_root_override: Some(fail_closed_q.clone()),
        now_ms: Some(1_766_000_000_000),
        ..CliRuntimeOverrides::default()
    };
    let fc_data_arg = fail_closed_data.to_string_lossy().into_owned();
    let fc_plan_file = root.join("fc_plan.json");
    let fc_plan_res = run_with_args(
        [
            "plan",
            "--action",
            "quarantine",
            "--target",
            &important_src.to_string_lossy(),
            "--output",
            &fc_plan_file.to_string_lossy(),
            "--data-dir",
            &fc_data_arg,
            "--json",
        ],
        &fc_overrides,
    );
    assert_eq!(
        fc_plan_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        fc_plan_res.stderr
    );
    let fc_plan: CliActionPlan = serde_json::from_str(&fc_plan_res.stdout).unwrap();
    let fc_apply_res = run_with_args(
        [
            "apply",
            "--plan-file",
            &fc_plan_file.to_string_lossy(),
            "--confirm-plan-hash",
            &fc_plan.plan_hash,
            "--execute",
            "--data-dir",
            &fc_data_arg,
            "--json",
        ],
        &fc_overrides,
    );
    assert_eq!(
        fc_apply_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        fc_apply_res.stderr
    );
    let fc_apply: CliApplyReport = serde_json::from_str(&fc_apply_res.stdout).unwrap();
    let fc_qid = fc_apply.outcomes[0]
        .quarantine_item_id
        .clone()
        .expect("quarantine_item_id expected");
    let staged_q_dir = fail_closed_q.join(&fc_qid);
    assert!(
        staged_q_dir.is_dir(),
        "quarantined directory must exist on disk"
    );

    // Corrupt the stored `location_mode` text in-place inside SQLite data pages (past page 1
    // schema header) so SQLite opens cleanly while `QuarantineStore::list()` returns an Err.
    let db_path = fail_closed_data.join("diskpulse.db");
    let mut db_bytes = fs::read(&db_path).unwrap();
    let data_start = 4096.min(db_bytes.len());
    let mut replaced = 0usize;
    for (needle, repl) in [
        (&b"cross_drive"[..], &b"broken_mode"[..]),
        (&b"same_drive"[..], &b"broken_mod"[..]),
    ] {
        let mut scan = data_start;
        while scan + needle.len() <= db_bytes.len() {
            if &db_bytes[scan..scan + needle.len()] == needle {
                db_bytes[scan..scan + needle.len()].copy_from_slice(repl);
                replaced += 1;
                scan += needle.len();
            } else {
                scan += 1;
            }
        }
    }
    assert!(
        replaced >= 1,
        "expected 'cross_drive' or 'same_drive' literal in sqlite data pages (db len={})",
        db_bytes.len()
    );
    fs::write(&db_path, &db_bytes).unwrap();

    let gc_fc_res = run_with_args(
        [
            "quarantine",
            "gc",
            "--all",
            "--data-dir",
            &fc_data_arg,
            "--json",
        ],
        &fc_overrides,
    );
    assert_ne!(
        gc_fc_res.exit_code,
        exit_codes::SUCCESS,
        "quarantine gc MUST fail closed when ledger read fails; stdout={}",
        gc_fc_res.stdout
    );
    assert!(
        staged_q_dir.is_dir(),
        "active quarantine payload must never be harmed"
    );

    let qlist_fc_res = run_with_args(
        ["quarantine", "list", "--data-dir", &fc_data_arg, "--json"],
        &fc_overrides,
    );
    assert_ne!(
        qlist_fc_res.exit_code,
        exit_codes::SUCCESS,
        "quarantine list MUST fail closed when ledger read fails"
    );

    // ------------------------------------------------------------------------
    // 2. P1-4 (Windows): `quarantine gc` removes an orphan directory containing a nested real
    //    NTFS Junction without hitting ERROR_ACCESS_DENIED AND without touching the junction target.
    // ------------------------------------------------------------------------
    #[cfg(windows)]
    {
        let gc_j_data = root.join("gc_j_data");
        let gc_j_qroot = root.join("gc_j_qroot");
        let gc_j_orphan = gc_j_qroot.join("qrn-nested-junction-01");
        let outside_target = root.join("outside_junction_target");
        fs::create_dir_all(&gc_j_data).unwrap();
        fs::create_dir_all(&gc_j_orphan).unwrap();
        fs::create_dir_all(&outside_target).unwrap();
        let protected_file = outside_target.join("must_survive.txt");
        fs::write(&protected_file, b"keep-me-intact").unwrap();
        fs::write(gc_j_orphan.join("normal.tmp"), b"trash").unwrap();

        let nested_link = gc_j_orphan.join("linked_dir");
        let mk = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &nested_link.to_string_lossy(),
                &outside_target.to_string_lossy(),
            ])
            .output()
            .unwrap();
        assert!(
            mk.status.success(),
            "mklink /J failed: {}",
            String::from_utf8_lossy(&mk.stderr)
        );

        let gc_j_overrides = CliRuntimeOverrides {
            user_context: Some(make_user_context(r"C:\Users\Alice")),
            env_context: Some(make_env(r"C:\Users\Alice")),
            lock_inspector: Some(Arc::new(MockLockInspector::unlocked())),
            quarantine_cross_drive_root_override: Some(gc_j_qroot.clone()),
            ..CliRuntimeOverrides::default()
        };
        let gc_j_data_arg = gc_j_data.to_string_lossy().into_owned();
        let dry = run_with_args(
            [
                "quarantine",
                "gc",
                "--name",
                "qrn-nested-junction-01",
                "--data-dir",
                &gc_j_data_arg,
                "--json",
            ],
            &gc_j_overrides,
        );
        assert_eq!(dry.exit_code, exit_codes::SUCCESS, "stderr={}", dry.stderr);
        let dry_dto: QuarantineGcReportDto = serde_json::from_str(&dry.stdout).unwrap();
        let exec = run_with_args(
            [
                "quarantine",
                "gc",
                "--name",
                "qrn-nested-junction-01",
                "--confirm-gc-hash",
                &dry_dto.gc_hash,
                "--execute",
                "--data-dir",
                &gc_j_data_arg,
                "--json",
            ],
            &gc_j_overrides,
        );
        assert_eq!(
            exec.exit_code,
            exit_codes::SUCCESS,
            "quarantine gc must remove nested directory junction cleanly; stderr={} stdout={}",
            exec.stderr,
            exec.stdout
        );
        assert!(
            !gc_j_orphan.exists(),
            "orphan dir with nested junction must be removed"
        );
        assert!(
            protected_file.exists(),
            "junction target outside quarantine MUST NEVER be deleted"
        );
    }

    // ------------------------------------------------------------------------
    // 3. P1-1: `plan --action quarantine --older-than 15d` MUST collapse a fully-expired subdir
    //    containing > MAX_CLI_PLAN_TARGETS (1050) files into 1 directory target without truncating
    //    or shattering it into 1024 individual files.
    // ------------------------------------------------------------------------
    let collapse_root = root.join("older_collapse");
    let huge_old_dir = collapse_root.join("01_huge_old_session");
    let second_old_dir = collapse_root.join("02_second_old_session");
    let fresh_dir = collapse_root.join("03_fresh_session");
    fs::create_dir_all(&huge_old_dir).unwrap();
    fs::create_dir_all(&second_old_dir).unwrap();
    fs::create_dir_all(&fresh_dir).unwrap();

    let now_sys = SystemTime::now();
    let old_time = now_sys - Duration::from_secs(40 * 86_400);
    for idx in 0..1050 {
        let fp = huge_old_dir.join(format!("f_{idx:04}.txt"));
        let f = fs::File::create(&fp).unwrap();
        f.set_modified(old_time).unwrap();
    }
    let second_file = second_old_dir.join("old.txt");
    fs::File::create(&second_file)
        .unwrap()
        .set_modified(old_time)
        .unwrap();
    fs::write(fresh_dir.join("new.txt"), b"fresh").unwrap();

    let now_ms = now_sys.duration_since(UNIX_EPOCH).unwrap().as_millis() as i64;
    let q_cross = root.join("q_cross_collapse");
    fs::create_dir_all(&q_cross).unwrap();
    let plan_overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(r"C:\Users\Alice")),
        env_context: Some(make_env(r"C:\Users\Alice")),
        lock_inspector: Some(Arc::new(MockLockInspector::unlocked())),
        volume_probe: Some(Arc::new(MockVolumeProbe::new(vec![
            VolumeCandidate {
                drive: src_drive.clone(),
                available_bytes: 20 * 1024 * 1024 * 1024,
                is_fixed: true,
                quarantine_root_override: None,
            },
            VolumeCandidate {
                drive: other_drive.clone(),
                available_bytes: 50 * 1024 * 1024 * 1024,
                is_fixed: true,
                quarantine_root_override: Some(q_cross.clone()),
            },
        ]))),
        quarantine_cross_drive_root_override: Some(q_cross.clone()),
        now_ms: Some(now_ms),
        ..CliRuntimeOverrides::default()
    };

    let collapse_res = run_with_args(
        [
            "plan",
            "--action",
            "quarantine",
            "--target",
            &collapse_root.to_string_lossy(),
            "--older-than",
            "15d",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &plan_overrides,
    );
    assert_eq!(
        collapse_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        collapse_res.stderr
    );
    let collapse_plan: CliActionPlan = serde_json::from_str(&collapse_res.stdout).unwrap();
    assert_eq!(
        collapse_plan.items.len(),
        2,
        "1050-file expired subdir must collapse to 1 target alongside 02_second_old_session: {:?}",
        collapse_plan.items.len()
    );
    assert!(collapse_plan
        .items
        .iter()
        .any(|i| i.is_dir && i.target_path.ends_with("01_huge_old_session")));
    assert!(collapse_plan
        .items
        .iter()
        .any(|i| i.is_dir && i.target_path.ends_with("02_second_old_session")));
    assert!(
        !collapse_plan.warnings.iter().any(|w| w.contains("截断")),
        "fully collapsed subdirs must not emit spurious truncation warning: {:?}",
        collapse_plan.warnings
    );

    // ------------------------------------------------------------------------
    // 4. P1-5: Large valid batch plan (> 1 MiB pretty-printed JSON, <= 1024 items) written by
    //    `plan --output` MUST be readable and verifiable by `apply --plan-file --dry-run`.
    // ------------------------------------------------------------------------
    let large_batch_dir = root.join("batch_over_1mib");
    let large_batch_sub = large_batch_dir.join(
        "大批量受控清理计划测试目录_用于验证一千零二十四项计划文件超过一兆字节时仍可正常校验与执行_阶段验收目录_继续扩充汉字路径片段以模拟真实中文多级缓存目录结构",
    );
    fs::create_dir_all(&large_batch_sub).unwrap();
    let mut tf_lines = String::new();
    for idx in 0..1024 {
        let f = large_batch_sub.join(format!(
            "待清理缓存产物条目文件_{idx:04}_包含中文路径与扩展描述信息_额外缓存归档分片标识数据_长路径体积验证后缀名.cache"
        ));
        fs::write(&f, b"x").unwrap();
        tf_lines.push_str(&f.to_string_lossy());
        tf_lines.push('\n');
    }
    let large_tf = root.join("large_targets.txt");
    fs::write(&large_tf, tf_lines).unwrap();
    let large_plan_path = root.join("large_plan.json");

    let large_plan_res = run_with_args(
        [
            "plan",
            "--action",
            "quarantine",
            "--target-file",
            &large_tf.to_string_lossy(),
            "--output",
            &large_plan_path.to_string_lossy(),
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &plan_overrides,
    );
    assert_eq!(
        large_plan_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        large_plan_res.stderr
    );
    let large_plan_bytes = fs::metadata(&large_plan_path).unwrap().len();
    assert!(
        large_plan_bytes > 1024 * 1024,
        "expected pretty-printed 1024-item plan JSON to exceed 1 MiB (got {large_plan_bytes} bytes)"
    );
    let large_plan: CliActionPlan = serde_json::from_str(&large_plan_res.stdout).unwrap();
    let large_apply_dry = run_with_args(
        [
            "apply",
            "--plan-file",
            &large_plan_path.to_string_lossy(),
            "--confirm-plan-hash",
            &large_plan.plan_hash,
            "--dry-run",
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &plan_overrides,
    );
    assert_eq!(
        large_apply_dry.exit_code,
        exit_codes::SUCCESS,
        "apply --dry-run must accept valid >1 MiB plan written by plan: stderr={}",
        large_apply_dry.stderr
    );

    // ------------------------------------------------------------------------
    // 5. P1-2: `software` Win32+Appx merge MUST preserve carved `rule_safe_cache_bytes` & paths
    //    from the merged Appx side (zero byte evaporation!).
    // ------------------------------------------------------------------------
    let merge_vol_c = root.join("merge_vol_c");
    let win32_dir = merge_vol_c.join(r"Program Files\ContosoChat");
    let appx_dir = merge_vol_c.join(r"Program Files\WindowsApps\Contoso.ChatApp_1.0");
    // Place Appx-attributed container under `AppData\Local\Contoso Chat` (Win32 side is marked
    // `is_system_component = true` so `SoftwareAttributionIndex` attributes `AppData\Local\Contoso Chat`
    // exclusively to `appx:contoso.chatapp_8wekyb3d8bbwe`). Pass 2 carves `WebView` (3 MiB Chromium
    // cache) into `rule_safe_cache` and leaves `LocalState` (1 MiB) as `other_attributed` remainder
    // on `appx_acc`, which is then merged into `win32:contosochatwin32`.
    let appx_data = merge_vol_c.join(r"Users\Alice\AppData\Local\Contoso Chat");
    let appx_webview = appx_data.join("WebView");
    let appx_cache = appx_webview.join(r"Cache\Cache_Data");
    let appx_gpu = appx_webview.join("GPUCache");
    let appx_code = appx_webview.join("Code Cache");
    let appx_other = appx_data.join("LocalState");
    for d in [
        &win32_dir,
        &appx_dir,
        &appx_cache,
        &appx_gpu,
        &appx_code,
        &appx_other,
    ] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(win32_dir.join("chat.exe"), vec![1u8; 2 * 1024 * 1024]).unwrap();
    fs::write(appx_dir.join("appx.dll"), vec![2u8; 1024 * 1024]).unwrap();
    fs::write(appx_cache.join("data_0"), vec![3u8; 2 * 1024 * 1024]).unwrap();
    fs::write(appx_gpu.join("index"), vec![4u8; 512 * 1024]).unwrap();
    fs::write(appx_code.join("js"), vec![5u8; 512 * 1024]).unwrap();
    fs::write(appx_other.join("prefs.db"), vec![6u8; 1024 * 1024]).unwrap();

    let merge_inv = InstalledSoftwareInventory::from_entries(
        vec![UninstallEntry {
            registry_key: "ContosoChatWin32".to_string(),
            source: UninstallSource::Hklm64,
            display_name: Some("Contoso Chat".to_string()),
            publisher: Some("Contoso".to_string()),
            install_location: Some(r"C:\Program Files\ContosoChat".to_string()),
            uninstall_string: None,
            display_icon: None,
            is_system_component: true,
        }],
        vec![AppxPackageEntry {
            package_full_name: "Contoso.ChatApp_1.0_x64__8wekyb3d8bbwe".to_string(),
            package_name: "Contoso.ChatApp".to_string(),
            package_family_name: "Contoso.ChatApp_8wekyb3d8bbwe".to_string(),
            source: AppxSource::UserRepository,
            display_name: Some("Contoso Chat".to_string()),
            install_location: Some(r"C:\Program Files\WindowsApps\Contoso.ChatApp_1.0".to_string()),
        }],
    );
    let merge_overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(r"C:\Users\Alice")),
        env_context: Some(make_env(r"C:\Users\Alice")),
        software_inventory: Some(merge_inv),
        host_activity_snapshot: Some(HostActivitySnapshot::default()),
        ..CliRuntimeOverrides::default()
    };
    let merge_sw_res = run_with_args(
        [
            "software",
            "C:",
            "--walk-dir",
            &merge_vol_c.to_string_lossy(),
            "--include",
            "paths",
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &merge_overrides,
    );
    assert_eq!(
        merge_sw_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        merge_sw_res.stderr
    );
    let merge_sw: SoftwareReportDto = serde_json::from_str(&merge_sw_res.stdout).unwrap();
    let contoso = merge_sw
        .items
        .iter()
        .find(|i| i.display_name == "Contoso Chat")
        .expect("merged Contoso Chat entry must exist");
    assert_eq!(contoso.install_kind, "win32+appx");
    assert!(
        contoso.rule_safe_cache_bytes >= 3 * 1024 * 1024,
        "carved Appx Chromium cache (3 MiB) MUST NOT be evicted during Win32+Appx merge: {contoso:?}"
    );
    assert!(
        contoso.total_bytes >= 7 * 1024 * 1024,
        "total bytes must retain Win32(2M) + Appx(1M) + carved cache(3M) + LocalState(1M): {contoso:?}"
    );

    // ------------------------------------------------------------------------
    // 6. P1-3: `software D:` attributes cross-drive external data directories (`OLLAMA_MODELS`
    //    and PostgreSQL `-D`) even when Ollama & PostgreSQL themselves are installed on `C:`.
    // ------------------------------------------------------------------------
    let xdrive_vol_d = root.join("xdrive_vol_d");
    fs::create_dir_all(xdrive_vol_d.join(r"AIModels\Ollama\blobs")).unwrap();
    fs::write(
        xdrive_vol_d.join(r"AIModels\Ollama\blobs\sha256-cross"),
        vec![0x11u8; 2 * 1024 * 1024],
    )
    .unwrap();
    fs::create_dir_all(xdrive_vol_d.join(r"AppDatas\postgresqlDB")).unwrap();
    fs::write(
        xdrive_vol_d.join(r"AppDatas\postgresqlDB\base.dat"),
        vec![0x22u8; 3 * 1024 * 1024],
    )
    .unwrap();

    let xdrive_inv = InstalledSoftwareInventory::from_entries(
        vec![
            UninstallEntry {
                registry_key: "Ollama".to_string(),
                source: UninstallSource::Hkcu,
                display_name: Some("Ollama".to_string()),
                publisher: Some("Ollama".to_string()),
                // Installed on C:, NOT on D:!
                install_location: Some(r"C:\Users\Alice\AppData\Local\Programs\Ollama".to_string()),
                uninstall_string: None,
                display_icon: None,
                is_system_component: false,
            },
            UninstallEntry {
                registry_key: "PostgreSQL 18".to_string(),
                source: UninstallSource::Hklm64,
                display_name: Some("PostgreSQL 18".to_string()),
                publisher: Some("PostgreSQL Global Development Group".to_string()),
                // Installed on C:, NOT on D:!
                install_location: Some(r"C:\Program Files\PostgreSQL\18".to_string()),
                uninstall_string: None,
                display_icon: None,
                is_system_component: false,
            },
        ],
        Vec::new(),
    );
    let mut xdrive_env_vars = std::collections::BTreeMap::new();
    xdrive_env_vars.insert(
        "OLLAMA_MODELS".to_string(),
        r"D:\AIModels\Ollama".to_string(),
    );
    let xdrive_act = HostActivitySnapshot {
        processes: Vec::new(),
        services: vec![WindowsServiceSnapshot {
            service_name: "postgresql-x64-18".to_string(),
            display_name: Some("PostgreSQL 18 Server".to_string()),
            start_type: "auto".to_string(),
            image_path: r#""C:\Program Files\PostgreSQL\18\bin\pg_ctl.exe" runservice -D "D:\AppDatas\postgresqlDB""#.to_string(),
            executable_path: Some(r"C:\Program Files\PostgreSQL\18\bin\pg_ctl.exe".to_string()),
            referenced_paths: vec![(r"D:\AppDatas\postgresqlDB".to_string(), "-D".to_string())],
        }],
        env_vars: xdrive_env_vars,
    };
    let xdrive_overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(r"C:\Users\Alice")),
        env_context: Some(make_env(r"C:\Users\Alice")),
        software_inventory: Some(xdrive_inv),
        host_activity_snapshot: Some(xdrive_act),
        ..CliRuntimeOverrides::default()
    };
    let xdrive_sw_res = run_with_args(
        [
            "software",
            "D:",
            "--walk-dir",
            &xdrive_vol_d.to_string_lossy(),
            "--include",
            "paths",
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &xdrive_overrides,
    );
    assert_eq!(
        xdrive_sw_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        xdrive_sw_res.stderr
    );
    let xdrive_sw: SoftwareReportDto = serde_json::from_str(&xdrive_sw_res.stdout).unwrap();
    let x_ollama = xdrive_sw
        .items
        .iter()
        .find(|i| i.display_name == "Ollama")
        .expect("C:-installed Ollama MUST appear on `software D:` via OLLAMA_MODELS");
    assert!(x_ollama.total_bytes >= 2 * 1024 * 1024);
    assert!(x_ollama
        .paths
        .iter()
        .any(|p| p.path.eq_ignore_ascii_case(r"D:\AIModels\Ollama")));

    let x_pg = xdrive_sw
        .items
        .iter()
        .find(|i| i.display_name == "PostgreSQL 18")
        .expect("C:-installed PostgreSQL 18 MUST appear on `software D:` via service -D");
    assert!(x_pg.total_bytes >= 3 * 1024 * 1024);
    assert!(x_pg
        .paths
        .iter()
        .any(|p| p.path.eq_ignore_ascii_case(r"D:\AppDatas\postgresqlDB")));

    // ------------------------------------------------------------------------
    // 7. P2-1: `quarantine purge --execute` acquires `autopilot.lock` BEFORE reading/verifying
    //    hash, AND `--id <ID> --volume <MISMATCH>` rejects cross-volume IDs.
    // ------------------------------------------------------------------------
    let purge_lock_data = root.join("purge_lock_data");
    let purge_src = root.join("purge_src_file.tmp");
    fs::create_dir_all(&purge_lock_data).unwrap();
    fs::write(&purge_src, vec![0x55u8; 4096]).unwrap();
    let purge_lock_arg = purge_lock_data.to_string_lossy().into_owned();
    let purge_plan_path = root.join("purge_lock_plan.json");

    let pl_plan_res = run_with_args(
        [
            "plan",
            "--action",
            "quarantine",
            "--target",
            &purge_src.to_string_lossy(),
            "--output",
            &purge_plan_path.to_string_lossy(),
            "--data-dir",
            &purge_lock_arg,
            "--json",
        ],
        &plan_overrides,
    );
    assert_eq!(
        pl_plan_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        pl_plan_res.stderr
    );
    let pl_plan: CliActionPlan = serde_json::from_str(&pl_plan_res.stdout).unwrap();
    let pl_apply_res = run_with_args(
        [
            "apply",
            "--plan-file",
            &purge_plan_path.to_string_lossy(),
            "--confirm-plan-hash",
            &pl_plan.plan_hash,
            "--execute",
            "--data-dir",
            &purge_lock_arg,
            "--json",
        ],
        &plan_overrides,
    );
    assert_eq!(
        pl_apply_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        pl_apply_res.stderr
    );
    let pl_apply: CliApplyReport = serde_json::from_str(&pl_apply_res.stdout).unwrap();
    let purge_qid = pl_apply.outcomes[0]
        .quarantine_item_id
        .clone()
        .expect("quarantine_item_id expected");

    let vol_mismatch_res = run_with_args(
        [
            "quarantine",
            "purge",
            "--id",
            &purge_qid,
            "--volume",
            &other_drive,
            "--data-dir",
            &purge_lock_arg,
            "--json",
        ],
        &plan_overrides,
    );
    assert_eq!(
        vol_mismatch_res.exit_code,
        exit_codes::POLICY_OR_GUARD_DENIED,
        "quarantine purge --id with mismatched --volume must be rejected"
    );

    {
        let data_res = DataDirResolution {
            root: purge_lock_data.clone(),
            mode: DataDirMode::Portable,
            portable_candidate: purge_lock_data.clone(),
            fallback_reason: None,
        };
        let _held = AutopilotFileLock::try_acquire_in_data_dir(&data_res).unwrap();
        let locked_purge = run_with_args(
            [
                "quarantine",
                "purge",
                "--all-active",
                "--confirm-purge-hash",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "--execute",
                "--data-dir",
                &purge_lock_arg,
                "--json",
            ],
            &plan_overrides,
        );
        assert_eq!(
            locked_purge.exit_code,
            exit_codes::LOCK_BUSY_OR_UNAVAILABLE,
            "quarantine purge --execute must acquire autopilot.lock BEFORE verifying hash: stderr={}",
            locked_purge.stderr
        );
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn v2_oss_audit_cli_placeholder_redaction_flags_snapshot_and_atomic_output() {
    let root = temp_sandbox("v2_oss_audit_cli");
    let data_dir = root.join("data");
    let vol_root = root.join("vol_c");
    let virtual_profile_dir = vol_root.join("FakeUsers").join("SecretAlice");
    let virtual_cache_dir = virtual_profile_dir
        .join("AppData")
        .join("Local")
        .join("AcmeCache");
    let virtual_downloads_dir = virtual_profile_dir.join("Downloads");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&virtual_cache_dir).unwrap();
    fs::create_dir_all(&virtual_downloads_dir).unwrap();
    fs::write(
        virtual_cache_dir.join("blob.bin"),
        vec![7u8; 2 * 1024 * 1024],
    )
    .unwrap();
    fs::write(
        virtual_downloads_dir.join("large_pack.iso"),
        vec![9u8; 2 * 1024 * 1024],
    )
    .unwrap();

    let data_arg = data_dir.to_string_lossy().into_owned();
    let rules_arg = rules_dir_path().to_string_lossy().into_owned();
    let walk_arg = vol_root.to_string_lossy().into_owned();
    let virtual_profile_str = r"C:\FakeUsers\SecretAlice".to_string();

    let walk_overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(&virtual_profile_str)),
        env_context: Some(make_env(&virtual_profile_str)),
        software_inventory: Some(InstalledSoftwareInventory::default()),
        lock_inspector: Some(Arc::new(MockLockInspector::unlocked())),
        ..CliRuntimeOverrides::default()
    };

    // 1. `%USERPROFILE%\...` without `--volume` works for `tree`, `hotspots`, and `large-files`.
    let tree_res = run_with_args(
        [
            "tree",
            "--path",
            r"%USERPROFILE%\AppData\Local\AcmeCache",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &walk_overrides,
    );
    assert_eq!(
        tree_res.exit_code,
        exit_codes::SUCCESS,
        "tree with %USERPROFILE% and omitted --volume must succeed: stderr={}",
        tree_res.stderr
    );

    let hotspots_res = run_with_args(
        [
            "hotspots",
            "--path",
            r"%USERPROFILE%\AppData\Local",
            "--min-size-mb",
            "1",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &walk_overrides,
    );
    assert_eq!(
        hotspots_res.exit_code,
        exit_codes::SUCCESS,
        "hotspots with %USERPROFILE% and omitted --volume must succeed: stderr={}",
        hotspots_res.stderr
    );

    let lf_res = run_with_args(
        [
            "large-files",
            "--path",
            r"%USERPROFILE%\Downloads",
            "--min-size-mb",
            "1",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &walk_overrides,
    );
    assert_eq!(
        lf_res.exit_code,
        exit_codes::SUCCESS,
        "large-files with %USERPROFILE% and omitted --volume must succeed: stderr={}",
        lf_res.stderr
    );

    // 2. Real-disk `plan` expands `%USERPROFILE%\...` without `--volume` AND writes `--output` atomically.
    let real_profile_str = virtual_profile_dir.to_string_lossy().into_owned();
    let drive_prefix = format!(
        "{}:",
        real_profile_str
            .chars()
            .next()
            .unwrap_or('C')
            .to_ascii_uppercase()
    );
    let real_overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(&real_profile_str)),
        env_context: Some(make_env(&real_profile_str)),
        software_inventory: Some(InstalledSoftwareInventory::default()),
        lock_inspector: Some(Arc::new(MockLockInspector::unlocked())),
        ..CliRuntimeOverrides::default()
    };

    let plan_out = root.join("atomic-plan.json");
    fs::write(&plan_out, "pre-existing-stale-content").unwrap();
    let plan_out_arg = plan_out.to_string_lossy().into_owned();
    let plan_res = run_with_args(
        [
            "plan",
            "--action",
            "quarantine",
            "--target",
            r"%USERPROFILE%\AppData\Local\AcmeCache",
            "--output",
            &plan_out_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &real_overrides,
    );
    assert_eq!(
        plan_res.exit_code,
        exit_codes::SUCCESS,
        "plan with %USERPROFILE% and omitted --volume must expand and succeed: stderr={}",
        plan_res.stderr
    );
    let plan: CliActionPlan =
        serde_json::from_str(&fs::read_to_string(&plan_out).unwrap()).unwrap();
    assert_eq!(plan.allowed_count, 1);
    assert!(
        plan.items[0]
            .target_path
            .to_ascii_lowercase()
            .ends_with(r"\acmecache"),
        "expanded plan target expected: {:?}",
        plan.items[0].target_path
    );
    let leftover_tmps: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".diskpulse-tmp-"))
        .collect();
    assert!(
        leftover_tmps.is_empty(),
        "atomic output write left temporary files behind: {leftover_tmps:?}"
    );

    // 3. `--action dehydrate` must reject conflicting `--quarantine-drive` and `--quarantine-policy`.
    let bad_dehydrate_drive = run_with_args(
        [
            "plan",
            "--action",
            "dehydrate",
            "--target",
            r"%USERPROFILE%\Downloads\large_pack.iso",
            "--quarantine-drive",
            &drive_prefix,
        ],
        &real_overrides,
    );
    assert_eq!(bad_dehydrate_drive.exit_code, exit_codes::INVALID_ARGS);

    let bad_dehydrate_policy = run_with_args(
        [
            "plan",
            "--action",
            "dehydrate",
            "--target",
            r"%USERPROFILE%\Downloads\large_pack.iso",
            "--quarantine-policy",
            "force-same-drive",
        ],
        &real_overrides,
    );
    assert_eq!(bad_dehydrate_policy.exit_code, exit_codes::INVALID_ARGS);

    // 4. `--redact-paths` must never leak raw `SecretAlice` username in single-path not-found errors.
    let missing_arg = r"C:\FakeUsers\SecretAlice\AppData\Local\NonExistentFolder";
    for cmd_args in [
        vec![
            "tree",
            "--path",
            missing_arg,
            "--walk-dir",
            walk_arg.as_str(),
            "--redact-paths",
            "--data-dir",
            data_arg.as_str(),
            "--rules-dir",
            rules_arg.as_str(),
            "--json",
        ],
        vec![
            "hotspots",
            "--path",
            missing_arg,
            "--walk-dir",
            walk_arg.as_str(),
            "--redact-paths",
            "--data-dir",
            data_arg.as_str(),
            "--rules-dir",
            rules_arg.as_str(),
            "--json",
        ],
        vec![
            "inspect",
            "--path",
            missing_arg,
            "--walk-dir",
            walk_arg.as_str(),
            "--redact-paths",
            "--data-dir",
            data_arg.as_str(),
            "--rules-dir",
            rules_arg.as_str(),
            "--json",
        ],
    ] {
        let res = run_with_args(cmd_args.clone(), &walk_overrides);
        assert_eq!(res.exit_code, exit_codes::LOCK_BUSY_OR_UNAVAILABLE);
        assert!(
            !res.stderr.contains("SecretAlice"),
            "command {:?} leaked raw username under --redact-paths: stderr={}",
            cmd_args[0],
            res.stderr
        );
        assert!(
            res.stderr.contains("%USERPROFILE%"),
            "command {:?} should redact path to %USERPROFILE%: stderr={}",
            cmd_args[0],
            res.stderr
        );
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn v2_ga_report_exports_shareable_redacted_markdown_card_json_sarif_and_table() {
    use diskpulse_cli::agent_report::HealthReportDto;
    use std::collections::HashSet;
    use std::time::{Duration, SystemTime};

    let root = temp_sandbox("v2_ga_report_export");
    let data_dir = root.join("data");
    let vol_root = root.join("vol_c");
    let profile_dir = vol_root.join("Users").join("SecretAlice");

    // 1. Safe cache (npm-cache) + browser cache with spaces (`Chrome SxS\User Data`) to stress
    //    RFC 3986 percent-encoding in SARIF 2.1.0 URIs
    let npm_cache = profile_dir.join("AppData").join("Local").join("npm-cache");
    fs::create_dir_all(&npm_cache).unwrap();
    fs::write(npm_cache.join("pkg.tgz"), vec![1u8; 2 * 1024 * 1024]).unwrap();

    let chrome_sxs_cache = profile_dir
        .join("AppData")
        .join("Local")
        .join("Google")
        .join("Chrome SxS")
        .join("User Data")
        .join("Default")
        .join("Cache")
        .join("Cache_Data");
    fs::create_dir_all(&chrome_sxs_cache).unwrap();
    fs::write(chrome_sxs_cache.join("f_0001"), vec![6u8; 2 * 1024 * 1024]).unwrap();

    // 1b. Non-user system safe cache (`C:\NVIDIA\DisplayDriver`) to verify absolute `file:///C:/...`
    //     SARIF URI alongside `uriBaseId: "USERPROFILE"` relative URIs
    let nvidia_dir = vol_root.join("NVIDIA").join("DisplayDriver");
    fs::create_dir_all(&nvidia_dir).unwrap();
    fs::write(nvidia_dir.join("setup.bin"), vec![7u8; 2 * 1024 * 1024]).unwrap();

    // 2. AI migrate asset (Ollama models)
    let ollama_models = profile_dir.join(".ollama").join("models");
    fs::create_dir_all(&ollama_models).unwrap();
    fs::write(
        ollama_models.join("sha256-model.bin"),
        vec![2u8; 3 * 1024 * 1024],
    )
    .unwrap();

    // 3. Dormant Cargo project (45 days old)
    let dormant_proj = profile_dir.join("Projects").join("old-rust-app");
    let dormant_target = dormant_proj.join("target");
    let dormant_debug = dormant_target.join("debug");
    fs::create_dir_all(&dormant_debug).unwrap();
    let cargo_toml = dormant_proj.join("Cargo.toml");
    let cargo_lock = dormant_proj.join("Cargo.lock");
    let cachedir_tag = dormant_target.join("CACHEDIR.TAG");
    let target_bin = dormant_debug.join("app.rlib");
    fs::write(&cargo_toml, "[package]\nname = \"old-rust-app\"\n").unwrap();
    fs::write(&cargo_lock, "# lock\n").unwrap();
    fs::write(
        &cachedir_tag,
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    fs::write(&target_bin, vec![3u8; 2 * 1024 * 1024]).unwrap();
    let old_time = SystemTime::now() - Duration::from_secs(45 * 86_400);
    for f in [&cargo_toml, &cargo_lock, &cachedir_tag, &target_bin] {
        fs::OpenOptions::new()
            .write(true)
            .open(f)
            .unwrap()
            .set_modified(old_time)
            .unwrap();
    }

    // 4. Same-size duplicate candidate pair in Downloads (metadata-only, never read)
    let downloads = profile_dir.join("Downloads");
    fs::create_dir_all(&downloads).unwrap();
    fs::write(
        downloads.join("installer_a.bin"),
        vec![4u8; 2 * 1024 * 1024],
    )
    .unwrap();
    fs::write(
        downloads.join("installer_b.bin"),
        vec![5u8; 2 * 1024 * 1024],
    )
    .unwrap();

    fs::create_dir_all(&data_dir).unwrap();

    let data_arg = data_dir.to_string_lossy().into_owned();
    let rules_arg = rules_dir_path().to_string_lossy().into_owned();
    let walk_arg = vol_root.to_string_lossy().into_owned();
    let virtual_profile = r"C:\Users\SecretAlice";

    let overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(virtual_profile)),
        env_context: Some(make_env(virtual_profile)),
        software_inventory: Some(InstalledSoftwareInventory::default()),
        lock_inspector: Some(Arc::new(MockLockInspector::unlocked())),
        ..CliRuntimeOverrides::default()
    };

    // A. Help text check
    let help_res = run_with_args(["report", "--help"], &overrides);
    assert_eq!(help_res.exit_code, exit_codes::SUCCESS);
    assert!(help_res.stdout.contains("SARIF 2.1.0"));
    assert!(help_res.stdout.contains("--no-redact"));

    // B. Conflicting --redact-paths and --no-redact -> INVALID_ARGS (2)
    let conflict_res = run_with_args(
        ["report", "C:", "--redact-paths", "--no-redact"],
        &overrides,
    );
    assert_eq!(conflict_res.exit_code, exit_codes::INVALID_ARGS);

    // C. Default Markdown shareable health card (redacted by default + atomic --output)
    let card_path = root.join("health-card.md");
    let card_arg = card_path.to_string_lossy().into_owned();
    let md_res = run_with_args(
        [
            "report",
            "C:",
            "--walk-dir",
            &walk_arg,
            "--min-size-mb",
            "1",
            "--min-dup-mb",
            "1",
            "--output",
            &card_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
        ],
        &overrides,
    );
    assert_eq!(
        md_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        md_res.stderr
    );
    let card_file = fs::read_to_string(&card_path).unwrap();
    assert_eq!(md_res.stdout, card_file);
    assert!(card_file.contains("# DiskPulse 磁盘体检摘要卡 (C:)"));
    assert!(card_file.contains("🔒 路径已自动脱敏"));
    assert!(card_file.contains("file_contents_read: false"));
    assert!(card_file.contains("%USERPROFILE%"));
    assert!(
        !card_file.contains("SecretAlice"),
        "default redacted health card MUST NOT leak raw username:\n{card_file}"
    );
    let leftover_tmps: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".diskpulse-tmp-"))
        .collect();
    assert!(leftover_tmps.is_empty());

    // D. Structured JSON (default redacted vs --no-redact)
    let json_res = run_with_args(
        [
            "report",
            "C:",
            "--format",
            "json",
            "--compact-json",
            "--walk-dir",
            &walk_arg,
            "--min-size-mb",
            "1",
            "--min-dup-mb",
            "1",
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
        ],
        &overrides,
    );
    assert_eq!(
        json_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        json_res.stderr
    );
    assert!(!json_res.stdout.contains('\n'));
    assert!(
        !json_res.stdout.contains("SecretAlice"),
        "redacted JSON report MUST NOT leak raw username: {}",
        json_res.stdout
    );
    let dto: HealthReportDto = serde_json::from_str(&json_res.stdout).unwrap();
    assert_eq!(dto.schema_version, 2);
    assert!(dto.read_only);
    assert!(dto.paths_redacted);
    assert!(!dto.file_contents_read);
    assert!(dto.rule_engine.loaded);
    assert!(dto.rule_engine.rules_loaded >= 200);
    assert!(dto.reclaim_opportunities.safe_cache_count >= 1);
    assert!(dto.reclaim_opportunities.dormant_count >= 1);
    assert!(dto.reclaim_opportunities.duplicate_group_count >= 1);
    assert!(!dto.reclaim_opportunities.duplicate_hashes_verified);
    assert!(!dto.top_hotspots.is_empty());

    let raw_json_res = run_with_args(
        [
            "report",
            "C:",
            "--json",
            "--no-redact",
            "--walk-dir",
            &walk_arg,
            "--min-size-mb",
            "1",
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
        ],
        &overrides,
    );
    assert_eq!(raw_json_res.exit_code, exit_codes::SUCCESS);
    let raw_dto: HealthReportDto = serde_json::from_str(&raw_json_res.stdout).unwrap();
    assert!(!raw_dto.paths_redacted);
    assert!(raw_json_res.stdout.contains("SecretAlice"));

    // E. SARIF 2.1.0 export + schema/rule-reference/redaction assertions
    let sarif_path = root.join("diskpulse-audit.sarif");
    let sarif_arg = sarif_path.to_string_lossy().into_owned();
    let sarif_res = run_with_args(
        [
            "report",
            "C:",
            "--format",
            "sarif",
            "--walk-dir",
            &walk_arg,
            "--min-size-mb",
            "1",
            "--min-dup-mb",
            "1",
            "--output",
            &sarif_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
        ],
        &overrides,
    );
    assert_eq!(
        sarif_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        sarif_res.stderr
    );
    let sarif_raw = fs::read_to_string(&sarif_path).unwrap();
    assert!(
        !sarif_raw.contains("SecretAlice"),
        "SARIF report MUST NOT leak raw username:\n{sarif_raw}"
    );
    let sarif: serde_json::Value = serde_json::from_str(&sarif_raw).unwrap();
    assert_eq!(
        sarif["$schema"].as_str(),
        Some("https://json.schemastore.org/sarif-2.1.0.json")
    );
    assert_eq!(sarif["version"].as_str(), Some("2.1.0"));
    let run = &sarif["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"].as_str(), Some("DiskPulse"));
    assert_eq!(
        run["invocations"][0]["executionSuccessful"].as_bool(),
        Some(true)
    );
    assert_eq!(
        run["properties"]["file_contents_read"].as_bool(),
        Some(false)
    );
    assert_eq!(run["properties"]["paths_redacted"].as_bool(), Some(true));

    let driver_rules = run["tool"]["driver"]["rules"].as_array().unwrap();
    let results = run["results"].as_array().unwrap();
    assert!(!driver_rules.is_empty());
    assert!(!results.is_empty());
    assert!(
        run["originalUriBaseIds"]["USERPROFILE"]["description"]["text"]
            .as_str()
            .is_some_and(|s| s.contains("%USERPROFILE%")),
        "redacted SARIF report must declare originalUriBaseIds.USERPROFILE"
    );
    let assert_strict_rfc3986_uri = |uri: &str| {
        assert!(!uri.is_empty(), "SARIF URI must not be empty");
        assert!(
            !uri.contains('\\'),
            "SARIF URI must not contain backslash: '{uri}'"
        );
        assert!(
            !uri.contains(' '),
            "SARIF URI must percent-encode spaces: '{uri}'"
        );
        assert!(
            uri.is_ascii(),
            "SARIF URI must percent-encode non-ASCII characters: '{uri}'"
        );
        // Reject raw Windows drive-letter prefix (e.g. `C:/...` instead of `file:///C:/...`)
        let b = uri.as_bytes();
        assert!(
            !(b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'),
            "SARIF URI must use `file:///X:/...` instead of bare Windows drive prefix: '{uri}'"
        );
        // Every `%` MUST be followed by two ASCII hex digits (catches raw `%USERPROFILE%`!)
        let mut idx = 0usize;
        while idx < b.len() {
            if b[idx] == b'%' {
                assert!(
                    idx + 2 < b.len()
                        && b[idx + 1].is_ascii_hexdigit()
                        && b[idx + 2].is_ascii_hexdigit(),
                    "SARIF URI contains illegal RFC 3986 percent-escape at byte {idx}: '{uri}'"
                );
                idx += 3;
            } else {
                idx += 1;
            }
        }
    };

    let rule_ids: HashSet<&str> = driver_rules
        .iter()
        .filter_map(|r| r["id"].as_str())
        .collect();
    let mut saw_userprofile_base = false;
    let mut saw_space_encoded = false;
    let mut saw_file_drive_uri = false;
    for res_item in results {
        let rid = res_item["ruleId"].as_str().unwrap();
        assert!(
            rule_ids.contains(rid),
            "SARIF result references undeclared ruleId '{rid}'"
        );
        let ridx = res_item["ruleIndex"]
            .as_u64()
            .expect("SARIF result must include matching ruleIndex") as usize;
        assert_eq!(
            driver_rules[ridx]["id"].as_str(),
            Some(rid),
            "SARIF ruleIndex {ridx} must match ruleId '{rid}'"
        );
        let art = &res_item["locations"][0]["physicalLocation"]["artifactLocation"];
        let uri = art["uri"].as_str().unwrap();
        assert_strict_rfc3986_uri(uri);
        assert!(
            !uri.contains("SecretAlice"),
            "SARIF URI leaked username: '{uri}'"
        );
        if art["uriBaseId"].as_str() == Some("USERPROFILE") {
            saw_userprofile_base = true;
            assert!(!uri.starts_with('/'));
            if uri.contains("Chrome%20SxS") && uri.contains("User%20Data") {
                saw_space_encoded = true;
            }
        } else if uri.starts_with("file:///C:/") {
            saw_file_drive_uri = true;
        }
        assert!(res_item["partialFingerprints"]["diskpulsePathHash/v1"]
            .as_str()
            .is_some());
    }
    assert!(
        saw_userprofile_base,
        "expected USERPROFILE uriBaseId findings"
    );
    assert!(
        saw_space_encoded,
        "expected percent-encoded Chrome%20SxS/User%20Data URI"
    );
    assert!(
        saw_file_drive_uri,
        "expected file:///C:/... URI for non-profile path C:\\NVIDIA\\DisplayDriver"
    );

    // E2. Unredacted SARIF (`--no-redact`) MUST emit valid `file:///C:/...` URIs (no bare `C:/...`)
    let raw_sarif_res = run_with_args(
        [
            "report",
            "C:",
            "--sarif",
            "--no-redact",
            "--walk-dir",
            &walk_arg,
            "--min-size-mb",
            "1",
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
        ],
        &overrides,
    );
    assert_eq!(raw_sarif_res.exit_code, exit_codes::SUCCESS);
    let raw_sarif: serde_json::Value = serde_json::from_str(&raw_sarif_res.stdout).unwrap();
    let raw_run = &raw_sarif["runs"][0];
    assert!(
        raw_run.get("originalUriBaseIds").is_none(),
        "--no-redact SARIF should emit file:/// URIs without USERPROFILE base"
    );
    for res_item in raw_run["results"].as_array().unwrap() {
        let uri = res_item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .unwrap();
        assert_strict_rfc3986_uri(uri);
        assert!(
            uri.starts_with("file:///C:/"),
            "unredacted Windows SARIF URI must start with file:///C:/, got '{uri}'"
        );
    }

    // F. Table format works cleanly
    let table_res = run_with_args(
        [
            "report",
            "C:",
            "--table",
            "--walk-dir",
            &walk_arg,
            "--min-size-mb",
            "1",
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
        ],
        &overrides,
    );
    assert_eq!(table_res.exit_code, exit_codes::SUCCESS);
    assert!(table_res.stdout.contains("DiskPulse Health Report [C:]"));
    assert!(!table_res.stdout.contains("SecretAlice"));

    // G. Security guard: writing report --output through a Junction directory is denied (exit 3)
    let real_out_dir = root.join("real_out");
    let link_out_dir = root.join("link_out");
    fs::create_dir_all(&real_out_dir).unwrap();
    if std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &link_out_dir.to_string_lossy(),
            &real_out_dir.to_string_lossy(),
        ])
        .output()
        .is_ok_and(|o| o.status.success())
    {
        let blocked_out = link_out_dir.join("escape.sarif");
        let blocked_arg = blocked_out.to_string_lossy().into_owned();
        let blocked_res = run_with_args(
            [
                "report",
                "C:",
                "--sarif",
                "--walk-dir",
                &walk_arg,
                "--output",
                &blocked_arg,
                "--data-dir",
                &data_arg,
                "--rules-dir",
                &rules_arg,
            ],
            &overrides,
        );
        assert_eq!(blocked_res.exit_code, exit_codes::POLICY_OR_GUARD_DENIED);
        let _ = fs::remove_dir(&link_out_dir);
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn v2_ga_report_snapshot_service_empty_dir_forbidden_override_and_ai_venv() {
    use core_actions::{OneDriveAccountKind, OneDriveSyncRootInfo};
    use core_mft::attributes::{FileNameAttr, FileNameNamespace, FILE_ATTR_DIRECTORY};
    use core_mft::{build_tree_from_mft, FileReference, MftRecord, FRN_ROOT_DIR};
    use diskpulse_cli::agent_report::HealthReportDto;

    let root = temp_sandbox("v2_ga_report_edges");
    let data_dir = root.join("data");
    let vol_root = root.join("vol_c");
    let empty_dir = root.join("empty_vol");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&empty_dir).unwrap();

    // Fixture with a cache dir, a directory placed under an active OneDrive sync root, and a
    // Unity project (`Assets`, `ProjectSettings`, `Library\PackageCache`) to verify end-to-end
    // report classification & guardrails.
    let profile_dir = vol_root.join("Users").join("SecretAlice");
    let npm_cache = profile_dir.join("AppData").join("Local").join("npm-cache");
    let onedrive_cache = profile_dir.join("OneDrive").join("WorkArchive");
    let onedrive_biz = profile_dir.join("OneDrive - Contoso").join("TeamArchive");
    let unity_proj = profile_dir.join("Projects").join("MyUnityGame");
    let unity_assets = unity_proj.join("Assets");
    let unity_ps = unity_proj.join("ProjectSettings");
    let unity_pkg_cache = unity_proj
        .join("Library")
        .join("PackageCache")
        .join("com.unity.urp@14.0.10");
    fs::create_dir_all(&npm_cache).unwrap();
    fs::create_dir_all(&onedrive_cache).unwrap();
    fs::create_dir_all(&onedrive_biz).unwrap();
    fs::create_dir_all(&unity_assets).unwrap();
    fs::create_dir_all(&unity_ps).unwrap();
    fs::create_dir_all(&unity_pkg_cache).unwrap();
    fs::write(npm_cache.join("pkg.tgz"), vec![1u8; 2 * 1024 * 1024]).unwrap();
    fs::write(onedrive_cache.join("deck.pptx"), vec![2u8; 3 * 1024 * 1024]).unwrap();
    fs::write(onedrive_biz.join("biz.pptx"), vec![4u8; 3 * 1024 * 1024]).unwrap();
    fs::write(unity_assets.join("Player.cs"), b"public class Player {}").unwrap();
    fs::write(
        unity_ps.join("ProjectVersion.txt"),
        b"m_EditorVersion: 2022.3.10f1",
    )
    .unwrap();
    fs::write(
        unity_pkg_cache.join("urp_shader.bin"),
        vec![3u8; 4 * 1024 * 1024],
    )
    .unwrap();

    let data_arg = data_dir.to_string_lossy().into_owned();
    let rules_arg = rules_dir_path().to_string_lossy().into_owned();
    let walk_arg = vol_root.to_string_lossy().into_owned();
    let empty_arg = empty_dir.to_string_lossy().into_owned();
    let virtual_profile = r"C:\Users\SecretAlice";

    let mut overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(virtual_profile)),
        env_context: Some(make_env(virtual_profile)),
        software_inventory: Some(InstalledSoftwareInventory::default()),
        lock_inspector: Some(Arc::new(MockLockInspector::unlocked())),
        onedrive_sync_roots: Some(vec![OneDriveSyncRootInfo {
            path: r"C:\Users\SecretAlice\OneDrive".to_string(),
            canonical_path: r"c:\users\secretalice\onedrive".to_string(),
            account_kind: OneDriveAccountKind::Personal,
            label: "OneDrive (Personal)".to_string(),
            source: "test_mock".to_string(),
            is_active_cloud_sync_root: true,
            provider_name: Some("OneDrive".to_string()),
            sync_root_file_id: None,
        }]),
        now_ms: Some(1_765_500_000_000),
        ..CliRuntimeOverrides::default()
    };

    // 1. Create a snapshot whose label embeds the sensitive user path, then run `report --from-snapshot`
    let snap_res = run_with_args(
        [
            "snapshots",
            "create",
            "--volume",
            "C:",
            "--label",
            r"清理 C:\Users\SecretAlice\Downloads 前基线",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        snap_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        snap_res.stderr
    );

    let snap_rep_res = run_with_args(
        [
            "report",
            "C:",
            "--from-snapshot",
            "--min-size-mb",
            "1",
            "--json",
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
        ],
        &overrides,
    );
    assert_eq!(
        snap_rep_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        snap_rep_res.stderr
    );
    assert!(
        !snap_rep_res.stdout.contains("SecretAlice"),
        "--from-snapshot report MUST redact snapshot label and all paths:\n{}",
        snap_rep_res.stdout
    );
    let snap_dto: HealthReportDto = serde_json::from_str(&snap_rep_res.stdout).unwrap();
    assert!(snap_dto.source.is_pruned_snapshot);
    assert!(
        snap_dto.total_capacity.is_none()
            && snap_dto.free_bytes.is_none()
            && snap_dto.disk_usage_pct.is_none(),
        "--from-snapshot MUST NOT mix live host disk capacity into historical snapshot report"
    );
    assert!(
        snap_dto.total_used.is_some() && snap_dto.ghost_bytes.is_some(),
        "--from-snapshot should carry the snapshot's own recorded total_used & ghost_bytes"
    );
    assert!(
        snap_dto
            .latest_snapshot
            .as_ref()
            .is_some_and(|s| s.label.contains("%USERPROFILE%")),
        "latest_snapshot.label must be redacted to %USERPROFILE%"
    );
    assert!(
        snap_dto.warnings.iter().any(|w| w.contains("剪枝历史快照")),
        "pruned snapshot warning missing: {:?}",
        snap_dto.warnings
    );

    // 1b. `--from-snapshot` Markdown and Table outputs MUST still render snapshot `total_used`
    //     and `ghost_bytes` even though `total_capacity`/`free_bytes`/`disk_usage_pct` are `None`.
    let snap_md_res = run_with_args(
        [
            "report",
            "C:",
            "--from-snapshot",
            "--min-size-mb",
            "1",
            "--format",
            "markdown",
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
        ],
        &overrides,
    );
    assert_eq!(snap_md_res.exit_code, exit_codes::SUCCESS);
    assert!(!snap_md_res.stdout.contains("SecretAlice"));
    assert!(
        snap_md_res.stdout.contains("快照记录已用空间"),
        "snapshot Markdown report must render total_used:\n{}",
        snap_md_res.stdout
    );
    assert!(
        snap_md_res.stdout.contains("幽灵空间差值"),
        "snapshot Markdown report must render ghost_bytes:\n{}",
        snap_md_res.stdout
    );

    let snap_tbl_res = run_with_args(
        [
            "report",
            "C:",
            "--from-snapshot",
            "--min-size-mb",
            "1",
            "--table",
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
        ],
        &overrides,
    );
    assert_eq!(snap_tbl_res.exit_code, exit_codes::SUCCESS);
    assert!(!snap_tbl_res.stdout.contains("SecretAlice"));
    assert!(
        snap_tbl_res.stdout.contains("Used (snap):"),
        "snapshot Table report must render total_used:\n{}",
        snap_tbl_res.stdout
    );
    assert!(
        snap_tbl_res.stdout.contains("Ghost Space:"),
        "snapshot Table report must render ghost_bytes:\n{}",
        snap_tbl_res.stdout
    );

    // 2. Forbidden policy consistency across Markdown, Table, and SARIF (OneDrive root), plus
    //    Unity project `Library` appearing as `migrate` (and NEVER in `safe_cache_items`).
    let walk_json_res = run_with_args(
        [
            "report",
            "C:",
            "--walk-dir",
            &walk_arg,
            "--min-size-mb",
            "1",
            "--json",
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
        ],
        &overrides,
    );
    assert_eq!(walk_json_res.exit_code, exit_codes::SUCCESS);
    let walk_dto: HealthReportDto = serde_json::from_str(&walk_json_res.stdout).unwrap();
    let unity_hotspot = walk_dto
        .top_hotspots
        .iter()
        .find(|h| h.path.ends_with(r"MyUnityGame\Library"))
        .expect("Unity project Library must surface in top_hotspots");
    assert_eq!(
        unity_hotspot
            .evidence
            .rule_match
            .as_ref()
            .map(|r| r.risk_hint.as_str()),
        Some("migrate"),
        "Unity project Library must be classified as migrate (manual review), never safe"
    );
    assert!(
        !walk_dto
            .reclaim_opportunities
            .safe_cache_items
            .iter()
            .any(|i| i.path.contains("MyUnityGame")),
        "Unity project directories must never enter safe_cache_items"
    );

    let md_res = run_with_args(
        [
            "report",
            "C:",
            "--walk-dir",
            &walk_arg,
            "--min-size-mb",
            "1",
            "--format",
            "markdown",
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
        ],
        &overrides,
    );
    assert_eq!(md_res.exit_code, exit_codes::SUCCESS);
    assert!(md_res.stdout.contains("🔴 系统/高敏保护"));

    let tbl_res = run_with_args(
        [
            "report",
            "C:",
            "--walk-dir",
            &walk_arg,
            "--min-size-mb",
            "1",
            "--table",
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
        ],
        &overrides,
    );
    assert_eq!(tbl_res.exit_code, exit_codes::SUCCESS);
    assert!(
        tbl_res.stdout.contains("[forbidden]"),
        "table output must report [forbidden] for delete_policy==forbidden hotspot:\n{}",
        tbl_res.stdout
    );

    let sarif_res = run_with_args(
        [
            "report",
            "C:",
            "--walk-dir",
            &walk_arg,
            "--min-size-mb",
            "1",
            "--sarif",
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
        ],
        &overrides,
    );
    assert_eq!(sarif_res.exit_code, exit_codes::SUCCESS);
    let sarif_val: serde_json::Value = serde_json::from_str(&sarif_res.stdout).unwrap();
    let sarif_results = sarif_val["runs"][0]["results"].as_array().unwrap();
    let sarif_rules = sarif_val["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    let onedrive_sarif_hit = sarif_results
        .iter()
        .find(|r| r["ruleId"].as_str() == Some("win-onedrive-root"))
        .expect("expected win-onedrive-root forbidden hotspot in SARIF results");
    assert_eq!(
        onedrive_sarif_hit["properties"]["delete_policy"].as_str(),
        Some("forbidden")
    );
    assert_eq!(
        onedrive_sarif_hit["properties"]["risk_hint"].as_str(),
        Some("forbidden")
    );
    assert_eq!(onedrive_sarif_hit["level"].as_str(), Some("note"));

    // Unmatched protected business tenant OneDrive (`OneDrive - Contoso`) must emit
    // `diskpulse.hotspot.forbidden` with a dedicated guardrail description (NOT unclassified text).
    let unmatched_forbidden_hit = sarif_results
        .iter()
        .find(|r| r["ruleId"].as_str() == Some("diskpulse.hotspot.forbidden"))
        .expect("expected diskpulse.hotspot.forbidden for OneDrive - Contoso in SARIF results");
    assert_eq!(
        unmatched_forbidden_hit["properties"]["delete_policy"].as_str(),
        Some("forbidden")
    );
    assert_eq!(
        unmatched_forbidden_hit["properties"]["risk_hint"].as_str(),
        Some("forbidden")
    );
    assert_eq!(unmatched_forbidden_hit["level"].as_str(), Some("note"));
    let od_rule_idx = unmatched_forbidden_hit["ruleIndex"].as_u64().unwrap() as usize;
    let od_rule_def = &sarif_rules[od_rule_idx];
    assert_eq!(
        od_rule_def["id"].as_str(),
        Some("diskpulse.hotspot.forbidden")
    );
    let od_short_desc = od_rule_def["shortDescription"]["text"].as_str().unwrap();
    assert!(
        !od_short_desc.contains("尚未命中内置规则") && od_short_desc.contains("护栏"),
        "diskpulse.hotspot.forbidden must describe guardrail protection, got: {od_short_desc}"
    );

    // 3. Empty directory boundary -> grade A, 0 allocated, valid empty SARIF without originalUriBaseIds
    let empty_json_res = run_with_args(
        [
            "report",
            "C:",
            "--walk-dir",
            &empty_arg,
            "--json",
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
        ],
        &overrides,
    );
    assert_eq!(empty_json_res.exit_code, exit_codes::SUCCESS);
    let empty_dto: HealthReportDto = serde_json::from_str(&empty_json_res.stdout).unwrap();
    assert_eq!(empty_dto.health_grade, "A");
    assert_eq!(empty_dto.file_allocated_bytes, 0);
    assert!(empty_dto.top_hotspots.is_empty());

    let empty_sarif_res = run_with_args(
        [
            "report",
            "C:",
            "--walk-dir",
            &empty_arg,
            "--sarif",
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
        ],
        &overrides,
    );
    assert_eq!(empty_sarif_res.exit_code, exit_codes::SUCCESS);
    let empty_sarif: serde_json::Value = serde_json::from_str(&empty_sarif_res.stdout).unwrap();
    assert_eq!(
        empty_sarif["runs"][0]["results"].as_array().unwrap().len(),
        0
    );
    assert!(empty_sarif["runs"][0].get("originalUriBaseIds").is_none());

    // 4. Sentinel Service live scan + `ai_venv_duplication` rendering (synthetic zero-I/O 2x150MiB venvs)
    let mk_fn = |parent: u64, name: &str| FileNameAttr {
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
    let mk_dir = |frn: u64, parent: u64, name: &str| MftRecord {
        frn,
        sequence_number: 1,
        is_directory: true,
        is_meta: false,
        file_attributes: FILE_ATTR_DIRECTORY,
        created_time: 0,
        modified_time: 0,
        hard_link_count: 1,
        reparse_tag: None,
        names: vec![mk_fn(parent, name)],
        streams: vec![],
        allocated_size: 0,
        logical_size: 0,
        is_compressed_or_sparse: false,
        merged_extension_count: 0,
    };
    let mk_file = |frn: u64, parent: u64, name: &str, size: u64| MftRecord {
        frn,
        sequence_number: 1,
        is_directory: false,
        is_meta: false,
        file_attributes: 0,
        created_time: 0,
        modified_time: 0,
        hard_link_count: 1,
        reparse_tag: None,
        names: vec![mk_fn(parent, name)],
        streams: vec![],
        allocated_size: size,
        logical_size: size,
        is_compressed_or_sparse: false,
        merged_extension_count: 0,
    };
    let records = vec![
        mk_dir(10, FRN_ROOT_DIR, "Users"),
        mk_dir(11, 10, "SecretAlice"),
        mk_dir(12, 11, "ProjA"),
        mk_dir(13, 12, ".venv"),
        mk_file(14, 13, "torch_cuda.dll", 150 * 1024 * 1024),
        mk_dir(15, 11, "ProjB"),
        mk_dir(16, 15, ".venv"),
        mk_file(17, 16, "torch_cuda.dll", 150 * 1024 * 1024),
    ];
    let svc_tree = build_tree_from_mft("C:", &records).unwrap();
    let file_alloc = svc_tree.stats().file_allocated;
    let total_cap = 500 * 1024 * 1024 * 1024u64;
    let total_used = 465 * 1024 * 1024 * 1024u64; // 93.0% used -> 7.0% free -> health grade D!
    let free_bytes = total_cap - total_used;
    let ghost = VolumeSummary::compute_ghost_bytes(total_used, file_alloc);
    let summary = VolumeSummary {
        volume: "C:".to_string(),
        label: Some("System".to_string()),
        filesystem: Some("NTFS".to_string()),
        scan_mode: ScanMode::MftRaw,
        total_capacity: total_cap,
        free_bytes,
        total_used,
        file_allocated: file_alloc,
        ghost_bytes: ghost,
        meta_file_bytes: 0,
        total_files: svc_tree.root().file_count,
        total_dirs: svc_tree.root().dir_count,
        scanned_at: 1_765_500_000_000,
        scan_duration_ms: 15,
        ghost_breakdown: GhostBreakdown::from_ghost_and_vss(ghost, None),
        system_highlights: Vec::new(),
    };
    overrides.service_backend = Some(Arc::new(MockLiveServiceBackend {
        summary: summary.clone(),
        binary_tree: encode_tree_binary(&svc_tree).unwrap(),
        node_count: svc_tree.len() as u32,
    }));

    let svc_json_res = run_with_args(
        [
            "report",
            "C:",
            "--json",
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
        ],
        &overrides,
    );
    assert_eq!(
        svc_json_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        svc_json_res.stderr
    );
    assert!(!svc_json_res.stdout.contains("SecretAlice"));
    let svc_dto: HealthReportDto = serde_json::from_str(&svc_json_res.stdout).unwrap();
    assert_eq!(svc_dto.tree_source, "sentinel_service_live");
    assert_eq!(svc_dto.total_capacity, Some(total_cap));
    assert_eq!(svc_dto.total_used, Some(total_used));
    assert_eq!(svc_dto.free_bytes, Some(free_bytes));
    assert_eq!(svc_dto.ghost_bytes, Some(ghost));
    assert_eq!(svc_dto.disk_usage_pct, Some(93.0));
    assert_eq!(svc_dto.health_grade, "D");
    let venv_dup = svc_dto
        .reclaim_opportunities
        .ai_venv_duplication
        .as_ref()
        .expect("expected ai_venv_duplication with 2x150MiB torch_cuda.dll venvs");
    assert_eq!(venv_dup.env_count, 2);
    assert!(venv_dup
        .environments
        .iter()
        .all(|e| e.venv_path.contains("%USERPROFILE%")));

    let svc_md_res = run_with_args(
        [
            "report",
            "C:",
            "--format",
            "markdown",
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
        ],
        &overrides,
    );
    assert_eq!(svc_md_res.exit_code, exit_codes::SUCCESS);
    assert!(svc_md_res.stdout.contains("跨项目重复 AI / CUDA 虚拟环境"));
    assert!(svc_md_res.stdout.contains("健康评级：`D`"));
    assert!(!svc_md_res.stdout.contains("SecretAlice"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn v2_ga_e2e_unity_package_cache_inspect_custom_onedrive_forbidden_override_and_sarif_subtypes() {
    use core_actions::{OneDriveAccountKind, OneDriveSyncRootInfo};
    use diskpulse_cli::agent_report::HealthReportDto;

    let root = temp_sandbox("v2_ga_e2e_unity_od_sarif");
    let data_dir = root.join("data");
    let user_rules_dir = data_dir.join("rules");
    let vol_d = root.join("vol_d");
    fs::create_dir_all(&user_rules_dir).unwrap();

    // Custom user YAML `safe` rule matching both a normal work cache AND two paths residing under
    // a custom non-profile OneDrive sync root (`D:\Sync\OneDrive - Contoso`): one >1 MiB (enters
    // `top_hotspots`) and one <1 MiB (only reachable via `safe_cache_items` if unguarded!).
    fs::write(
        user_rules_dir.join("user_custom.yaml"),
        r#"rules:
  - id: user-custom-cache
    name: 用户自定义构建缓存
    category: dev
    risk_level: safe
    match:
      paths:
        - "D:\\NormalAppCache"
        - "D:\\Sync\\OneDrive - Contoso\\AppCacheBig"
        - "D:\\Sync\\OneDrive - Contoso\\AppCacheSmall"
    explain:
      summary: "用户自定义缓存目录"
      impact: "可重建"
    actions:
      - type: quarantine
        label: "移入隔离区"
"#,
    )
    .unwrap();

    // 1. Custom OneDrive sync root contents (all delete-forbidden via PathGuard + sync_roots!)
    //    `AppCacheBig` is >= 85% of `OneDrive - Contoso` so hotspot penetration lands directly on
    //    `AppCacheBig` (triggering the `user-custom-cache` -> `user-custom-cache.forbidden` split),
    //    while `AppCacheSmall` stays < 1 MiB (testing `safe_cache_items` guardrail isolation).
    let od_big = vol_d.join(r"Sync\OneDrive - Contoso\AppCacheBig");
    let od_small = vol_d.join(r"Sync\OneDrive - Contoso\AppCacheSmall");
    let od_dormant_proj = vol_d.join(r"Sync\OneDrive - Contoso\OldWeb");
    let od_dormant_nm = od_dormant_proj.join("node_modules").join("lodash");
    let od_unity = vol_d.join(r"Sync\OneDrive - Contoso\CloudUnity");
    let od_unity_pc = od_unity.join(r"Library\PackageCache\com.unity.urp@14.0.10");
    fs::create_dir_all(&od_big).unwrap();
    fs::create_dir_all(&od_small).unwrap();
    fs::create_dir_all(&od_dormant_nm).unwrap();
    fs::create_dir_all(od_unity.join("Assets")).unwrap();
    fs::create_dir_all(od_unity.join("ProjectSettings")).unwrap();
    fs::create_dir_all(&od_unity_pc).unwrap();
    fs::write(od_big.join("big.bin"), vec![1u8; 40 * 1024 * 1024]).unwrap();
    fs::write(od_small.join("small.bin"), vec![2u8; 200 * 1024]).unwrap();
    fs::write(od_dormant_proj.join("package.json"), b"{\"name\":\"old\"}").unwrap();
    fs::write(od_dormant_proj.join("package-lock.json"), b"{}").unwrap();
    fs::write(od_dormant_nm.join("index.js"), vec![3u8; 2 * 1024 * 1024]).unwrap();
    fs::write(od_unity.join(r"Assets\Game.cs"), b"class Game {}").unwrap();
    fs::write(
        od_unity.join(r"ProjectSettings\ProjectVersion.txt"),
        b"m_EditorVersion: 2022.3.10f1",
    )
    .unwrap();
    fs::write(od_unity_pc.join("cloud.bin"), vec![4u8; 2 * 1024 * 1024]).unwrap();

    // 2. Normal top-level D: caches: NormalAppCache + Unity project (Library + Library\PackageCache)
    //    + Git `.worktrees` on the same volume to test polymorphic SARIF rule disambiguation.
    let normal_cache = vol_d.join("NormalAppCache");
    let unity_proj = vol_d.join("MyUnityGame");
    let unity_assets = unity_proj.join("Assets");
    let unity_ps = unity_proj.join("ProjectSettings");
    let unity_pkgs = unity_proj.join("Packages");
    let unity_us = unity_proj.join("UserSettings");
    let unity_art = unity_proj.join(r"Library\Artifacts");
    let unity_pc = unity_proj.join(r"Library\PackageCache\com.unity.urp@14.0.10");
    let git_wt = vol_d.join(r"MyRepo\.worktrees");
    fs::create_dir_all(&normal_cache).unwrap();
    fs::create_dir_all(&unity_assets).unwrap();
    fs::create_dir_all(&unity_ps).unwrap();
    fs::create_dir_all(&unity_pkgs).unwrap();
    fs::create_dir_all(&unity_us).unwrap();
    fs::create_dir_all(&unity_art).unwrap();
    fs::create_dir_all(&unity_pc).unwrap();
    fs::create_dir_all(&git_wt).unwrap();
    fs::write(normal_cache.join("ok.bin"), vec![5u8; 2 * 1024 * 1024]).unwrap();
    fs::write(unity_assets.join("Player.cs"), b"class Player {}").unwrap();
    fs::write(
        unity_ps.join("ProjectVersion.txt"),
        b"m_EditorVersion: 6000.0.1f1",
    )
    .unwrap();
    fs::write(unity_pkgs.join("manifest.json"), b"{}").unwrap();
    fs::write(unity_us.join("EditorUserSettings.asset"), b"yaml").unwrap();
    fs::write(unity_art.join("art.bin"), vec![6u8; 2 * 1024 * 1024]).unwrap();
    fs::write(unity_pc.join("urp.bin"), vec![7u8; 2 * 1024 * 1024]).unwrap();
    fs::write(git_wt.join("branch.bin"), vec![8u8; 2 * 1024 * 1024]).unwrap();

    // Advance clock by 120 days so `OldWeb\node_modules` qualifies as dormant by mtime.
    let now_plus_120d_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
        + 120 * 86_400_000;

    let data_arg = data_dir.to_string_lossy().into_owned();
    let rules_arg = rules_dir_path().to_string_lossy().into_owned();
    let walk_arg = vol_d.to_string_lossy().into_owned();
    let overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(r"C:\Users\SecretAlice")),
        env_context: Some(make_env(r"C:\Users\SecretAlice")),
        software_inventory: Some(InstalledSoftwareInventory::default()),
        lock_inspector: Some(Arc::new(MockLockInspector::unlocked())),
        onedrive_sync_roots: Some(vec![OneDriveSyncRootInfo {
            path: r"D:\Sync\OneDrive - Contoso".to_string(),
            canonical_path: r"d:\sync\onedrive - contoso".to_string(),
            account_kind: OneDriveAccountKind::Business,
            label: "OneDrive - Contoso".to_string(),
            source: "test_mock".to_string(),
            is_active_cloud_sync_root: true,
            provider_name: Some("OneDrive".to_string()),
            sync_root_file_id: None,
        }]),
        now_ms: Some(now_plus_120d_ms),
        ..CliRuntimeOverrides::default()
    };

    // A. `diskpulse-cli inspect` MUST classify BOTH `Library` AND `Library\PackageCache` directly,
    //    while returning `rule_match: null` on Unity source/config folders AND on OneDrive Unity!
    let insp_res = run_with_args(
        [
            "inspect",
            "--path",
            r"D:\MyUnityGame\Library",
            "--path",
            r"D:\MyUnityGame\Library\PackageCache",
            "--path",
            r"D:\MyUnityGame\Assets",
            "--path",
            r"D:\MyUnityGame\ProjectSettings",
            "--path",
            r"D:\MyUnityGame\Packages",
            "--path",
            r"D:\MyUnityGame\UserSettings",
            "--path",
            r"D:\Sync\OneDrive - Contoso\CloudUnity\Library\PackageCache",
            "--walk-dir",
            &walk_arg,
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        insp_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        insp_res.stderr
    );
    let insp_dto: InspectReportDto = serde_json::from_str(&insp_res.stdout).unwrap();
    assert_eq!(insp_dto.found_count, 7);

    let lib_rm = insp_dto.items[0]
        .evidence
        .as_ref()
        .unwrap()
        .rule_match
        .as_ref()
        .expect("inspect on MyUnityGame\\Library must hit structural fingerprint");
    assert_eq!(lib_rm.risk_hint, "migrate");
    assert!(lib_rm.name.contains("Library"));

    let pc_rm = insp_dto.items[1]
        .evidence
        .as_ref()
        .unwrap()
        .rule_match
        .as_ref()
        .expect("inspect on MyUnityGame\\Library\\PackageCache must hit PackageCache fingerprint");
    assert_eq!(pc_rm.risk_hint, "migrate");
    assert!(pc_rm.name.contains("PackageCache"));
    assert!(pc_rm
        .fingerprint_evidence
        .as_ref()
        .and_then(|e| e["matched_markers"].as_array())
        .is_some_and(|arr| arr
            .iter()
            .any(|v| v.as_str() == Some("Library/PackageCache"))));

    for (idx, item) in insp_dto.items.iter().enumerate().skip(2) {
        assert!(
            item.evidence.as_ref().unwrap().rule_match.is_none(),
            "inspect item[{idx}] ({}) MUST NOT match any cleanup/fingerprint rule",
            item.requested_path
        );
    }
    assert_eq!(
        insp_dto.items[6]
            .policy
            .as_ref()
            .unwrap()
            .delete_policy
            .as_str(),
        "forbidden"
    );

    // B. `report --json` must exclude ALL custom OneDrive paths (both >1MiB and <1MiB + dormant)
    //    from `reclaim_opportunities.safe_cache_items` / `dormant_items` AND not bucket them `safe`!
    let rep_json_res = run_with_args(
        [
            "report",
            "D:",
            "--walk-dir",
            &walk_arg,
            "--min-size-mb",
            "1",
            "--min-dormant-days",
            "30",
            "--json",
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
        ],
        &overrides,
    );
    assert_eq!(
        rep_json_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        rep_json_res.stderr
    );
    let rep_dto: HealthReportDto = serde_json::from_str(&rep_json_res.stdout).unwrap();
    assert_eq!(rep_dto.reclaim_opportunities.safe_cache_count, 1);
    assert_eq!(
        rep_dto.reclaim_opportunities.safe_cache_items[0].path,
        r"D:\NormalAppCache"
    );
    assert!(
        !rep_dto
            .reclaim_opportunities
            .safe_cache_items
            .iter()
            .any(|i| i.path.contains("OneDrive")),
        "custom OneDrive paths MUST NEVER enter safe_cache_items: {:?}",
        rep_dto.reclaim_opportunities.safe_cache_items
    );
    assert!(
        !rep_dto
            .reclaim_opportunities
            .dormant_items
            .iter()
            .any(|i| i.artifact_path.contains("OneDrive")),
        "custom OneDrive dormant artifacts MUST NEVER enter dormant_items: {:?}",
        rep_dto.reclaim_opportunities.dormant_items
    );
    let safe_bucket = rep_dto
        .risk_breakdown
        .iter()
        .find(|b| b.risk_hint == "safe")
        .expect("safe bucket present for NormalAppCache");
    assert_eq!(
        safe_bucket.count, 1,
        "OneDrive-forbidden custom safe rules must not be counted in risk_breakdown 'safe': {:?}",
        rep_dto.risk_breakdown
    );
    assert!(
        rep_dto
            .risk_breakdown
            .iter()
            .any(|b| b.risk_hint == "forbidden" && b.count >= 2),
        "OneDrive-forbidden custom safe rules must be reclassified under 'forbidden': {:?}",
        rep_dto.risk_breakdown
    );

    // C. `preflight --profile all --json` also excludes custom OneDrive safe_cache & dormant items
    let pre_res = run_with_args(
        [
            "preflight",
            "--volume",
            "D:",
            "--profile",
            "all",
            "--walk-dir",
            &walk_arg,
            "--min-dormant-days",
            "30",
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
            "--json",
        ],
        &overrides,
    );
    assert_eq!(
        pre_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        pre_res.stderr
    );
    let pre_dto: PreflightReport = serde_json::from_str(&pre_res.stdout).unwrap();
    assert_eq!(pre_dto.safe_cache_count, 1);
    assert!(
        !pre_dto
            .safe_cache_items
            .iter()
            .any(|i| i.path.contains("OneDrive")),
        "preflight MUST NEVER list OneDrive paths as safe_cache_items"
    );
    assert!(
        !pre_dto
            .dormant_items
            .iter()
            .any(|i| i.artifact_path.contains("OneDrive")),
        "preflight MUST NEVER list OneDrive paths as dormant_items"
    );

    // D. End-to-end `report --sarif`:
    //    1. `user-custom-cache` splits cleanly into `user-custom-cache` (`safe`) and
    //       `user-custom-cache.forbidden` (`forbidden`, `note`) with zero leakage of `AppCacheSmall`.
    //    2. Unity `Library` and Git `.worktrees` emit TWO distinct SARIF rules without hijacking.
    //    3. Every rule & result satisfies OASIS SARIF 2.1.0 structural invariants.
    let sarif_res = run_with_args(
        [
            "report",
            "D:",
            "--walk-dir",
            &walk_arg,
            "--min-size-mb",
            "1",
            "--min-dormant-days",
            "30",
            "--sarif",
            "--data-dir",
            &data_arg,
            "--rules-dir",
            &rules_arg,
        ],
        &overrides,
    );
    assert_eq!(
        sarif_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        sarif_res.stderr
    );
    let sarif: serde_json::Value = serde_json::from_str(&sarif_res.stdout).unwrap();
    assert_eq!(sarif["version"].as_str(), Some("2.1.0"));
    let run = &sarif["runs"][0];
    let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
    let results = run["results"].as_array().unwrap();

    let find_rule = |id: &str| {
        rules
            .iter()
            .find(|r| r["id"].as_str() == Some(id))
            .unwrap_or_else(|| panic!("missing SARIF rule '{id}' in {rules:?}"))
    };

    let r_normal = find_rule("user-custom-cache");
    assert_eq!(r_normal["properties"]["risk_hint"].as_str(), Some("safe"));
    let r_forbid = find_rule("user-custom-cache.forbidden");
    assert_eq!(
        r_forbid["properties"]["risk_hint"].as_str(),
        Some("forbidden")
    );
    assert_eq!(
        r_forbid["defaultConfiguration"]["level"].as_str(),
        Some("note")
    );

    let r_unity = find_rule(
        "diskpulse.structural_fingerprint.workspace_temp_and_caches.unity_library.dev.migrate",
    );
    assert!(r_unity["name"].as_str().unwrap().contains("Unity"));
    let r_wt = find_rule(
        "diskpulse.structural_fingerprint.workspace_temp_and_caches.git_worktrees.dev.migrate",
    );
    assert!(r_wt["name"].as_str().unwrap().contains("Worktree"));

    // `AppCacheSmall` (<1MiB under OneDrive) must NEVER appear as a `safe` SARIF finding!
    assert!(
        !results.iter().any(|r| {
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .is_some_and(|u| u.contains("AppCacheSmall"))
        }),
        "sub-threshold OneDrive path AppCacheSmall must never leak into SARIF results: {results:?}"
    );

    // Every result's `ruleIndex`, `ruleId`, `risk_hint`, `level`, and `uri` must be valid & aligned.
    for res in results {
        let rid = res["ruleId"].as_str().unwrap();
        let ridx = res["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(rules[ridx]["id"].as_str(), Some(rid));
        assert_eq!(
            rules[ridx]["properties"]["risk_hint"].as_str(),
            res["properties"]["risk_hint"].as_str(),
            "rule/result risk_hint mismatch for '{rid}'"
        );
        let level = res["level"].as_str().unwrap();
        assert!(matches!(level, "none" | "note" | "warning" | "error"));
        let uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .unwrap();
        assert!(uri.starts_with("file:///D:/"), "expected D: URI, got {uri}");
        assert!(!uri.contains(' '), "unencoded space in URI: {uri}");
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn codex_r1_report_redacts_hotspot_rule_name_preserves_multiuser_sarif_guards_ai_venv_and_is_strictly_read_only(
) {
    use core_mft::{
        build_tree_from_mft, FileNameAttr, FileNameNamespace, FileReference, MftRecord,
        FILE_ATTR_DIRECTORY, FRN_ROOT_DIR,
    };
    use diskpulse_cli::agent_report::HealthReportDto;

    let root = temp_sandbox("codex_r1_report_guardrails");
    let nonexistent_data_dir = root.join("never_created_data_dir");
    let existing_data_dir = root.join("existing_data_dir");
    let user_rules_dir = existing_data_dir.join("rules");
    fs::create_dir_all(&user_rules_dir).unwrap();

    // Custom user rule whose `name` and `explain` intentionally embed personal paths,
    // targeting `Example\Cache` across multiple users (`SecretAlice` and `SecretBob`).
    let custom_yaml = r#"
rules:
  - id: user-leak-probe-cache
    name: '私有项目缓存 C:\Users\SecretAlice\Projects\private'
    category: dev
    risk_level: safe
    match:
      paths:
        - 'C:\Users\*\AppData\Local\Example\Cache'
    explain:
      summary: '来自 C:\Users\SecretAlice\Projects\private 的测试缓存'
      impact: '仅用于验证默认脱敏不会泄漏热点规则名称'
    actions:
      - type: quarantine
        label: '移入隔离区'
"#;
    fs::write(user_rules_dir.join("custom.yaml"), custom_yaml).unwrap();

    // 1. P2 #6: Running `report --walk-dir` AND `report --from-snapshot` against a non-existent
    //    `--data-dir` MUST be 100% read-only: never create the directory or `diskpulse.db`!
    let walk_fixture = root.join("walk_fixture");
    fs::create_dir_all(&walk_fixture).unwrap();
    fs::write(walk_fixture.join("sample.bin"), vec![1u8; 64 * 1024]).unwrap();

    let ro_data_arg = nonexistent_data_dir.to_string_lossy().into_owned();
    let walk_arg = walk_fixture.to_string_lossy().into_owned();
    let rules_arg = rules_dir_path().to_string_lossy().into_owned();
    let base_overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(r"C:\Users\SecretAlice")),
        env_context: Some(make_env(r"C:\Users\SecretAlice")),
        software_inventory: Some(InstalledSoftwareInventory::default()),
        lock_inspector: Some(Arc::new(MockLockInspector::unlocked())),
        onedrive_sync_roots: Some(Vec::new()),
        ..CliRuntimeOverrides::default()
    };

    let ro_walk_res = run_with_args(
        [
            "report",
            "C:",
            "--walk-dir",
            &walk_arg,
            "--json",
            "--data-dir",
            &ro_data_arg,
            "--rules-dir",
            &rules_arg,
        ],
        &base_overrides,
    );
    assert_eq!(
        ro_walk_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        ro_walk_res.stderr
    );
    assert!(
        !nonexistent_data_dir.exists(),
        "read-only `report --walk-dir` must NEVER create missing --data-dir"
    );
    assert!(
        !nonexistent_data_dir.join("diskpulse.db").exists(),
        "read-only `report --walk-dir` must NEVER create diskpulse.db"
    );

    let ro_snap_res = run_with_args(
        [
            "report",
            "C:",
            "--from-snapshot",
            "--json",
            "--data-dir",
            &ro_data_arg,
            "--rules-dir",
            &rules_arg,
        ],
        &base_overrides,
    );
    assert_eq!(
        ro_snap_res.exit_code,
        exit_codes::LOCK_BUSY_OR_UNAVAILABLE,
        "missing snapshot DB must return LOCK_BUSY_OR_UNAVAILABLE without creating DB"
    );
    assert!(
        !nonexistent_data_dir.exists() && !nonexistent_data_dir.join("diskpulse.db").exists(),
        "read-only `report --from-snapshot` must NEVER create missing --data-dir or diskpulse.db"
    );

    // 2. Build a synthetic live volume tree containing:
    //    - Multi-user caches (`SecretAlice` & `SecretBob`) matching `user-leak-probe-cache`
    //      (tests P1 #3 rule name redaction AND P2 #4 multi-user SARIF zero-drop dedup)
    //    - Two localized 150 MiB `.venv\Lib\torch_cuda.dll` dirs inside active OneDrive root
    //      `C:\CloudSync` (tests P2 #5 AI venv OneDrive guardrail in BOTH `report` and `preflight`)
    let mk_fn = |parent: u64, name: &str| FileNameAttr {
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
    let mk_dir = |frn: u64, parent: u64, name: &str| MftRecord {
        frn,
        sequence_number: 1,
        is_directory: true,
        is_meta: false,
        file_attributes: FILE_ATTR_DIRECTORY,
        created_time: 0,
        modified_time: 0,
        hard_link_count: 1,
        reparse_tag: None,
        names: vec![mk_fn(parent, name)],
        streams: vec![],
        allocated_size: 0,
        logical_size: 0,
        is_compressed_or_sparse: false,
        merged_extension_count: 0,
    };
    let mk_file = |frn: u64, parent: u64, name: &str, size: u64| MftRecord {
        frn,
        sequence_number: 1,
        is_directory: false,
        is_meta: false,
        file_attributes: 0,
        created_time: 0,
        modified_time: 0,
        hard_link_count: 1,
        reparse_tag: None,
        names: vec![mk_fn(parent, name)],
        streams: vec![],
        allocated_size: size,
        logical_size: size,
        is_compressed_or_sparse: false,
        merged_extension_count: 0,
    };

    let records = vec![
        mk_dir(10, FRN_ROOT_DIR, "Users"),
        // Alice
        mk_dir(11, 10, "SecretAlice"),
        mk_dir(12, 11, "AppData"),
        mk_dir(13, 12, "Local"),
        mk_dir(14, 13, "Example"),
        mk_dir(15, 14, "Cache"),
        mk_file(16, 15, "alice.bin", 30 * 1024 * 1024),
        // Bob (same relative path as Alice!)
        mk_dir(21, 10, "SecretBob"),
        mk_dir(22, 21, "AppData"),
        mk_dir(23, 22, "Local"),
        mk_dir(24, 23, "Example"),
        mk_dir(25, 24, "Cache"),
        mk_file(26, 25, "bob.bin", 20 * 1024 * 1024),
        // Active OneDrive custom sync root containing two 150 MiB AI `.venv`s
        mk_dir(30, FRN_ROOT_DIR, "CloudSync"),
        mk_dir(31, 30, "A"),
        mk_dir(32, 31, ".venv"),
        mk_dir(33, 32, "Lib"),
        mk_file(34, 33, "torch_cuda.dll", 150 * 1024 * 1024),
        mk_dir(35, 30, "B"),
        mk_dir(36, 35, ".venv"),
        mk_dir(37, 36, "Lib"),
        mk_file(38, 37, "torch_cuda.dll", 150 * 1024 * 1024),
    ];
    let svc_tree = build_tree_from_mft("C:", &records).unwrap();
    let file_alloc = svc_tree.stats().file_allocated;
    let total_cap = 500 * 1024 * 1024 * 1024u64;
    let total_used = 150 * 1024 * 1024 * 1024u64;
    let free_bytes = total_cap - total_used;
    let ghost = VolumeSummary::compute_ghost_bytes(total_used, file_alloc);
    let summary = VolumeSummary {
        volume: "C:".to_string(),
        label: Some("System".to_string()),
        filesystem: Some("NTFS".to_string()),
        scan_mode: ScanMode::MftRaw,
        total_capacity: total_cap,
        free_bytes,
        total_used,
        file_allocated: file_alloc,
        ghost_bytes: ghost,
        meta_file_bytes: 0,
        total_files: svc_tree.root().file_count,
        total_dirs: svc_tree.root().dir_count,
        scanned_at: 1_765_500_000_000,
        scan_duration_ms: 12,
        ghost_breakdown: GhostBreakdown::from_ghost_and_vss(ghost, None),
        system_highlights: Vec::new(),
    };

    // Also persist a snapshot in `existing_data_dir` to verify read-only DB open still reads it.
    let data_res = DataDirResolution {
        root: existing_data_dir.clone(),
        mode: DataDirMode::Portable,
        portable_candidate: existing_data_dir.clone(),
        fallback_reason: None,
    };
    {
        let mut snap_store = SnapshotStore::open_in_data_dir(&data_res).unwrap();
        let meta = core_protocol::SnapshotMeta::from_volume_summary(
            "snap_codex_r1_001".to_string(),
            SnapshotTrigger::Manual,
            r"基线 C:\Users\SecretAlice\Baseline".to_string(),
            &summary,
        );
        snap_store
            .save_directory_tree(meta, &svc_tree, &PruneOptions::default())
            .unwrap();
    }

    let overrides = CliRuntimeOverrides {
        user_context: Some(make_user_context(r"C:\Users\SecretAlice")),
        env_context: Some(make_env(r"C:\Users\SecretAlice")),
        software_inventory: Some(InstalledSoftwareInventory::default()),
        lock_inspector: Some(Arc::new(MockLockInspector::unlocked())),
        onedrive_sync_roots: Some(vec![OneDriveSyncRootInfo {
            path: r"C:\CloudSync".to_string(),
            canonical_path: r"c:\cloudsync".to_string(),
            account_kind: OneDriveAccountKind::Business,
            label: "OneDrive - CloudSync".to_string(),
            source: "test_mock".to_string(),
            is_active_cloud_sync_root: true,
            provider_name: Some("OneDrive".to_string()),
            sync_root_file_id: None,
        }]),
        service_backend: Some(Arc::new(MockLiveServiceBackend {
            summary: summary.clone(),
            binary_tree: encode_tree_binary(&svc_tree).unwrap(),
            node_count: svc_tree.len() as u32,
        })),
        ..CliRuntimeOverrides::default()
    };

    let existing_data_arg = existing_data_dir.to_string_lossy().into_owned();

    // A. Default-redacted JSON report:
    //    - ZERO leakage of `SecretAlice` / `SecretBob` (including custom rule name & snapshot label)
    //    - `latest_snapshot` still loaded via read-only SQLite open
    //    - `ai_venv_duplication` is `None` because both `.venv`s are under active OneDrive `C:\CloudSync`
    let json_res = run_with_args(
        [
            "report",
            "C:",
            "--min-size-mb",
            "10",
            "--json",
            "--data-dir",
            &existing_data_arg,
            "--rules-dir",
            &rules_arg,
        ],
        &overrides,
    );
    assert_eq!(
        json_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        json_res.stderr
    );
    assert!(
        !json_res.stdout.contains("SecretAlice") && !json_res.stdout.contains("SecretBob"),
        "default redacted JSON report leaked username (rule name / path):\n{}",
        json_res.stdout
    );
    let dto: HealthReportDto = serde_json::from_str(&json_res.stdout).unwrap();
    assert!(dto.paths_redacted);
    assert!(dto.latest_snapshot.is_some());
    assert!(
        !dto.latest_snapshot
            .as_ref()
            .unwrap()
            .label
            .contains("SecretAlice"),
        "snapshot label must be redacted"
    );
    assert!(
        dto.reclaim_opportunities.ai_venv_duplication.is_none(),
        "OneDrive-protected `.venv`s must NEVER populate ai_venv_duplication in report"
    );
    let hotspot_rule_hits: Vec<_> = dto
        .top_hotspots
        .iter()
        .filter(|h| {
            h.evidence
                .rule_match
                .as_ref()
                .and_then(|r| r.rule_id.as_deref())
                == Some("user-leak-probe-cache")
        })
        .collect();
    assert_eq!(
        hotspot_rule_hits.len(),
        2,
        "both Alice and Bob caches must appear in top_hotspots"
    );
    for h in &hotspot_rule_hits {
        let rname = &h.evidence.rule_match.as_ref().unwrap().name;
        assert!(
            rname.contains("%USERPROFILE%") && !rname.contains("SecretAlice"),
            "hotspot rule_match.name must be redacted, got: {rname}"
        );
    }

    // B. Default-redacted Markdown report: ZERO username leak in rule name column!
    let md_res = run_with_args(
        [
            "report",
            "C:",
            "--min-size-mb",
            "10",
            "--format",
            "markdown",
            "--data-dir",
            &existing_data_arg,
            "--rules-dir",
            &rules_arg,
        ],
        &overrides,
    );
    assert_eq!(md_res.exit_code, exit_codes::SUCCESS);
    assert!(
        !md_res.stdout.contains("SecretAlice") && !md_res.stdout.contains("SecretBob"),
        "default redacted Markdown report leaked username:\n{}",
        md_res.stdout
    );

    // C. Default-redacted SARIF 2.1.0 report:
    //    - ZERO username leak in rule names / descriptions / locations
    //    - BOTH Alice's and Bob's findings are preserved (NOT silently dropped after redaction!)
    //    - Distinct `partialFingerprints["diskpulsePathHash/v1"]` and distinct anonymous `uriBaseId`
    //      (`USERPROFILE` and `USERPROFILE_2`, both declared in `originalUriBaseIds`)
    let sarif_res = run_with_args(
        [
            "report",
            "C:",
            "--min-size-mb",
            "10",
            "--format",
            "sarif",
            "--data-dir",
            &existing_data_arg,
            "--rules-dir",
            &rules_arg,
        ],
        &overrides,
    );
    assert_eq!(sarif_res.exit_code, exit_codes::SUCCESS);
    assert!(
        !sarif_res.stdout.contains("SecretAlice") && !sarif_res.stdout.contains("SecretBob"),
        "default redacted SARIF report leaked username:\n{}",
        sarif_res.stdout
    );
    let sarif: serde_json::Value = serde_json::from_str(&sarif_res.stdout).unwrap();
    let run = &sarif["runs"][0];
    let results = run["results"].as_array().unwrap();
    let multi_user_hits: Vec<_> = results
        .iter()
        .filter(|r| r["ruleId"].as_str() == Some("user-leak-probe-cache"))
        .collect();
    assert_eq!(
        multi_user_hits.len(),
        2,
        "SARIF must preserve BOTH Alice and Bob findings without post-redaction collision drop: {results:?}"
    );
    let fp0 = multi_user_hits[0]["partialFingerprints"]["diskpulsePathHash/v1"]
        .as_str()
        .unwrap();
    let fp1 = multi_user_hits[1]["partialFingerprints"]["diskpulsePathHash/v1"]
        .as_str()
        .unwrap();
    assert_ne!(
        fp0, fp1,
        "distinct users must have distinct SARIF fingerprints"
    );
    let base0 = multi_user_hits[0]["locations"][0]["physicalLocation"]["artifactLocation"]
        ["uriBaseId"]
        .as_str()
        .unwrap();
    let base1 = multi_user_hits[1]["locations"][0]["physicalLocation"]["artifactLocation"]
        ["uriBaseId"]
        .as_str()
        .unwrap();
    assert_ne!(
        base0, base1,
        "distinct user roots must get distinct anonymous uriBaseIds"
    );
    let orig_bases = run["originalUriBaseIds"].as_object().unwrap();
    assert!(orig_bases.contains_key(base0));
    assert!(orig_bases.contains_key(base1));
    assert!(orig_bases.contains_key("USERPROFILE"));
    assert!(orig_bases.contains_key("USERPROFILE_2"));

    // D. `preflight --profile all --json` must ALSO suppress OneDrive-protected AI `.venv`s.
    let preflight_res = run_with_args(
        [
            "preflight",
            "C:",
            "--profile",
            "all",
            "--json",
            "--data-dir",
            &existing_data_arg,
            "--rules-dir",
            &rules_arg,
        ],
        &overrides,
    );
    assert_eq!(
        preflight_res.exit_code,
        exit_codes::SUCCESS,
        "stderr={}",
        preflight_res.stderr
    );
    let preflight_dto: PreflightReport = serde_json::from_str(&preflight_res.stdout).unwrap();
    assert!(
        preflight_dto.ai_venv_duplication.is_none(),
        "OneDrive-protected `.venv`s must NEVER populate ai_venv_duplication in preflight"
    );

    let _ = fs::remove_dir_all(&root);
}
