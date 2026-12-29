//! End-to-end integration tests for `diskpulse-cli` (`E6.5b`, Spec 10 §7.1–§7.2).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use core_actions::{
    build_validated_autopilot_schedule, AutopilotFileLock, AutopilotLedgerStore,
    AutopilotScheduleConfig, AutopilotScheduleDraft, AutopilotScheduleKind, AutopilotScheduleMode,
    MockLockInspector, MockVolumeProbe, VolumeCandidate,
};
use core_mft::{walk_directory_tree, WalkOptions};
use core_protocol::{
    DataDirMode, DataDirResolution, PrivilegedBackend, SnapshotMeta, SnapshotTrigger, UserContext,
};
use core_rules::EnvContext;
use core_snapshot::{PruneOptions, SnapshotStore};
use diskpulse_cli::engine::CliRuntimeOverrides;
use diskpulse_cli::{exit_codes, run_with_args};
use diskpulse_service::{
    collect_current_user_context, run_pipe_server_with_handle, ClientImagePolicy,
    DirectProcessServiceVerifier, ServiceDataPaths, ServiceServerConfig, WindowsServiceBackend,
    WindowsServiceClientConfig,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct SandboxDir {
    path: PathBuf,
}

impl SandboxDir {
    fn new(label: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "diskpulse_cli_e65b_{label}_{}_{}",
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create sandbox dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SandboxDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn repo_rules_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .join("rules")
}

fn drive_letter_of(path: &Path) -> String {
    let s = path.to_string_lossy();
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' {
        format!("{}:", (bytes[0] as char).to_ascii_uppercase())
    } else {
        "C:".to_string()
    }
}

fn alt_drive_for(src_vol: &str) -> String {
    if src_vol.eq_ignore_ascii_case("D:") {
        "E:".to_string()
    } else {
        "D:".to_string()
    }
}

fn make_data_dir_res(dir: &Path) -> DataDirResolution {
    DataDirResolution {
        root: dir.to_path_buf(),
        mode: DataDirMode::Portable,
        portable_candidate: dir.to_path_buf(),
        fallback_reason: None,
    }
}

fn write_file_of_size(path: &Path, bytes: usize, fill: u8) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, vec![fill; bytes]).unwrap();
}

#[test]
fn cli_binary_embeds_as_invoker_manifest_version_stamp_and_runs_help() {
    let exe_path = PathBuf::from(env!("CARGO_BIN_EXE_diskpulse-cli"));
    assert!(exe_path.is_file(), "diskpulse-cli.exe should be built");

    let bytes = fs::read(&exe_path).expect("read diskpulse-cli.exe");
    let utf8_view = String::from_utf8_lossy(&bytes);
    let expected_stamp = format!("DISKPULSE_BUILD_VERSION={}", env!("CARGO_PKG_VERSION"));
    assert!(
        utf8_view.contains(&expected_stamp),
        "binary must embed build version stamp '{expected_stamp}'"
    );

    #[cfg(windows)]
    {
        // Same audit invariants enforced by scripts/package-portable.ps1
        assert!(
            utf8_view.contains(r#"level="asInvoker""#),
            "diskpulse-cli.exe must embed explicit asInvoker requestedExecutionLevel manifest"
        );
        assert!(
            !utf8_view.contains("requireAdministrator") && !utf8_view.contains("highestAvailable"),
            "diskpulse-cli.exe must NEVER embed elevated requestedExecutionLevel"
        );
    }

    let out = Command::new(&exe_path)
        .arg("--version")
        .output()
        .expect("spawn diskpulse-cli --version");
    assert_eq!(out.status.code(), Some(exit_codes::SUCCESS));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(env!("CARGO_PKG_VERSION")));

    let bad = Command::new(&exe_path)
        .arg("nonexistent-subcommand")
        .output()
        .expect("spawn diskpulse-cli invalid subcommand");
    assert_eq!(bad.status.code(), Some(exit_codes::INVALID_ARGS));
}

#[test]
fn cli_exit_codes_argument_validation_and_apply_without_hash_denied() {
    let overrides = CliRuntimeOverrides::default();

    // Missing --volume on preflight => exit code 2 (INVALID_ARGS)
    let r1 = run_with_args(["preflight"], &overrides);
    assert_eq!(r1.exit_code, exit_codes::INVALID_ARGS);

    // Mutually exclusive --dry-run and --apply => exit code 2
    let r2 = run_with_args(
        ["schedule", "run", "--id", "sched-1", "--dry-run", "--apply"],
        &overrides,
    );
    assert_eq!(r2.exit_code, exit_codes::INVALID_ARGS);

    // --apply without --confirm-policy-hash => exit code 3 (POLICY_OR_GUARD_DENIED)
    let r3 = run_with_args(
        ["schedule", "run", "--id", "sched-1", "--apply"],
        &overrides,
    );
    assert_eq!(r3.exit_code, exit_codes::POLICY_OR_GUARD_DENIED);
}

#[test]
fn cli_preflight_read_only_formats_redaction_output_and_snapshot() {
    let sandbox = SandboxDir::new("preflight");
    let data_dir = sandbox.path().join("data");
    let walk_root = sandbox.path().join("scan_root");
    let vol = drive_letter_of(&walk_root);

    // Build a realistic user profile inside walk_root for safe-cache + duplicate + dormant hits.
    let fake_profile = walk_root.join("Users").join("AliceTester");
    let npm_cache = fake_profile.join("AppData").join("Local").join("npm-cache");
    write_file_of_size(&npm_cache.join("pkg-a.tgz"), 128 * 1024, 0x11);

    // Two identical files >= 1 MiB for duplicate detection
    let dup1 = fake_profile.join("Downloads").join("report-copy-1.bin");
    let dup2 = fake_profile.join("Videos").join("report-copy-2.bin");
    write_file_of_size(&dup1, 1024 * 1024 + 4096, 0x42);
    write_file_of_size(&dup2, 1024 * 1024 + 4096, 0x42);

    let mut env = EnvContext::new();
    env.set("USERPROFILE", fake_profile.display().to_string());
    env.set(
        "LOCALAPPDATA",
        fake_profile
            .join("AppData")
            .join("Local")
            .display()
            .to_string(),
    );
    env.set(
        "APPDATA",
        fake_profile
            .join("AppData")
            .join("Roaming")
            .display()
            .to_string(),
    );
    let user_ctx = UserContext {
        username: Some("AliceTester".to_string()),
        user_sid: "S-1-5-21-1000-2000-3000-1001".to_string(),
        user_profile: fake_profile.display().to_string(),
        local_app_data: fake_profile
            .join("AppData")
            .join("Local")
            .display()
            .to_string(),
        user_env_overrides: BTreeMap::new(),
    };

    let overrides = CliRuntimeOverrides {
        user_context: Some(user_ctx),
        env_context: Some(env),
        ..CliRuntimeOverrides::default()
    };

    // 1. JSON preflight with --redact-paths and --output
    let out_file = sandbox.path().join("report.json");
    let res = run_with_args(
        [
            "preflight",
            "--volume",
            &vol,
            "--profile",
            "all",
            "--walk-dir",
            &walk_root.display().to_string(),
            "--format",
            "json",
            "--redact-paths",
            "--output",
            &out_file.display().to_string(),
            "--data-dir",
            &data_dir.display().to_string(),
            "--rules-dir",
            &repo_rules_dir().display().to_string(),
        ],
        &overrides,
    );
    assert_eq!(res.exit_code, exit_codes::SUCCESS, "stderr: {}", res.stderr);
    assert!(out_file.is_file());
    let json_val: serde_json::Value = serde_json::from_str(&res.stdout).expect("valid json");
    assert_eq!(json_val["read_only"], true);
    assert_eq!(json_val["paths_redacted"], true);
    assert!(
        !res.stdout.contains("AliceTester"),
        "--redact-paths must strip username from preflight output: {}",
        res.stdout
    );

    // 2. Markdown & table formats
    let md = run_with_args(
        [
            "preflight",
            "--volume",
            &vol,
            "--profile",
            "safe-cache",
            "--walk-dir",
            &walk_root.display().to_string(),
            "--format",
            "markdown",
            "--data-dir",
            &data_dir.display().to_string(),
            "--rules-dir",
            &repo_rules_dir().display().to_string(),
        ],
        &overrides,
    );
    assert_eq!(md.exit_code, exit_codes::SUCCESS);
    assert!(md.stdout.contains("# DiskPulse 只读预检报告"));

    // 3. --from-snapshot mode (persist a real snapshot first)
    let tree = walk_directory_tree(&walk_root, &vol, &WalkOptions::default()).unwrap();
    let dd = make_data_dir_res(&data_dir);
    let mut snap_store = SnapshotStore::open_in_data_dir(&dd).unwrap();
    let meta = SnapshotMeta {
        id: "snap-cli-1".to_string(),
        volume: vol.clone(),
        created_at: 1_765_000_000_000,
        trigger_type: SnapshotTrigger::Manual,
        label: "test".to_string(),
        total_used: tree.stats().file_allocated,
        file_allocated: tree.stats().file_allocated,
        ghost_bytes: 0,
        is_pinned: false,
    };
    snap_store
        .save_directory_tree(meta, &tree, &PruneOptions::default())
        .unwrap();

    let snap_res = run_with_args(
        [
            "preflight",
            "--volume",
            &vol,
            "--profile",
            "safe-cache",
            "--from-snapshot",
            "--format",
            "json",
            "--data-dir",
            &data_dir.display().to_string(),
            "--rules-dir",
            &repo_rules_dir().display().to_string(),
        ],
        &overrides,
    );
    assert_eq!(
        snap_res.exit_code,
        exit_codes::SUCCESS,
        "stderr: {}",
        snap_res.stderr
    );
    let snap_json: serde_json::Value = serde_json::from_str(&snap_res.stdout).unwrap();
    assert_eq!(snap_json["tree_source"], "snapshot:snap-cli-1");

    // Confirm 100% read-only: files still exist intact!
    assert!(npm_cache.join("pkg-a.tgz").is_file());
    assert!(dup1.is_file());
    assert!(dup2.is_file());
}

#[cfg(windows)]
#[test]
fn cli_preflight_connects_to_service_readonly_over_real_named_pipe() {
    let sandbox = SandboxDir::new("svc_pipe");
    let data_dir = sandbox.path().join("data");
    let walk_root = sandbox.path().join("vol_root");
    write_file_of_size(&walk_root.join("sample.bin"), 64 * 1024, 0x55);

    let user_ctx = collect_current_user_context().expect("current user context");
    let pipe_name = format!(
        r"\\.\pipe\DiskPulse.Test.CliE65b.{}.{}",
        std::process::id(),
        TEST_SEQ.fetch_add(1, Ordering::Relaxed)
    );

    let server_cfg = ServiceServerConfig {
        pipe_name: pipe_name.clone(),
        allowed_sids: vec![user_ctx.user_sid.clone()],
        image_policy: ClientImagePolicy::AllowCurrentProcessAsCliForTest,
        data_paths: ServiceDataPaths::from_root(sandbox.path().join("svc_data")),
        enforce_data_acl: false,
        max_instances: 2,
        watched_volumes: vec!["C:".to_string()],
        surge_rules: core_protocol::SurgeDetectionConfig::default(),
        enable_usn_journal_if_inactive: false,
        persist_config_updates: false,
        start_usn_monitor: false,
        pinned_client_pid: None,
    };
    let handle = run_pipe_server_with_handle(server_cfg).expect("start test pipe server");

    let verifier = Arc::new(DirectProcessServiceVerifier::new(
        pipe_name.clone(),
        std::process::id(),
        std::env::current_exe().unwrap(),
    ));
    let backend: Arc<dyn PrivilegedBackend> = Arc::new(WindowsServiceBackend::with_verifier(
        WindowsServiceClientConfig::default(),
        verifier,
    ));

    // Verify CLI role can Ping (read-only) and is hard-blocked on any write/privileged RPC!
    assert!(backend.ping(&user_ctx).is_ok());
    let write_err = backend
        .execute_command_template(&user_ctx, r#"{"template_id":"empty_recycle_bin"}"#, false)
        .expect_err("CLI role must be hard-denied on mutating RPC");
    assert!(
        write_err.message.contains("cli_readonly_access_denied"),
        "unexpected error: {write_err}"
    );

    // Stop server and verify offline service cleanly returns exit code 4
    let _ = backend.shutdown();
    let _ = handle.stop();

    let offline_overrides = CliRuntimeOverrides {
        user_context: Some(user_ctx),
        service_backend: Some(backend),
        ..CliRuntimeOverrides::default()
    };
    let offline_res = run_with_args(
        [
            "preflight",
            "--volume",
            "C:",
            "--profile",
            "safe-cache",
            "--data-dir",
            &data_dir.display().to_string(),
        ],
        &offline_overrides,
    );
    assert_eq!(
        offline_res.exit_code,
        exit_codes::LOCK_BUSY_OR_UNAVAILABLE,
        "offline service without --from-snapshot/--fallback must exit 4"
    );
}

#[test]
fn cli_schedule_validate_tamper_lock_busy_single_drive_and_apply_cross_drive() {
    let sandbox = SandboxDir::new("schedule");
    let data_dir = sandbox.path().join("data");
    let dd = make_data_dir_res(&data_dir);
    let _walk_root = sandbox.path().join("vol_root");
    let quarantine_root = sandbox.path().join("cross_quarantine");
    fs::create_dir_all(&quarantine_root).unwrap();

    // Put a real safe cache target on disk with an absolute path matching our walk volume
    // Note: when scanning `walk_root` with volume = drive_letter_of(&walk_root), `tree.full_path`
    // joins `<VOL>\...`. For real on-disk quarantine of the exact `tree.full_path`, we place a
    // user rule targeting the exact sandbox directory under `<VOL>\...`!
    // Wait: `walk_directory_tree(&walk_root, &vol, ...)` produces paths like `C:\sub\...` relative
    // to `walk_root`, NOT `C:\Users\...\Temp\...`. To test real end-to-end quarantine on Windows
    // where `tree.full_path` equals the real disk path, we pass `walk_root` and also write a
    // matching snapshot whose full path IS the real sandbox path!
    let real_cache_dir = sandbox.path().join("RealSafeCache");
    let real_cache_file = real_cache_dir.join("blob.cache");
    write_file_of_size(&real_cache_file, 64 * 1024, 0xAB);
    let real_vol = drive_letter_of(&real_cache_dir);
    let other_vol = alt_drive_for(&real_vol);

    // Create a custom user rule matching `real_cache_dir` as `RiskLevel::Safe` (`dev`)
    let user_rules_dir = dd.user_rules_dir();
    fs::create_dir_all(&user_rules_dir).unwrap();
    let custom_rule_yaml = format!(
        r#"rules:
  - id: test-cli-safe-cache
    name: CLI Test Safe Cache
    category: dev
    risk_level: safe
    match:
      paths:
        - '{}'
    explain:
      summary: Sandbox test safe cache
      impact: Rebuildable test data
    actions:
      - type: quarantine
        label: "移入隔离区清理"
"#,
        real_cache_dir.display()
    );
    fs::write(user_rules_dir.join("test_cli.yaml"), custom_rule_yaml).unwrap();

    // Save a snapshot containing the exact ancestor chain to `real_cache_dir`
    let mut snap_store = SnapshotStore::open_in_data_dir(&dd).unwrap();
    let snap_nodes = build_snapshot_nodes_for_real_path(&real_vol, &real_cache_dir, 64 * 1024);
    let meta = SnapshotMeta {
        id: "snap-sched-1".to_string(),
        volume: real_vol.clone(),
        created_at: 1_765_000_000_000,
        trigger_type: SnapshotTrigger::Manual,
        label: "s1".to_string(),
        total_used: 64 * 1024,
        file_allocated: 64 * 1024,
        ghost_bytes: 0,
        is_pinned: false,
    };
    snap_store.save_snapshot_nodes(meta, &snap_nodes).unwrap();

    // Create an auto_execute schedule via shared validator
    let mut ledger = AutopilotLedgerStore::open_in_data_dir(&dd).unwrap();
    let mut draft = AutopilotScheduleDraft::default_for(
        "sched-cli-auto",
        "Test Safe Cache Auto",
        &real_vol,
        AutopilotScheduleKind::SafeCache,
    );
    draft.mode = AutopilotScheduleMode::AutoExecute;
    draft.confirm_autopilot_auto_execute = true;
    draft.enabled = true;
    draft.config = AutopilotScheduleConfig {
        categories: vec!["dev".to_string()],
        ..AutopilotScheduleConfig::default()
    };
    let validated = build_validated_autopilot_schedule(&draft).unwrap();
    let saved = ledger.upsert_schedule(&validated).unwrap();
    let fp = saved.policy_fingerprint.clone();

    let user_ctx = UserContext {
        username: Some("CliRunner".to_string()),
        user_sid: "S-1-5-21-1000-2000-3000-1002".to_string(),
        user_profile: sandbox.path().join("FakeProfile").display().to_string(),
        local_app_data: sandbox
            .path()
            .join("FakeProfile")
            .join("AppData")
            .join("Local")
            .display()
            .to_string(),
        user_env_overrides: BTreeMap::new(),
    };

    // 1. schedule list / show / validate
    let list_res = run_with_args(
        [
            "schedule",
            "list",
            "--json",
            "--data-dir",
            &data_dir.display().to_string(),
        ],
        &CliRuntimeOverrides::default(),
    );
    assert_eq!(list_res.exit_code, exit_codes::SUCCESS);
    assert!(list_res.stdout.contains("sched-cli-auto"));

    let show_res = run_with_args(
        [
            "schedule",
            "show",
            "--id",
            "sched-cli-auto",
            "--json",
            "--data-dir",
            &data_dir.display().to_string(),
        ],
        &CliRuntimeOverrides::default(),
    );
    assert_eq!(show_res.exit_code, exit_codes::SUCCESS);
    assert!(show_res.stdout.contains(&fp));

    let val_ok = run_with_args(
        [
            "schedule",
            "validate",
            "--id",
            "sched-cli-auto",
            "--confirm-policy-hash",
            &fp,
            "--json",
            "--data-dir",
            &data_dir.display().to_string(),
        ],
        &CliRuntimeOverrides::default(),
    );
    assert_eq!(val_ok.exit_code, exit_codes::SUCCESS);

    // 2. Default schedule run (without --apply) is strictly --dry-run, zero mutation!
    let dry_overrides = CliRuntimeOverrides {
        user_context: Some(user_ctx.clone()),
        env_context: Some(EnvContext::new()),
        lock_inspector: Some(Arc::new(MockLockInspector::unlocked())),
        volume_probe: Some(Arc::new(MockVolumeProbe::new(vec![
            VolumeCandidate::fixed(&real_vol, 20 * 1024 * 1024 * 1024),
            VolumeCandidate::fixed(&other_vol, 50 * 1024 * 1024 * 1024),
        ]))),
        now_ms: Some(1_765_000_000_000),
        ..CliRuntimeOverrides::default()
    };
    let dry_res = run_with_args(
        [
            "schedule",
            "run",
            "--id",
            "sched-cli-auto",
            "--from-snapshot",
            "--json",
            "--data-dir",
            &data_dir.display().to_string(),
            "--rules-dir",
            &repo_rules_dir().display().to_string(),
        ],
        &dry_overrides,
    );
    assert_eq!(
        dry_res.exit_code,
        exit_codes::SUCCESS,
        "stderr: {}",
        dry_res.stderr
    );
    assert!(
        real_cache_file.is_file(),
        "default dry-run must not mutate disk"
    );

    // 3. Wrong --confirm-policy-hash => exit code 3
    let wrong_hash = "0".repeat(64);
    let bad_hash_res = run_with_args(
        [
            "schedule",
            "run",
            "--id",
            "sched-cli-auto",
            "--apply",
            "--confirm-policy-hash",
            &wrong_hash,
            "--from-snapshot",
            "--data-dir",
            &data_dir.display().to_string(),
        ],
        &dry_overrides,
    );
    assert_eq!(bad_hash_res.exit_code, exit_codes::POLICY_OR_GUARD_DENIED);
    assert!(real_cache_file.is_file());

    // 4. autopilot.lock held => exit code 4
    {
        let _held_lock = AutopilotFileLock::try_acquire_in_data_dir(&dd).unwrap();
        let busy_res = run_with_args(
            [
                "schedule",
                "run",
                "--id",
                "sched-cli-auto",
                "--from-snapshot",
                "--data-dir",
                &data_dir.display().to_string(),
                "--rules-dir",
                &repo_rules_dir().display().to_string(),
            ],
            &dry_overrides,
        );
        assert_eq!(busy_res.exit_code, exit_codes::LOCK_BUSY_OR_UNAVAILABLE);
    }

    // 5. Single-drive machine under --apply => downgrades to Blocked (exit code 3, untouched!)
    let single_drive_overrides = CliRuntimeOverrides {
        user_context: Some(user_ctx.clone()),
        env_context: Some(EnvContext::new()),
        lock_inspector: Some(Arc::new(MockLockInspector::unlocked())),
        volume_probe: Some(Arc::new(MockVolumeProbe::single_drive(
            &real_vol,
            50 * 1024 * 1024 * 1024,
        ))),
        now_ms: Some(1_765_000_010_000),
        ..CliRuntimeOverrides::default()
    };
    let single_res = run_with_args(
        [
            "schedule",
            "run",
            "--id",
            "sched-cli-auto",
            "--apply",
            "--confirm-policy-hash",
            &fp,
            "--from-snapshot",
            "--json",
            "--data-dir",
            &data_dir.display().to_string(),
        ],
        &single_drive_overrides,
    );
    assert_eq!(single_res.exit_code, exit_codes::POLICY_OR_GUARD_DENIED);
    assert!(
        real_cache_file.is_file(),
        "single-drive block must NEVER fall back to direct delete or same-drive staging"
    );

    // Put the cross-drive quarantine sandbox on a genuinely different drive from `real_cache_dir`
    // (e.g. `target/tmp/...` on D: when `temp_dir()` is on C:) so `QuarantineManager`'s honest
    // drive-letter verification passes cleanly without relaxing any production guardrail!
    let alt_sandbox_parent = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(|ws| {
            ws.join("target").join(format!(
                "diskpulse_cli_e65b_q_{}_{}",
                std::process::id(),
                TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            ))
        });
    struct CleanupDir(Option<PathBuf>);
    impl Drop for CleanupDir {
        fn drop(&mut self) {
            if let Some(ref p) = self.0 {
                let _ = fs::remove_dir_all(p);
            }
        }
    }
    let (quarantine_root, _q_cleanup, has_real_cross_drive) = match alt_sandbox_parent {
        Some(ref alt_dir) if !drive_letter_of(alt_dir).eq_ignore_ascii_case(&real_vol) => {
            fs::create_dir_all(alt_dir).unwrap();
            (alt_dir.clone(), CleanupDir(Some(alt_dir.clone())), true)
        }
        _ => (quarantine_root.clone(), CleanupDir(None), false),
    };
    let effective_other_vol = if has_real_cross_drive {
        drive_letter_of(&quarantine_root)
    } else {
        other_vol.clone()
    };

    // 6. Dual-drive --apply with valid hash => quarantines cleanly on real cross-drive (exit code 0)
    let apply_overrides = CliRuntimeOverrides {
        user_context: Some(user_ctx),
        env_context: Some(EnvContext::new()),
        lock_inspector: Some(Arc::new(MockLockInspector::unlocked())),
        volume_probe: Some(Arc::new(MockVolumeProbe::new(vec![
            VolumeCandidate::fixed(&real_vol, 20 * 1024 * 1024 * 1024),
            VolumeCandidate::fixed(&effective_other_vol, 50 * 1024 * 1024 * 1024)
                .with_root_override(&quarantine_root),
        ]))),
        quarantine_cross_drive_root_override: None,
        now_ms: Some(1_765_000_020_000),
        ..CliRuntimeOverrides::default()
    };
    let apply_res = run_with_args(
        [
            "schedule",
            "run",
            "--id",
            "sched-cli-auto",
            "--apply",
            "--confirm-policy-hash",
            &fp,
            "--from-snapshot",
            "--json",
            "--data-dir",
            &data_dir.display().to_string(),
        ],
        &apply_overrides,
    );
    if has_real_cross_drive {
        assert_eq!(
            apply_res.exit_code,
            exit_codes::SUCCESS,
            "stdout: {}\nstderr: {}",
            apply_res.stdout,
            apply_res.stderr
        );
        assert!(
            !real_cache_dir.exists(),
            "approved safe cache should have been moved into cross-drive quarantine"
        );
        let apply_json: serde_json::Value = serde_json::from_str(&apply_res.stdout).unwrap();
        assert_eq!(apply_json["executed_items"], 1);
        assert!(
            apply_json["run"]["cross_volume_moved_bytes"]
                .as_u64()
                .unwrap_or(0)
                > 0
        );
        assert_eq!(apply_json["run"]["same_volume_staged_bytes"], 0);
    } else {
        // Single-volume host fallback: QuarantineManager refuses same-drive under ForceCrossDrive.
        assert_eq!(apply_res.exit_code, exit_codes::INTERNAL_ERROR);
        assert!(real_cache_dir.exists());
    }

    // 7. Direct SQLite tampering of max_items => schedule validate returns exit code 3
    ledger
        .connection()
        .execute(
            "UPDATE autopilot_schedules SET max_items = 499 WHERE schedule_id = 'sched-cli-auto'",
            [],
        )
        .unwrap();
    let tampered_res = run_with_args(
        [
            "schedule",
            "validate",
            "--id",
            "sched-cli-auto",
            "--data-dir",
            &data_dir.display().to_string(),
        ],
        &CliRuntimeOverrides::default(),
    );
    assert_eq!(tampered_res.exit_code, exit_codes::POLICY_OR_GUARD_DENIED);
}

#[test]
fn cli_playbook_list_validate_preview_and_security_rejections() {
    let sandbox = SandboxDir::new("playbook");
    let data_dir = sandbox.path().join("data");
    let dd = make_data_dir_res(&data_dir);
    let pb_dir = dd.playbooks_dir();
    fs::create_dir_all(&pb_dir).unwrap();

    // Valid playbook
    let valid_yaml = r#"schema_version: 1
id: weekly-dev-relief
name: 每周开发环境减负剧本
description: 仅预检开发缓存与休眠产物
target_volume: "C:"
steps:
  - step_id: safe-dev
    recipe_kind: software_safe_cache
    enabled_by_default: true
    params:
      categories: ["dev"]
  - step_id: dormant-cargo
    recipe_kind: dormant_project_artifacts
    enabled_by_default: true
    params:
      ecosystems: ["cargo"]
      min_dormant_days: 60
"#;
    fs::write(pb_dir.join("weekly-dev-relief.yaml"), valid_yaml).unwrap();

    // Malicious playbook trying to inject shell command
    let evil_yaml = r#"schema_version: 1
id: evil-shell
name: Evil Shell Playbook
steps:
  - step_id: bad-step
    recipe_kind: software_safe_cache
    params:
      shell: "powershell -c Remove-Item C:\\*"
"#;
    fs::write(pb_dir.join("evil-shell.yaml"), evil_yaml).unwrap();

    // Unknown field rejected by deny_unknown_fields
    let unknown_field_yaml = r#"schema_version: 1
id: unknown-field
name: Bad Field
extra_key: nope
steps:
  - step_id: s1
    recipe_kind: software_safe_cache
"#;
    fs::write(pb_dir.join("unknown-field.yaml"), unknown_field_yaml).unwrap();

    // 1. playbook list returns valid playbooks AND parse_warnings for invalid ones
    let list_res = run_with_args(
        [
            "playbook",
            "list",
            "--json",
            "--data-dir",
            &data_dir.display().to_string(),
        ],
        &CliRuntimeOverrides::default(),
    );
    assert_eq!(list_res.exit_code, exit_codes::SUCCESS);
    let list_json: serde_json::Value = serde_json::from_str(&list_res.stdout).unwrap();
    assert_eq!(list_json["playbooks"].as_array().unwrap().len(), 1);
    assert_eq!(list_json["parse_warnings"].as_array().unwrap().len(), 2);

    // 2. playbook validate: valid -> 0, evil-shell -> 3, traversal id -> 3
    let val_ok = run_with_args(
        [
            "playbook",
            "validate",
            "--id",
            "weekly-dev-relief",
            "--json",
            "--data-dir",
            &data_dir.display().to_string(),
        ],
        &CliRuntimeOverrides::default(),
    );
    assert_eq!(val_ok.exit_code, exit_codes::SUCCESS);

    let val_evil = run_with_args(
        [
            "playbook",
            "validate",
            "--id",
            "evil-shell",
            "--data-dir",
            &data_dir.display().to_string(),
        ],
        &CliRuntimeOverrides::default(),
    );
    assert_eq!(val_evil.exit_code, exit_codes::POLICY_OR_GUARD_DENIED);

    let val_traversal = run_with_args(
        [
            "playbook",
            "validate",
            "--id",
            "../evil",
            "--data-dir",
            &data_dir.display().to_string(),
        ],
        &CliRuntimeOverrides::default(),
    );
    assert_eq!(val_traversal.exit_code, exit_codes::POLICY_OR_GUARD_DENIED);

    // 3. playbook preview is 100% read-only
    let walk_root = sandbox.path().join("pb_scan");
    write_file_of_size(&walk_root.join("dummy.txt"), 4096, 0x22);
    let preview_res = run_with_args(
        [
            "playbook",
            "preview",
            "--id",
            "weekly-dev-relief",
            "--volume",
            "C:",
            "--walk-dir",
            &walk_root.display().to_string(),
            "--json",
            "--data-dir",
            &data_dir.display().to_string(),
            "--rules-dir",
            &repo_rules_dir().display().to_string(),
        ],
        &CliRuntimeOverrides::default(),
    );
    assert_eq!(
        preview_res.exit_code,
        exit_codes::SUCCESS,
        "stderr: {}",
        preview_res.stderr
    );
    let prev_json: serde_json::Value = serde_json::from_str(&preview_res.stdout).unwrap();
    assert_eq!(prev_json["read_only"], true);
    assert_eq!(prev_json["steps"].as_array().unwrap().len(), 2);
}

#[test]
fn p2_cli_hardening_unified_playbook_apply_restrictions_disabled_schedule_and_safe_output() {
    let sandbox = SandboxDir::new("p2_hardening");
    let data_dir = sandbox.path().join("data");
    let dd = make_data_dir_res(&data_dir);
    let pb_dir = dd.playbooks_dir();
    fs::create_dir_all(&pb_dir).unwrap();

    // P1-1: Unified core-rules playbook validator rejects unknown step params, extra forbidden
    // keys (`cmdline`/`binary`/`exe`), ANSI control chars, and YAML anchors/aliases with exit code 3.
    let bad_playbooks = [
        (
            "bad-param",
            r#"schema_version: 1
id: bad-param
name: Bad Param
steps:
  - step_id: s1
    recipe_kind: software_safe_cache
    params:
      unexpected_param: true
"#,
        ),
        (
            "bad-cmdline",
            r#"schema_version: 1
id: bad-cmdline
name: Bad Cmdline
steps:
  - step_id: s1
    recipe_kind: software_safe_cache
    params:
      cmdline: "calc.exe"
"#,
        ),
        (
            "bad-anchor",
            r#"schema_version: 1
id: bad-anchor
name: Anchor Bomb
steps:
  - step_id: s1
    recipe_kind: software_safe_cache
    params:
      a: &a ["dev"]
      categories: *a
"#,
        ),
        (
            "bad-ansi",
            "schema_version: 1\nid: bad-ansi\nname: \"Evil\\u001b[31mRed\"\nsteps:\n  - step_id: s1\n    recipe_kind: software_safe_cache\n",
        ),
    ];
    for (id, yaml) in bad_playbooks {
        fs::write(pb_dir.join(format!("{id}.yaml")), yaml).unwrap();
        let res = run_with_args(
            [
                "playbook",
                "validate",
                "--id",
                id,
                "--data-dir",
                &data_dir.display().to_string(),
            ],
            &CliRuntimeOverrides::default(),
        );
        assert_eq!(
            res.exit_code,
            exit_codes::POLICY_OR_GUARD_DENIED,
            "playbook '{id}' must fail with exit code 3; stdout={}, stderr={}",
            res.stdout,
            res.stderr
        );
    }

    // Seed a valid AutoExecute schedule (initially disabled!) for P1-2 and P1-3 checks.
    let vol = drive_letter_of(sandbox.path());
    let mut store = AutopilotLedgerStore::open_in_data_dir(&dd).unwrap();
    let mut draft = AutopilotScheduleDraft::default_for(
        "sched-disabled-auto",
        "Disabled Auto Schedule",
        &vol,
        AutopilotScheduleKind::SafeCache,
    );
    draft.mode = AutopilotScheduleMode::AutoExecute;
    draft.confirm_autopilot_auto_execute = true;
    draft.enabled = false;
    let saved = store
        .upsert_schedule(&build_validated_autopilot_schedule(&draft).unwrap())
        .unwrap();
    let fp = saved.policy_fingerprint.clone();

    // P1-2: `schedule run --apply` MUST reject `--rules-dir` and `--walk-dir` with exit code 3.
    let evil_rules = sandbox.path().join("evil_rules");
    fs::create_dir_all(&evil_rules).unwrap();
    let rules_override_res = run_with_args(
        [
            "schedule",
            "run",
            "--id",
            "sched-disabled-auto",
            "--apply",
            "--confirm-policy-hash",
            &fp,
            "--from-snapshot",
            "--data-dir",
            &data_dir.display().to_string(),
            "--rules-dir",
            &evil_rules.display().to_string(),
        ],
        &CliRuntimeOverrides::default(),
    );
    assert_eq!(
        rules_override_res.exit_code,
        exit_codes::POLICY_OR_GUARD_DENIED
    );

    let walk_override_res = run_with_args(
        [
            "schedule",
            "run",
            "--id",
            "sched-disabled-auto",
            "--apply",
            "--confirm-policy-hash",
            &fp,
            "--walk-dir",
            &sandbox.path().display().to_string(),
            "--data-dir",
            &data_dir.display().to_string(),
        ],
        &CliRuntimeOverrides::default(),
    );
    assert_eq!(
        walk_override_res.exit_code,
        exit_codes::POLICY_OR_GUARD_DENIED
    );

    // P1-3: Disabled schedule (`enabled == false`) with valid `--confirm-policy-hash` MUST be
    // rejected under `--apply` with exit code 3 (cannot mutate disk after user disabled it).
    let disabled_apply_res = run_with_args(
        [
            "schedule",
            "run",
            "--id",
            "sched-disabled-auto",
            "--apply",
            "--confirm-policy-hash",
            &fp,
            "--from-snapshot",
            "--data-dir",
            &data_dir.display().to_string(),
        ],
        &CliRuntimeOverrides::default(),
    );
    assert_eq!(
        disabled_apply_res.exit_code,
        exit_codes::POLICY_OR_GUARD_DENIED,
        "disabled schedule must be rejected under --apply: stderr={}",
        disabled_apply_res.stderr
    );

    // P1-6: `preflight --output` rejects ancestor Junction, UNC, device path, and reserved names.
    let walk_root = sandbox.path().join("scan_out");
    write_file_of_size(&walk_root.join("sample.bin"), 4096, 0x33);

    let real_out_dir = sandbox.path().join("real_out_target");
    fs::create_dir_all(&real_out_dir).unwrap();
    let junction_parent = sandbox.path().join("evil_junction_parent");
    core_actions::create_junction(&junction_parent, &real_out_dir).unwrap();
    let nested_under_junction = junction_parent.join("sub").join("report.json");

    for forbidden_out in [
        nested_under_junction.display().to_string(),
        r"\\attacker-host\share\report.json".to_string(),
        r"\\.\CON".to_string(),
        sandbox.path().join("NUL").display().to_string(),
        sandbox.path().join("CON.json").display().to_string(),
    ] {
        let out_res = run_with_args(
            [
                "preflight",
                "--volume",
                &vol,
                "--walk-dir",
                &walk_root.display().to_string(),
                "--format",
                "json",
                "--output",
                &forbidden_out,
                "--data-dir",
                &data_dir.display().to_string(),
            ],
            &CliRuntimeOverrides::default(),
        );
        assert_eq!(
            out_res.exit_code,
            exit_codes::POLICY_OR_GUARD_DENIED,
            "forbidden --output '{forbidden_out}' must fail with exit code 3; stderr={}",
            out_res.stderr
        );
    }
    assert!(
        !real_out_dir.join("sub").join("report.json").exists(),
        "ancestor junction traversal must never create target report"
    );
    let _ = fs::remove_dir(&junction_parent);
}

fn build_snapshot_nodes_for_real_path(
    volume: &str,
    leaf_dir: &Path,
    size_bytes: u64,
) -> Vec<core_protocol::SnapshotNode> {
    use core_protocol::{
        compute_path_hash, normalize_path_for_hash, SnapshotNode, ROOT_PARENT_HASH,
    };

    let full = leaf_dir.display().to_string().replace('/', "\\");
    let stripped = full
        .strip_prefix(&format!(r"{volume}\"))
        .unwrap_or(&full)
        .trim_matches('\\');
    let segments: Vec<&str> = stripped.split('\\').filter(|s| !s.is_empty()).collect();

    let root_hash = compute_path_hash(&normalize_path_for_hash(volume));
    let mut nodes = vec![SnapshotNode {
        path_hash: root_hash,
        parent_hash: ROOT_PARENT_HASH,
        name: volume.to_string(),
        is_dir: true,
        allocated_bytes: size_bytes,
        logical_bytes: size_bytes,
        file_count: 1,
    }];

    let mut cur_path = volume.to_string();
    let mut parent_hash = root_hash;
    for seg in segments {
        cur_path.push('\\');
        cur_path.push_str(seg);
        let hash = compute_path_hash(&normalize_path_for_hash(&cur_path));
        nodes.push(SnapshotNode {
            path_hash: hash,
            parent_hash,
            name: seg.to_string(),
            is_dir: true,
            allocated_bytes: size_bytes,
            logical_bytes: size_bytes,
            file_count: 1,
        });
        parent_hash = hash;
    }
    nodes
}
