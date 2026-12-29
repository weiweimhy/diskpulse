use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use core_actions::{
    build_diskpart_compact_script, is_forbidden_shell_program, resolve_env_redirect_target,
    AuditActionType, AuditLogFilter, AuditLogStore, CommandExecutor, CommandTemplate,
    EnvMigrationMode, EnvRedirectRequest, EnvRedirector, EnvRegistryStore, EnvRegistryValue,
    LockingAppType, LockingProcess, MockEnvBroadcaster, MockEnvRegistryStore, MockLockInspector,
    MockProcessRunner, MockRecycleBinCleaner, MockVhdxCompactor, MockVolumeProbe, PathGuard,
    ProcessOutput, VhdxCompactionEngine, VssMaxSize, KNOWN_COMMAND_TEMPLATE_IDS,
};

static TEST_SANDBOX_SEQ: AtomicU64 = AtomicU64::new(0);

struct SandboxDir {
    path: PathBuf,
}

impl SandboxDir {
    fn new(tag: &str) -> Self {
        let seq = TEST_SANDBOX_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!("dp_p34_{tag}_{pid}_{ns}_{seq}"));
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

fn test_guard() -> PathGuard {
    PathGuard::from_user_profile(r"C:\Users\Alice")
}

fn mock_executor(
    vhdx: MockVhdxCompactor,
) -> CommandExecutor<MockProcessRunner, MockVhdxCompactor, MockRecycleBinCleaner> {
    CommandExecutor::new(
        test_guard(),
        MockProcessRunner::new(),
        vhdx,
        MockRecycleBinCleaner::new(),
    )
    .with_bare_system_executables()
}

#[test]
fn all_known_template_ids_construct_plan_without_shell_wrappers() {
    let exec = mock_executor(MockVhdxCompactor::succeeding(10_000, 4_000));

    let sample_params = |id: &str| -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        match id {
            "compact_vhdx" => {
                m.insert(
                    "vhdx_path".to_string(),
                    r"C:\Users\Alice\AppData\Local\Docker\wsl\disk\docker_data.vhdx".to_string(),
                );
            }
            "wsl_manage_move" => {
                m.insert("distro".to_string(), "Ubuntu-24.04".to_string());
                m.insert("target_dir".to_string(), r"D:\WSL\Ubuntu".to_string());
            }
            "vssadmin_resize_shadowstorage" => {
                m.insert("for_volume".to_string(), "C:".to_string());
                m.insert("max_size_percent".to_string(), "5".to_string());
            }
            "pnputil_delete_old_drivers" => {
                m.insert(
                    "oem_inf_names".to_string(),
                    "oem12.inf,oem15.inf".to_string(),
                );
            }
            "wof_compact_user" => {
                m.insert("mode".to_string(), "compress".to_string());
                m.insert("algorithm".to_string(), "xpress8k".to_string());
                m.insert("target_root".to_string(), r"D:\Apps\DemoApp".to_string());
                m.insert(
                    "relative_paths_json".to_string(),
                    r#"[{"rel_path":"bin\\demo.dll","file_id":1001,"volume_serial":305419896,"expected_before_state":{"kind":"uncompressed"}}]"#.to_string(),
                );
            }
            "wof_compact_privileged" => {
                m.insert("mode".to_string(), "compress".to_string());
                m.insert("algorithm".to_string(), "xpress8k".to_string());
                m.insert(
                    "target_root".to_string(),
                    r"C:\Program Files\DemoApp".to_string(),
                );
                m.insert(
                    "relative_paths_json".to_string(),
                    r#"[{"rel_path":"bin\\demo.dll","file_id":1002,"volume_serial":305419896,"expected_before_state":{"kind":"uncompressed"}}]"#.to_string(),
                );
            }
            "msix_move_package" => {
                m.insert(
                    "package_full_name".to_string(),
                    "StudioAlpha.SpaceGame_2.1.0.0_x64__abc123def456".to_string(),
                );
                m.insert("target_volume".to_string(), "D:".to_string());
                m.insert(
                    "add_package_volume_if_missing".to_string(),
                    "false".to_string(),
                );
            }
            _ => {}
        }
        m
    };

    assert_eq!(KNOWN_COMMAND_TEMPLATE_IDS.len(), 24);
    assert!(
        !KNOWN_COMMAND_TEMPLATE_IDS
            .iter()
            .any(|id| id.contains("volume_prune") || id.contains("system_prune")),
        "DiskPulse V1.6 must never expose docker volume prune or docker system prune"
    );
    for &id in KNOWN_COMMAND_TEMPLATE_IDS {
        let params = sample_params(id);
        let tpl = CommandTemplate::from_template_id(id, &params)
            .unwrap_or_else(|e| panic!("template '{id}' failed to construct: {e}"));
        assert_eq!(tpl.template_id(), id);

        let plan = exec
            .plan(&tpl)
            .unwrap_or_else(|e| panic!("template '{id}' failed to plan: {e}"));
        assert_eq!(plan.template_id, id);
        assert!(!plan.preview_commands.is_empty());

        for inv in &plan.invocations {
            assert!(
                !is_forbidden_shell_program(&inv.program),
                "template '{id}' must never invoke shell wrapper '{}'",
                inv.program
            );
        }
    }

    // Unknown template_id and unexpected params fail closed.
    let err = CommandTemplate::from_template_id("rm_rf_shell", &BTreeMap::new()).unwrap_err();
    assert_eq!(err.code(), "unknown_command_template");

    let mut bad_params = BTreeMap::new();
    bad_params.insert("extra".to_string(), "whoami".to_string());
    let err = CommandTemplate::from_template_id("uv_cache_prune", &bad_params).unwrap_err();
    assert_eq!(err.code(), "invalid_command_parameter");
}

#[test]
fn package_manager_and_system_templates_build_exact_direct_argv_and_audit() {
    let exec = mock_executor(MockVhdxCompactor::succeeding(0, 0));
    let mut audit = AuditLogStore::open_in_memory().unwrap();

    // 1. Package managers (non-elevated)
    let pkg_cases: Vec<(CommandTemplate, &[&str])> = vec![
        (CommandTemplate::UvCachePrune, &["cache", "prune"]),
        (CommandTemplate::PipCachePurge, &["cache", "purge"]),
        (CommandTemplate::CondaCleanAll, &["clean", "--all", "--yes"]),
        (CommandTemplate::PnpmStorePrune, &["store", "prune"]),
        (CommandTemplate::YarnCacheClean, &["cache", "clean"]),
        (CommandTemplate::CargoCacheClean, &["cache", "--autoclean"]),
        (
            CommandTemplate::NugetLocalsClear,
            &["nuget", "locals", "all", "--clear"],
        ),
        (
            CommandTemplate::GoCleanModcache,
            &["clean", "-modcache", "-cache"],
        ),
        (
            CommandTemplate::DockerBuilderPrune {
                until_hours: None,
                keep_storage_mb: None,
                all: false,
            },
            &["builder", "prune", "--force"],
        ),
        (
            CommandTemplate::DockerBuilderPrune {
                until_hours: Some(168),
                keep_storage_mb: Some(10_240),
                all: true,
            },
            &[
                "builder",
                "prune",
                "--force",
                "--all",
                "--filter",
                "until=168h",
                "--keep-storage",
                "10240MB",
            ],
        ),
        (
            CommandTemplate::DockerImagePruneDangling,
            &["image", "prune", "--force"],
        ),
    ];

    for (tpl, expected_args) in pkg_cases {
        assert!(!tpl.requires_elevation());
        let is_node_cli = matches!(
            tpl,
            CommandTemplate::NpmCacheClean
                | CommandTemplate::PnpmStorePrune
                | CommandTemplate::YarnCacheClean
        );
        let report = exec.execute(&tpl, Some(&mut audit)).unwrap();
        assert_eq!(report.steps.len(), 1);
        assert!(report.steps[0].success);
        let last = exec.runner().recorded_invocations().pop().unwrap();
        assert!(
            !is_forbidden_shell_program(&last.program),
            "must never invoke shell wrapper '{}'",
            last.program
        );
        let actual_args: Vec<&str> = last.args.iter().map(String::as_str).collect();
        if is_node_cli && last.program.to_ascii_lowercase().ends_with("node.exe") {
            let cli_entry = actual_args
                .first()
                .expect("node.exe invocation must pass CLI JS entrypoint as arg[0]")
                .to_ascii_lowercase();
            assert!(
                cli_entry.ends_with(".js")
                    || cli_entry.ends_with(".cjs")
                    || cli_entry.ends_with(".mjs"),
                "unexpected node.exe entrypoint '{cli_entry}'"
            );
            assert_eq!(&actual_args[1..], expected_args);
        } else {
            assert_eq!(actual_args, expected_args);
        }
    }

    // 2. DISM (with and without /ResetBase)
    let dism_default = CommandTemplate::DismStartComponentCleanup { reset_base: false };
    assert!(dism_default.requires_elevation());
    exec.execute(&dism_default, Some(&mut audit)).unwrap();
    let inv = exec.runner().recorded_invocations().pop().unwrap();
    assert_eq!(inv.program, "dism.exe");
    assert_eq!(
        inv.args,
        vec!["/Online", "/Cleanup-Image", "/StartComponentCleanup"]
    );

    let dism_reset = CommandTemplate::DismStartComponentCleanup { reset_base: true };
    exec.execute(&dism_reset, Some(&mut audit)).unwrap();
    let inv = exec.runner().recorded_invocations().pop().unwrap();
    assert_eq!(
        inv.args,
        vec![
            "/Online",
            "/Cleanup-Image",
            "/StartComponentCleanup",
            "/ResetBase"
        ]
    );

    // 3. powercfg
    assert!(CommandTemplate::PowercfgHibernateOff.requires_elevation());
    exec.execute(&CommandTemplate::PowercfgHibernateOff, Some(&mut audit))
        .unwrap();
    let inv = exec.runner().recorded_invocations().pop().unwrap();
    assert_eq!(inv.program, "powercfg.exe");
    assert_eq!(inv.args, vec!["/hibernate", "off"]);

    // 4. vssadmin
    let vss = CommandTemplate::VssadminResizeShadowstorage {
        for_volume: "c:".to_string(),
        on_volume: "d:".to_string(),
        max_size: VssMaxSize::Megabytes(4096),
    };
    assert!(vss.requires_elevation());
    exec.execute(&vss, Some(&mut audit)).unwrap();
    let inv = exec.runner().recorded_invocations().pop().unwrap();
    assert_eq!(inv.program, "vssadmin.exe");
    assert_eq!(
        inv.args,
        vec![
            "resize",
            "shadowstorage",
            "/For=C:",
            "/On=D:",
            "/MaxSize=4096MB"
        ]
    );

    // 5. pnputil (deduplicated & normalized lowercase)
    let pnp = CommandTemplate::PnputilDeleteOldDrivers {
        oem_inf_names: vec![
            "OEM12.INF".to_string(),
            "oem12.inf".to_string(),
            "oem99.inf".to_string(),
        ],
        force: false,
    };
    let report = exec.execute(&pnp, Some(&mut audit)).unwrap();
    assert_eq!(report.steps.len(), 2);
    let recorded = exec.runner().recorded_invocations();
    let tail = &recorded[recorded.len() - 2..];
    assert_eq!(tail[0].program, "pnputil.exe");
    assert_eq!(tail[0].args, vec!["/delete-driver", "oem12.inf"]);
    assert_eq!(tail[1].args, vec!["/delete-driver", "oem99.inf"]);

    // 6. wsl --manage --move (shutdown + move)
    let wsl = CommandTemplate::WslManageMove {
        distro: "Ubuntu-24.04".to_string(),
        target_dir: PathBuf::from(r"D:\WSL\Ubuntu"),
        shutdown_first: true,
    };
    assert!(!wsl.requires_elevation());
    let report = exec.execute(&wsl, Some(&mut audit)).unwrap();
    assert_eq!(report.steps.len(), 2);
    let recorded = exec.runner().recorded_invocations();
    let tail = &recorded[recorded.len() - 2..];
    assert_eq!(tail[0].program, "wsl.exe");
    assert_eq!(tail[0].args, vec!["--shutdown"]);
    assert_eq!(tail[1].program, "wsl.exe");
    assert_eq!(
        tail[1].args,
        vec!["--manage", "Ubuntu-24.04", "--move", r"D:\WSL\Ubuntu"]
    );

    // Verify all executions were appended to immutable audit_logs.
    let logs = audit
        .list(&AuditLogFilter {
            action_type: Some(AuditActionType::CommandExec),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(logs.len(), 17);
    assert!(logs.iter().all(|l| l.success));

    // 7. Non-zero exit code returns structured CommandExecutionFailed and logs failure audit.
    exec.runner().enqueue_response(
        "dism.exe",
        Ok(ProcessOutput::failure(87, "DISM parameter error")),
    );
    let err = exec
        .execute(
            &CommandTemplate::DismStartComponentCleanup { reset_base: false },
            Some(&mut audit),
        )
        .unwrap_err();
    assert_eq!(err.code(), "command_execution_failed");
    let failed = audit
        .list(&AuditLogFilter {
            action_type: Some(AuditActionType::CommandExec),
            success: Some(false),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(failed.len(), 1);
}

#[test]
fn command_parameter_validation_blocks_injection_and_blacklisted_targets() {
    let exec = mock_executor(MockVhdxCompactor::succeeding(0, 0));
    let mut audit = AuditLogStore::open_in_memory().unwrap();

    // Bad drive letter for vssadmin
    let bad_vss = CommandTemplate::VssadminResizeShadowstorage {
        for_volume: "C: & calc.exe".to_string(),
        on_volume: "C:".to_string(),
        max_size: VssMaxSize::Percent(10),
    };
    assert_eq!(
        exec.execute(&bad_vss, Some(&mut audit)).unwrap_err().code(),
        "invalid_command_parameter"
    );

    // Out-of-bounds VSS size (below 320 MB floor)
    let tiny_vss = CommandTemplate::VssadminResizeShadowstorage {
        for_volume: "C:".to_string(),
        on_volume: "C:".to_string(),
        max_size: VssMaxSize::Megabytes(100),
    };
    assert_eq!(
        exec.plan(&tiny_vss).unwrap_err().code(),
        "invalid_command_parameter"
    );

    // Inbox Windows driver blocked in pnputil
    let inbox_pnp = CommandTemplate::PnputilDeleteOldDrivers {
        oem_inf_names: vec!["ntprint.inf".to_string()],
        force: false,
    };
    assert_eq!(
        exec.plan(&inbox_pnp).unwrap_err().code(),
        "invalid_command_parameter"
    );

    // WSL move targeting C:\Windows or OneDrive is blocked by PathGuard
    for bad_target in [
        r"C:\Windows\WSL",
        r"C:\Users\Alice\OneDrive\WSL",
        r"C:\Program Files\WindowsApps\WSL",
        r"D:\",
    ] {
        let wsl = CommandTemplate::WslManageMove {
            distro: "Ubuntu".to_string(),
            target_dir: PathBuf::from(bad_target),
            shutdown_first: true,
        };
        assert_eq!(
            exec.plan(&wsl).unwrap_err().code(),
            "junction_forbidden",
            "must block WSL move target '{bad_target}'"
        );
    }

    // WSL move targeting UNC path or bad distro flag
    let unc_wsl = CommandTemplate::WslManageMove {
        distro: "Ubuntu".to_string(),
        target_dir: PathBuf::from(r"\\fileserver\share\wsl"),
        shutdown_first: false,
    };
    assert_eq!(
        exec.plan(&unc_wsl).unwrap_err().code(),
        "invalid_command_parameter"
    );

    let flag_wsl = CommandTemplate::WslManageMove {
        distro: "--exec".to_string(),
        target_dir: PathBuf::from(r"D:\WSL\Ubuntu"),
        shutdown_first: false,
    };
    assert_eq!(
        exec.plan(&flag_wsl).unwrap_err().code(),
        "invalid_command_parameter"
    );

    // VHDX validation blocks non-vhdx, C:\Windows, OneDrive, and diskpart script quotes
    let non_vhdx = CommandTemplate::CompactVhdx {
        vhdx_path: PathBuf::from(r"D:\Data\notes.txt"),
        shutdown_wsl_first: false,
        allow_diskpart_fallback: true,
    };
    assert_eq!(
        exec.plan(&non_vhdx).unwrap_err().code(),
        "invalid_command_parameter"
    );

    let win_vhdx = CommandTemplate::CompactVhdx {
        vhdx_path: PathBuf::from(r"C:\Windows\System32\fake.vhdx"),
        shutdown_wsl_first: false,
        allow_diskpart_fallback: true,
    };
    assert_eq!(
        exec.plan(&win_vhdx).unwrap_err().code(),
        "blacklist_blocked"
    );

    let quote_vhdx = CommandTemplate::CompactVhdx {
        vhdx_path: PathBuf::from("D:\\WSL\\a\"b.vhdx"),
        shutdown_wsl_first: false,
        allow_diskpart_fallback: true,
    };
    assert_eq!(
        exec.plan(&quote_vhdx).unwrap_err().code(),
        "invalid_command_parameter"
    );

    // VHDX under WSL/Packages/Docker WSL is explicitly permitted for compaction
    for allowed_vhdx in [
        r"C:\Users\Alice\AppData\Local\Packages\CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc\LocalState\ext4.vhdx",
        r"C:\Users\Alice\AppData\Local\wsl\distro1\ext4.vhdx",
        r"C:\Users\Alice\AppData\Local\Docker\wsl\disk\docker_data.vhdx",
    ] {
        let tpl = CommandTemplate::CompactVhdx {
            vhdx_path: PathBuf::from(allowed_vhdx),
            shutdown_wsl_first: true,
            allow_diskpart_fallback: true,
        };
        assert!(
            exec.plan(&tpl).is_ok(),
            "WSL/Docker vhdx '{allowed_vhdx}' must be allowed for compaction"
        );
    }

    // Verify failed validation was audited.
    let failed_logs = audit
        .list(&AuditLogFilter {
            action_type: Some(AuditActionType::CommandExec),
            success: Some(false),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(failed_logs.len(), 1);
}

#[test]
fn compact_vhdx_prefers_virtdisk_api_and_falls_back_cleanly_to_diskpart() {
    let sandbox = SandboxDir::new("vhdx");
    let vhdx_file = sandbox.path().join("ext4.vhdx");
    fs::write(&vhdx_file, vec![0u8; 8192]).unwrap();

    // 1. Primary virtdisk.dll succeeds -> diskpart is NOT called.
    let exec_primary = mock_executor(MockVhdxCompactor::succeeding(100_000, 40_000));
    let mut audit = AuditLogStore::open_in_memory().unwrap();
    let tpl = CommandTemplate::CompactVhdx {
        vhdx_path: vhdx_file.clone(),
        shutdown_wsl_first: true,
        allow_diskpart_fallback: true,
    };
    let report = exec_primary.execute(&tpl, Some(&mut audit)).unwrap();
    assert_eq!(report.reclaimed_bytes, 60_000);
    let stats = report.vhdx_stats.expect("vhdx_stats");
    assert_eq!(stats.engine, VhdxCompactionEngine::VirtDiskApi);
    assert_eq!(stats.reclaimed_bytes, 60_000);
    assert!(stats.fallback_reason.is_none());

    // Only wsl.exe --shutdown should have been invoked via ProcessRunner (no diskpart.exe).
    let invocations = exec_primary.runner().recorded_invocations();
    assert_eq!(invocations.len(), 1);
    assert_eq!(invocations[0].program, "wsl.exe");
    assert_eq!(invocations[0].args, vec!["--shutdown"]);

    // 2. Primary virtdisk.dll fails -> diskpart.exe /s fallback runs & cleans up temp script.
    let exec_fallback = mock_executor(MockVhdxCompactor::failing("OpenVirtualDisk Win32 32"));
    let report_fb = exec_fallback.execute(&tpl, Some(&mut audit)).unwrap();
    let stats_fb = report_fb.vhdx_stats.expect("fallback vhdx_stats");
    assert_eq!(stats_fb.engine, VhdxCompactionEngine::DiskpartFallback);
    assert!(stats_fb
        .fallback_reason
        .as_deref()
        .unwrap()
        .contains("OpenVirtualDisk Win32 32"));

    let fb_invocations = exec_fallback.runner().recorded_invocations();
    assert_eq!(fb_invocations.len(), 2);
    assert_eq!(fb_invocations[1].program, "diskpart.exe");
    assert_eq!(fb_invocations[1].args[0], "/s");
    let temp_script = PathBuf::from(&fb_invocations[1].args[1]);
    assert!(
        !temp_script.exists(),
        "temporary diskpart script '{}' must be deleted by TempScriptGuard",
        temp_script.display()
    );

    // Verify rendered diskpart script syntax.
    let script = build_diskpart_compact_script(&vhdx_file).unwrap();
    assert!(script.contains("select vdisk file=\""));
    assert!(script.contains("attach vdisk readonly"));
    assert!(script.contains("compact vdisk"));
    assert!(script.contains("detach vdisk"));

    // 3. Fallback disabled -> fails with VhdxCompactionFailed without invoking diskpart.
    let exec_no_fb = mock_executor(MockVhdxCompactor::failing("virtdisk unavailable"));
    let tpl_no_fb = CommandTemplate::CompactVhdx {
        vhdx_path: vhdx_file.clone(),
        shutdown_wsl_first: false,
        allow_diskpart_fallback: false,
    };
    let err = exec_no_fb
        .execute(&tpl_no_fb, Some(&mut audit))
        .unwrap_err();
    assert_eq!(err.code(), "vhdx_compaction_failed");
    assert!(exec_no_fb.runner().recorded_invocations().is_empty());
}

#[test]
fn windows_update_search_and_recycle_bin_templates_run_safely_in_sandbox() {
    let sandbox = SandboxDir::new("win_maint");
    let fake_windows = sandbox.path().join("Windows");
    let download_dir = fake_windows.join("SoftwareDistribution").join("Download");
    fs::create_dir_all(download_dir.join("patch_a")).unwrap();
    fs::write(
        download_dir.join("patch_a").join("kb001.cab"),
        vec![1u8; 4096],
    )
    .unwrap();
    fs::write(download_dir.join("meta.bin"), vec![2u8; 2048]).unwrap();

    let fake_program_data = sandbox.path().join("ProgramData");
    let search_dir = fake_program_data
        .join("Microsoft")
        .join("Search")
        .join("Data")
        .join("Applications")
        .join("Windows");
    fs::create_dir_all(&search_dir).unwrap();
    fs::write(search_dir.join("Windows.edb"), vec![3u8; 8192]).unwrap();
    fs::write(search_dir.join("keep.txt"), b"unrelated").unwrap();

    let exec = mock_executor(MockVhdxCompactor::succeeding(0, 0))
        .with_windows_root_override(&fake_windows)
        .with_program_data_override(&fake_program_data);
    let mut audit = AuditLogStore::open_in_memory().unwrap();

    // 1. Windows Update cache clean: stop wuauserv/bits -> clean contents -> restart bits/wuauserv.
    let wu_report = exec
        .execute(&CommandTemplate::WindowsUpdateCacheClean, Some(&mut audit))
        .unwrap();
    assert!(download_dir.is_dir(), "Download root dir must be preserved");
    assert_eq!(fs::read_dir(&download_dir).unwrap().count(), 0);
    assert!(wu_report.reclaimed_bytes >= 4096);

    let invs = exec.runner().recorded_invocations();
    let sc_cmds: Vec<Vec<String>> = invs.iter().map(|i| i.args.clone()).collect();
    assert_eq!(
        sc_cmds,
        vec![
            vec!["stop", "wuauserv"],
            vec!["stop", "bits"],
            vec!["start", "bits"],
            vec!["start", "wuauserv"],
        ]
    );

    // 2. Windows Search rebuild: qc WSearch -> stop WSearch -> remove Windows.edb -> restart WSearch.
    let search_report = exec
        .execute(&CommandTemplate::WindowsSearchRebuild, Some(&mut audit))
        .unwrap();
    assert!(!search_dir.join("Windows.edb").exists());
    assert!(search_dir.join("keep.txt").exists());
    assert!(search_report.reclaimed_bytes >= 4096);

    let invs_after = exec.runner().recorded_invocations();
    let tail = &invs_after[invs_after.len() - 3..];
    assert_eq!(tail[0].args, vec!["qc", "WSearch"]);
    assert_eq!(tail[1].args, vec!["stop", "WSearch"]);
    assert_eq!(tail[2].args, vec!["start", "WSearch"]);

    // 3. Windows Delivery Optimization cache clean: stop DoSvc -> clean contents -> restart DoSvc.
    let do_ns_cache = fake_windows
        .join("ServiceProfiles")
        .join("NetworkService")
        .join("AppData")
        .join("Local")
        .join("Microsoft")
        .join("Windows")
        .join("DeliveryOptimization")
        .join("Cache");
    let do_pd_cache = fake_program_data
        .join("Microsoft")
        .join("Windows")
        .join("DeliveryOptimization")
        .join("Cache");
    fs::create_dir_all(do_ns_cache.join("guid-1")).unwrap();
    fs::write(
        do_ns_cache.join("guid-1").join("chunk.bin"),
        vec![5u8; 8192],
    )
    .unwrap();
    fs::create_dir_all(do_pd_cache.join("guid-2")).unwrap();
    fs::write(
        do_pd_cache.join("guid-2").join("legacy.bin"),
        vec![6u8; 4096],
    )
    .unwrap();

    let do_plan = exec
        .plan(&CommandTemplate::WindowsDeliveryOptimizationClean)
        .unwrap();
    assert!(do_plan.requires_elevation);
    assert!(do_plan
        .preview_commands
        .iter()
        .any(|l| l.contains("stop DoSvc")));
    assert!(do_plan
        .preview_commands
        .iter()
        .any(|l| l.contains("start DoSvc")));

    let do_report = exec
        .execute(
            &CommandTemplate::WindowsDeliveryOptimizationClean,
            Some(&mut audit),
        )
        .unwrap();
    assert!(
        do_ns_cache.is_dir(),
        "NetworkService DeliveryOptimization Cache root must be preserved"
    );
    assert!(
        do_pd_cache.is_dir(),
        "ProgramData DeliveryOptimization Cache root must be preserved"
    );
    assert_eq!(fs::read_dir(&do_ns_cache).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&do_pd_cache).unwrap().count(), 0);
    assert!(do_report.reclaimed_bytes >= 12288);

    let invs_do = exec.runner().recorded_invocations();
    let tail_do = &invs_do[invs_do.len() - 2..];
    assert_eq!(tail_do[0].args, vec!["stop", "DoSvc"]);
    assert_eq!(tail_do[1].args, vec!["start", "DoSvc"]);

    // 4. Empty Recycle Bin via mocked native SHEmptyRecycleBinW.
    let rb = CommandTemplate::EmptyRecycleBin {
        volume: Some("c:".to_string()),
    };
    exec.execute(&rb, Some(&mut audit)).unwrap();
    assert_eq!(
        exec.recycle_bin().recorded_calls(),
        vec![Some("C:".to_string())]
    );
}

#[cfg(windows)]
#[test]
fn real_virtdisk_dll_links_and_reports_missing_file_cleanly() {
    use core_actions::{VhdxCompactor, WindowsVirtDiskCompactor};

    let sandbox = SandboxDir::new("virtdisk_link");
    let missing = sandbox.path().join("nonexistent.vhdx");
    let err = WindowsVirtDiskCompactor
        .compact_native(&missing)
        .unwrap_err();
    assert!(err.contains("does not exist"));
}

#[test]
fn env_redirector_redirect_only_revert_and_guardrails() {
    let sandbox = SandboxDir::new("env_redirect");
    let target = sandbox.path().join("DevCache").join("uv");

    let store = MockEnvRegistryStore::new();
    store.seed(
        "UV_CACHE_DIR",
        EnvRegistryValue::expand_sz(r"%LOCALAPPDATA%\uv\cache"),
    );
    let broadcaster = MockEnvBroadcaster::new();
    let redirector = EnvRedirector::new(
        test_guard(),
        store,
        broadcaster,
        MockLockInspector::unlocked(),
        MockVolumeProbe::dual_drive(100_000_000, 100_000_000),
    );
    let mut audit = AuditLogStore::open_in_memory().unwrap();

    // Apply RedirectOnly
    let req = EnvRedirectRequest::redirect_only("UV_CACHE_DIR", &target);
    let plan = redirector.plan(&req).unwrap();
    assert_eq!(
        plan.previous_value,
        Some(EnvRegistryValue::expand_sz(r"%LOCALAPPDATA%\uv\cache"))
    );
    assert!(!plan.target_exists);
    assert_eq!(plan.expected_reclaimed_bytes, 0);

    let report = redirector.apply(&req, Some(&mut audit)).unwrap();
    assert!(target.is_dir());
    assert_eq!(redirector.broadcaster().broadcast_count(), 1);
    assert_eq!(
        redirector.read_current("UV_CACHE_DIR").unwrap(),
        Some(EnvRegistryValue::sz(target.to_string_lossy().into_owned()))
    );
    assert_eq!(report.reclaimed_bytes, 0);

    // Revert restores exact previous REG_EXPAND_SZ value and broadcasts again.
    let revert = redirector
        .revert(
            "UV_CACHE_DIR",
            report.previous_value.as_ref(),
            Some(&mut audit),
        )
        .unwrap();
    assert!(!revert.deleted_value);
    assert_eq!(redirector.broadcaster().broadcast_count(), 2);
    assert_eq!(
        redirector.read_current("UV_CACHE_DIR").unwrap(),
        Some(EnvRegistryValue::expand_sz(r"%LOCALAPPDATA%\uv\cache"))
    );

    // Protected env var and blacklisted paths fail closed.
    let protected_req = EnvRedirectRequest::redirect_only("PATH", &target);
    assert_eq!(
        redirector
            .apply(&protected_req, Some(&mut audit))
            .unwrap_err()
            .code(),
        "protected_env_var"
    );

    let win_target_req =
        EnvRedirectRequest::redirect_only("HF_HOME", PathBuf::from(r"C:\Windows\HF"));
    assert_eq!(
        redirector.plan(&win_target_req).unwrap_err().code(),
        "junction_forbidden"
    );

    // Helper composes rule default_subdir cleanly.
    assert_eq!(
        resolve_env_redirect_target("D:", r"AIModels\Ollama").unwrap(),
        PathBuf::from(r"D:\AIModels\Ollama")
    );
}

#[test]
fn builtin_rules_template_ids_and_env_vars_are_fully_supported_by_core_actions() {
    let rules_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("rules");
    assert!(rules_dir.is_dir(), "rules/ directory must exist");

    let mut template_count = 0usize;
    let mut env_var_count = 0usize;

    for entry in fs::read_dir(&rules_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("yaml") {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("template_id:") {
                let id = rest.trim().trim_matches('"').trim_matches('\'');
                assert!(
                    KNOWN_COMMAND_TEMPLATE_IDS.contains(&id),
                    "rule file '{}' uses template_id '{id}' missing from core-actions whitelist",
                    path.display()
                );
                template_count += 1;
            } else if let Some(rest) = trimmed.strip_prefix("env_var:") {
                let var = rest.trim().trim_matches('"').trim_matches('\'');
                core_actions::validate_env_var_name(var).unwrap_or_else(|e| {
                    panic!(
                        "rule file '{}' uses env_var '{var}' rejected by EnvRedirector: {e}",
                        path.display()
                    )
                });
                env_var_count += 1;
            }
        }
    }

    assert!(
        template_count >= 18,
        "expected >= 18 template_id refs in rules/"
    );
    assert!(env_var_count >= 13, "expected >= 13 env_var refs in rules/");
}

#[test]
fn env_redirector_migration_verifies_sha256_respects_locks_and_preserves_source_on_registry_failure(
) {
    let sandbox = SandboxDir::new("env_migrate");
    let src = sandbox.path().join("old_ollama_models");
    let dst_copy = sandbox.path().join("new_ollama_copy");
    let dst_move = sandbox.path().join("new_ollama_move");
    let dst_fail = sandbox.path().join("new_ollama_regfail");

    fs::create_dir_all(src.join("blobs")).unwrap();
    fs::write(
        src.join("blobs").join("sha256-model.gguf"),
        b"model-weights-payload",
    )
    .unwrap();
    fs::write(src.join("manifest.json"), br#"{"version":1}"#).unwrap();

    // 1. Locked source blocks MoveToTarget via Restart Manager.
    let locked_redir = EnvRedirector::new(
        test_guard(),
        MockEnvRegistryStore::new(),
        MockEnvBroadcaster::new(),
        MockLockInspector::locked_with(vec![LockingProcess {
            pid: 4242,
            process_start_time_100ns: 133_500_000_000_000_000,
            app_name: "ollama.exe".to_string(),
            service_short_name: None,
            app_type: LockingAppType::Console,
            session_id: 1,
            restartable: true,
            executable_path: Some(
                r"C:\Users\Alice\AppData\Local\Programs\Ollama\ollama.exe".to_string(),
            ),
        }]),
        MockVolumeProbe::dual_drive(100_000_000, 100_000_000),
    );
    let move_req = EnvRedirectRequest::redirect_only("OLLAMA_MODELS", &dst_move)
        .with_migration(&src, EnvMigrationMode::MoveToTarget);
    // Dry-run plan MUST catch locking processes upfront before execute!
    assert_eq!(
        locked_redir.plan(&move_req).unwrap_err().code(),
        "locked_by_processes"
    );
    let mut audit = AuditLogStore::open_in_memory().unwrap();
    assert_eq!(
        locked_redir
            .apply(&move_req, Some(&mut audit))
            .unwrap_err()
            .code(),
        "locked_by_processes"
    );
    assert!(src.exists(), "locked source must never be removed");

    // 2. CopyAndKeepSource verifies SHA-256, sets Registry, and keeps original intact.
    let redir = EnvRedirector::new(
        test_guard(),
        MockEnvRegistryStore::new(),
        MockEnvBroadcaster::new(),
        MockLockInspector::unlocked(),
        MockVolumeProbe::dual_drive(100_000_000, 100_000_000),
    );
    let copy_req = EnvRedirectRequest::redirect_only("OLLAMA_MODELS", &dst_copy)
        .with_migration(&src, EnvMigrationMode::CopyAndKeepSource);
    let copy_rep = redir.apply(&copy_req, Some(&mut audit)).unwrap();
    assert_eq!(copy_rep.migrated_files, 2);
    assert!(copy_rep.sha256_root.is_some());
    assert!(!copy_rep.source_removed);
    assert_eq!(copy_rep.reclaimed_bytes, 0);
    assert!(src.join("blobs").join("sha256-model.gguf").exists());
    assert_eq!(
        fs::read(dst_copy.join("blobs").join("sha256-model.gguf")).unwrap(),
        b"model-weights-payload"
    );

    // 3. Registry write failure during MoveToTarget preserves source_dir (zero data loss!).
    redir.store().fail_next_set("simulated access denied");
    let fail_req = EnvRedirectRequest::redirect_only("OLLAMA_MODELS", &dst_fail)
        .with_migration(&src, EnvMigrationMode::MoveToTarget);
    assert_eq!(
        redir.apply(&fail_req, Some(&mut audit)).unwrap_err().code(),
        "env_registry_failed"
    );
    assert!(
        src.join("blobs").join("sha256-model.gguf").exists(),
        "source_dir must remain untouched if Registry write fails"
    );

    // 4. Successful MoveToTarget removes source after verified copy + registry write.
    let move_rep = redir.apply(&move_req, Some(&mut audit)).unwrap();
    assert!(move_rep.source_removed);
    assert_eq!(move_rep.migrated_files, 2);
    assert!(!src.exists());
    assert_eq!(
        fs::read(dst_move.join("blobs").join("sha256-model.gguf")).unwrap(),
        b"model-weights-payload"
    );
    // Same-drive sandbox move honestly reports reclaimed_bytes == 0.
    assert_eq!(move_rep.reclaimed_bytes, 0);
}

#[cfg(windows)]
#[test]
fn real_windows_registry_store_round_trips_isolated_test_subkey() {
    use core_actions::WindowsEnvRegistryStore;
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{RegDeleteKeyW, HKEY_CURRENT_USER};

    let pid = std::process::id();
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let subkey = format!(r"Software\DiskPulse\TestEnvRedirect_{pid}_{ns}");

    struct RegSubkeyCleanup(String);
    impl Drop for RegSubkeyCleanup {
        fn drop(&mut self) {
            let wide: Vec<u16> = self.0.encode_utf16().chain(std::iter::once(0)).collect();
            unsafe {
                let _ = RegDeleteKeyW(HKEY_CURRENT_USER, PCWSTR(wide.as_ptr()));
            }
        }
    }
    let _cleanup = RegSubkeyCleanup(subkey.clone());

    let store = WindowsEnvRegistryStore::current_user_subkey(&subkey).unwrap();
    assert_eq!(store.get_value("UV_CACHE_DIR").unwrap(), None);

    // Write REG_SZ with Chinese Unicode path and verify exact readback.
    let val_sz = EnvRegistryValue::sz(r"D:\开发缓存\uv");
    store.set_value("UV_CACHE_DIR", &val_sz).unwrap();
    assert_eq!(store.get_value("UV_CACHE_DIR").unwrap(), Some(val_sz));

    // Overwrite with REG_EXPAND_SZ and verify type preservation.
    let val_exp = EnvRegistryValue::expand_sz(r"%USERPROFILE%\.cache\uv");
    store.set_value("UV_CACHE_DIR", &val_exp).unwrap();
    assert_eq!(store.get_value("UV_CACHE_DIR").unwrap(), Some(val_exp));

    // Delete value and confirm absence.
    assert!(store.delete_value("UV_CACHE_DIR").unwrap());
    assert!(!store.delete_value("UV_CACHE_DIR").unwrap());
    assert_eq!(store.get_value("UV_CACHE_DIR").unwrap(), None);
}

#[cfg(windows)]
#[test]
fn rev_r1_030_diskpart_fallback_writes_utf16le_bom_for_chinese_and_space_path() {
    use core_actions::{ActionError, ProcessInvocation, ProcessOutput, ProcessRunner};
    use std::sync::Mutex;

    struct InspectDiskpartScriptRunner {
        observed_script_bytes: Mutex<Option<Vec<u8>>>,
    }
    impl ProcessRunner for InspectDiskpartScriptRunner {
        fn run(
            &self,
            _template_id: &'static str,
            invocation: &ProcessInvocation,
        ) -> Result<ProcessOutput, ActionError> {
            assert_eq!(invocation.args.len(), 2);
            assert_eq!(invocation.args[0], "/s");
            let bytes = fs::read(&invocation.args[1]).expect("read temp diskpart script");
            *self.observed_script_bytes.lock().unwrap() = Some(bytes);
            Ok(ProcessOutput {
                exit_code: 0,
                stdout: "DiskPart successfully compacted the virtual disk file.".to_string(),
                stderr: String::new(),
            })
        }
    }

    let sandbox = SandboxDir::new("rev_r1_030_utf16");
    let cn_dir = sandbox.path().join("张三 测试目录");
    fs::create_dir_all(&cn_dir).unwrap();
    let vhdx = cn_dir.join("ext4.vhdx");
    fs::write(&vhdx, vec![0u8; 4096]).unwrap();

    let runner = InspectDiskpartScriptRunner {
        observed_script_bytes: Mutex::new(None),
    };
    let executor = CommandExecutor::new(
        test_guard(),
        runner,
        MockVhdxCompactor::failing("virtdisk unavailable"),
        MockRecycleBinCleaner::new(),
    );

    let tpl = CommandTemplate::CompactVhdx {
        vhdx_path: vhdx.clone(),
        shutdown_wsl_first: false,
        allow_diskpart_fallback: true,
    };
    let report = executor.execute(&tpl, None).unwrap();
    assert_eq!(
        report.vhdx_stats.unwrap().engine,
        VhdxCompactionEngine::DiskpartFallback
    );

    let raw = executor
        .runner()
        .observed_script_bytes
        .lock()
        .unwrap()
        .clone()
        .expect("diskpart script should have been inspected");
    assert!(
        raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE,
        "must begin with UTF-16 LE BOM"
    );
    let units: Vec<u16> = raw[2..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    let text = String::from_utf16(&units).unwrap();
    assert!(text.contains("张三 测试目录\\ext4.vhdx"));
    assert!(text.contains("compact vdisk"));
}

#[test]
fn rev_r1_036_env_redirect_copy_guardrails_and_move_post_rename_toctou() {
    use core_actions::{ActionError, EnvRegistryStore, EnvRegistryValue};
    use std::sync::Mutex;

    let sandbox = SandboxDir::new("rev_r1_036");
    let dst_bad = sandbox.path().join("dst_bad");

    let redir_guard = EnvRedirector::new(
        test_guard(),
        MockEnvRegistryStore::new(),
        MockEnvBroadcaster::new(),
        MockLockInspector::unlocked(),
        MockVolumeProbe::dual_drive(100_000_000, 100_000_000),
    );

    // 1. CopyAndKeepSource MUST reject system core dirs and UNC paths!
    let sys_copy = EnvRedirectRequest::redirect_only("OLLAMA_MODELS", &dst_bad).with_migration(
        PathBuf::from(r"C:\Windows\System32"),
        EnvMigrationMode::CopyAndKeepSource,
    );
    assert_eq!(
        redir_guard.plan(&sys_copy).unwrap_err().code(),
        "blacklist_blocked"
    );
    let unc_copy = EnvRedirectRequest::redirect_only("OLLAMA_MODELS", &dst_bad).with_migration(
        PathBuf::from(r"\\fileserver\share\models"),
        EnvMigrationMode::CopyAndKeepSource,
    );
    assert_eq!(
        redir_guard.plan(&unc_copy).unwrap_err().code(),
        "invalid_path"
    );

    // 2. MoveToTarget MUST detect concurrent writes to `src` after copy and preserve renamed `sib`!
    let src = sandbox.path().join("src_toctou");
    let dst = sandbox.path().join("dst_toctou");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("initial.bin"), b"original bytes").unwrap();

    struct MutateSourceOnSetStore {
        inner: MockEnvRegistryStore,
        src_to_mutate: PathBuf,
        mutated: Mutex<bool>,
    }
    impl EnvRegistryStore for MutateSourceOnSetStore {
        fn get_value(&self, var_name: &str) -> Result<Option<EnvRegistryValue>, ActionError> {
            self.inner.get_value(var_name)
        }
        fn set_value(&self, var_name: &str, value: &EnvRegistryValue) -> Result<(), ActionError> {
            self.inner.set_value(var_name, value)?;
            // Simulate another process writing a brand-new file into `src` during multi-GB copy
            // right before `fs::rename(src, sib)` + delete.
            let mut flag = self.mutated.lock().unwrap();
            if !*flag {
                fs::write(self.src_to_mutate.join("late_write.txt"), b"must survive").unwrap();
                *flag = true;
            }
            Ok(())
        }
        fn delete_value(&self, var_name: &str) -> Result<bool, ActionError> {
            self.inner.delete_value(var_name)
        }
    }

    let redir_toctou = EnvRedirector::new(
        test_guard(),
        MutateSourceOnSetStore {
            inner: MockEnvRegistryStore::new(),
            src_to_mutate: src.clone(),
            mutated: Mutex::new(false),
        },
        MockEnvBroadcaster::new(),
        MockLockInspector::unlocked(),
        MockVolumeProbe::dual_drive(100_000_000, 100_000_000),
    );
    let move_req = EnvRedirectRequest::redirect_only("OLLAMA_MODELS", &dst)
        .with_migration(&src, EnvMigrationMode::MoveToTarget);
    let rep = redir_toctou.apply(&move_req, None).unwrap();
    assert!(!rep.source_removed, "diverged sibling MUST NOT be deleted");
    assert_eq!(rep.reclaimed_bytes, 0);
    assert!(
        rep.warnings.iter().any(|w| w.contains("保留旧目录快照")),
        "expected preservation warning, got {:?}",
        rep.warnings
    );

    // Confirm the preserved `.diskpulse_env_deleting_*` sibling still contains `late_write.txt`!
    let preserved = fs::read_dir(sandbox.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("src_toctou.diskpulse_env_deleting_"))
        })
        .expect("preserved sibling directory must exist on disk");
    assert_eq!(
        fs::read(preserved.join("late_write.txt")).unwrap(),
        b"must survive"
    );
}

#[test]
fn rev_r1_040_service_step_success_reflects_real_exit_codes() {
    use core_actions::{ActionError, ProcessInvocation, ProcessOutput, ProcessRunner};
    use std::sync::Mutex;

    struct ServiceCodeRunner {
        codes: Mutex<std::collections::VecDeque<i32>>,
    }
    impl ProcessRunner for ServiceCodeRunner {
        fn run(
            &self,
            _template_id: &'static str,
            _invocation: &ProcessInvocation,
        ) -> Result<ProcessOutput, ActionError> {
            let code = self.codes.lock().unwrap().pop_front().unwrap_or(0);
            Ok(ProcessOutput {
                exit_code: code,
                stdout: String::new(),
                stderr: String::new(),
            })
        }
    }

    let sandbox = SandboxDir::new("rev_r1_040_svc");
    let fake_windows = sandbox.path().join("FakeWindows");
    fs::create_dir_all(fake_windows.join(r"SoftwareDistribution\Download")).unwrap();

    // wuauserv stop -> 1062 (already stopped => success=true)
    // bits stop -> 5 (access denied => success=false)
    // bits start -> 0 (started => success=true)
    // wuauserv start -> 1058 (disabled => success=false)
    let runner = ServiceCodeRunner {
        codes: Mutex::new(std::collections::VecDeque::from([1062, 5, 0, 1058])),
    };
    let executor = CommandExecutor::new(
        test_guard(),
        runner,
        MockVhdxCompactor::succeeding(0, 0),
        MockRecycleBinCleaner::new(),
    )
    .with_windows_root_override(&fake_windows);
    let rep = executor
        .execute(&CommandTemplate::WindowsUpdateCacheClean, None)
        .unwrap();
    assert!(rep.steps[0].success, "sc stop 1062 should be success=true");
    assert!(!rep.steps[1].success, "sc stop 5 must be success=false");
    assert!(rep.steps[2].success, "sc start 0 should be success=true");
    assert!(!rep.steps[3].success, "sc start 1058 must be success=false");
}

#[test]
fn pnputil_batch_skips_in_use_and_continues_remaining_packages() {
    let exec = mock_executor(MockVhdxCompactor::succeeding(0, 0));

    // 1. Mixed batch: first package is in use (0xE000023D / -536870339), second succeeds, third needs reboot (3010).
    exec.runner()
        .enqueue_response("pnputil.exe", Ok(ProcessOutput::failure(-536870339, "")));
    exec.runner().enqueue_response(
        "pnputil.exe",
        Ok(ProcessOutput::success("Deleted oem54.inf")),
    );
    exec.runner().enqueue_response(
        "pnputil.exe",
        Ok(ProcessOutput {
            exit_code: 3010,
            stdout: "Driver package deleted. Reboot required.".to_string(),
            stderr: String::new(),
        }),
    );

    let batch = CommandTemplate::PnputilDeleteOldDrivers {
        oem_inf_names: vec![
            "oem37.inf".to_string(),
            "oem54.inf".to_string(),
            "oem55.inf".to_string(),
        ],
        force: false,
    };
    let report = exec
        .execute(&batch, None)
        .expect("mixed batch must not fail-fast");
    assert_eq!(
        report.steps.len(),
        3,
        "all three packages must be attempted"
    );
    assert!(
        !report.steps[0].success,
        "in-use oem37.inf must be marked skipped/warn"
    );
    assert!(report.steps[0].stderr.contains("安全跳过"));
    assert!(
        report.steps[1].success,
        "oem54.inf must succeed even after oem37.inf failed"
    );
    assert!(
        report.steps[2].success,
        "3010 reboot-required must be treated as success"
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("oem37.inf") && w.contains("0xE000023D")),
        "expected readable in-use warning, got: {:?}",
        report.warnings
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("oem55.inf") && w.contains("3010")),
        "expected reboot-required warning, got: {:?}",
        report.warnings
    );

    // 2. All selected packages are in use: returns Ok with honest warnings instead of internal_error.
    exec.runner()
        .enqueue_response("pnputil.exe", Ok(ProcessOutput::failure(-536870339, "")));
    let single_in_use = CommandTemplate::PnputilDeleteOldDrivers {
        oem_inf_names: vec!["oem37.inf".to_string()],
        force: false,
    };
    let rep_all_skipped = exec
        .execute(&single_in_use, None)
        .expect("all-in-use batch should report safe skip instead of hard error");
    assert_eq!(rep_all_skipped.steps.len(), 1);
    assert!(!rep_all_skipped.steps[0].success);
    assert!(!rep_all_skipped.warnings.is_empty());

    // 3. Hard failure (ERROR_ACCESS_DENIED = 5) on all packages still returns CommandExecutionFailed.
    exec.runner().enqueue_response(
        "pnputil.exe",
        Ok(ProcessOutput::failure(5, "Access is denied.")),
    );
    let err = exec
        .execute(&single_in_use, None)
        .expect_err("access denied on all packages must return CommandExecutionFailed");
    assert_eq!(err.code(), "command_execution_failed");
    assert!(err.to_string().contains("权限不足"));
}

#[test]
fn windows_search_rebuild_disables_com_auto_restart_cleans_wal_and_restores_on_lock() {
    let sandbox = SandboxDir::new("wsearch_rebuild_full");
    let fake_program_data = sandbox.path().join("ProgramData");
    let search_dir = fake_program_data
        .join("Microsoft")
        .join("Search")
        .join("Data")
        .join("Applications")
        .join("Windows");
    fs::create_dir_all(&search_dir).unwrap();
    fs::write(search_dir.join("Windows.db"), vec![1u8; 8192]).unwrap();
    fs::write(search_dir.join("Windows.db-wal"), vec![2u8; 4096]).unwrap();
    fs::write(search_dir.join("Windows.db-shm"), vec![3u8; 1024]).unwrap();
    fs::write(search_dir.join("keep.txt"), b"keep").unwrap();

    let qc_delayed = "\
[SC] QueryServiceConfig SUCCESS

SERVICE_NAME: WSearch
        TYPE               : 10  WIN32_OWN_PROCESS
        START_TYPE         : 2   AUTO_START  (DELAYED)
";
    let stop_pending = "\
SERVICE_NAME: WSearch
        STATE              : 3  STOP_PENDING
";
    let state_stopped = "\
SERVICE_NAME: WSearch
        STATE              : 1  STOPPED
";

    let exec = mock_executor(MockVhdxCompactor::succeeding(0, 0))
        .with_program_data_override(&fake_program_data);
    exec.runner()
        .enqueue_response("sc.exe", Ok(ProcessOutput::success(qc_delayed)));
    exec.runner().enqueue_response(
        "sc.exe",
        Ok(ProcessOutput::success("[SC] ChangeServiceConfig SUCCESS")),
    );
    exec.runner()
        .enqueue_response("sc.exe", Ok(ProcessOutput::success(stop_pending)));
    exec.runner()
        .enqueue_response("sc.exe", Ok(ProcessOutput::success(state_stopped)));
    exec.runner().enqueue_response(
        "sc.exe",
        Ok(ProcessOutput::success("[SC] ChangeServiceConfig SUCCESS")),
    );
    exec.runner()
        .enqueue_response("sc.exe", Ok(ProcessOutput::success("START_PENDING")));

    let report = exec
        .execute(&CommandTemplate::WindowsSearchRebuild, None)
        .expect("Windows Search rebuild should succeed");
    assert!(!search_dir.join("Windows.db").exists());
    assert!(!search_dir.join("Windows.db-wal").exists());
    assert!(!search_dir.join("Windows.db-shm").exists());
    assert!(search_dir.join("keep.txt").exists());
    assert!(report.reclaimed_bytes >= 8192 + 4096 + 1024);

    let cmds: Vec<Vec<String>> = exec
        .runner()
        .recorded_invocations()
        .into_iter()
        .map(|i| i.args)
        .collect();
    assert_eq!(
        cmds,
        vec![
            vec!["qc", "WSearch"],
            vec!["config", "WSearch", "start=", "disabled"],
            vec!["stop", "WSearch"],
            vec!["query", "WSearch"],
            vec!["config", "WSearch", "start=", "delayed-auto"],
            vec!["start", "WSearch"],
        ]
    );

    // Verify that if `Windows.db` remains exclusively locked (os error 32), the executor
    // returns a friendly Chinese ActionError::CommandFailed AND still restores WSearch config
    // and restarts the service.
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        let db_path = search_dir.join("Windows.db");
        fs::write(&db_path, vec![9u8; 4096]).unwrap();
        let _exclusive_lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&db_path)
            .unwrap();

        let exec_locked = mock_executor(MockVhdxCompactor::succeeding(0, 0))
            .with_program_data_override(&fake_program_data);
        exec_locked
            .runner()
            .enqueue_response("sc.exe", Ok(ProcessOutput::success(qc_delayed)));
        exec_locked
            .runner()
            .enqueue_response("sc.exe", Ok(ProcessOutput::success("ok")));
        exec_locked
            .runner()
            .enqueue_response("sc.exe", Ok(ProcessOutput::success(state_stopped)));
        exec_locked
            .runner()
            .enqueue_response("sc.exe", Ok(ProcessOutput::success("ok")));
        exec_locked
            .runner()
            .enqueue_response("sc.exe", Ok(ProcessOutput::success("ok")));

        let err = exec_locked
            .execute(&CommandTemplate::WindowsSearchRebuild, None)
            .expect_err("exclusively locked Windows.db must return friendly error");
        let msg = err.to_string();
        assert!(
            msg.contains("仍被系统进程") && msg.contains("已自动恢复 WSearch 服务"),
            "unexpected locked error message: {msg}"
        );
        let locked_cmds: Vec<Vec<String>> = exec_locked
            .runner()
            .recorded_invocations()
            .into_iter()
            .map(|i| i.args)
            .collect();
        assert_eq!(
            locked_cmds,
            vec![
                vec!["qc", "WSearch"],
                vec!["config", "WSearch", "start=", "disabled"],
                vec!["stop", "WSearch"],
                vec!["config", "WSearch", "start=", "delayed-auto"],
                vec!["start", "WSearch"],
            ]
        );
    }
}

#[test]
fn e43b_compact_vhdx_defaults_and_wsl_shutdown_hard_gate() {
    use core_actions::{
        build_docker_prune_invocation, parse_docker_prune_reclaimed_bytes, poll_vhdx_unlocked_with,
        MockVhdxLockVerifier, VhdxLockProbeOutcome,
    };
    use core_protocol::CancelToken;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    // 1. `shutdown_wsl_first` defaults to `false` in both `from_template_id` and serde JSON.
    let mut params = BTreeMap::new();
    params.insert(
        "vhdx_path".to_string(),
        r"C:\Users\Alice\AppData\Local\wsl\ext4.vhdx".to_string(),
    );
    let parsed = CommandTemplate::from_template_id("compact_vhdx", &params).unwrap();
    assert!(matches!(
        parsed,
        CommandTemplate::CompactVhdx {
            shutdown_wsl_first: false,
            allow_diskpart_fallback: true,
            ..
        }
    ));
    let json_parsed: CommandTemplate = serde_json::from_str(
        r#"{"template_id":"compact_vhdx","vhdx_path":"C:\\Users\\Alice\\AppData\\Local\\wsl\\ext4.vhdx"}"#,
    )
    .unwrap();
    assert!(matches!(
        json_parsed,
        CommandTemplate::CompactVhdx {
            shutdown_wsl_first: false,
            ..
        }
    ));

    let sandbox = SandboxDir::new("e43b_wsl_gate");
    let vhdx = sandbox.path().join("ext4.vhdx");
    fs::write(&vhdx, vec![0u8; 4096]).unwrap();

    // 2. Non-zero `wsl --shutdown` (not benign no-running/no-installed) MUST abort before
    //    invoking `virtdisk.dll` or `diskpart.exe`.
    let exec_fail = mock_executor(MockVhdxCompactor::succeeding(10_000, 2_000));
    exec_fail.runner().enqueue_response(
        "wsl.exe",
        Ok(ProcessOutput {
            exit_code: -1,
            stdout: String::new(),
            stderr: "Catastrophic failure".to_string(),
        }),
    );
    let tpl_shutdown = CommandTemplate::CompactVhdx {
        vhdx_path: vhdx.clone(),
        shutdown_wsl_first: true,
        allow_diskpart_fallback: true,
    };
    let err = exec_fail.execute(&tpl_shutdown, None).unwrap_err();
    assert_eq!(err.code(), "command_execution_failed");
    assert!(
        exec_fail.vhdx_compactor().recorded_paths().is_empty(),
        "virtdisk.dll must NEVER be called after failed wsl --shutdown"
    );
    assert_eq!(
        exec_fail.runner().recorded_invocations().len(),
        1,
        "diskpart.exe must NEVER be called after failed wsl --shutdown"
    );

    // 3. Explicit "no installed/running distributions" message (including stray NULs from UTF-16LE)
    //    is permitted to continue with a warning.
    let exec_benign = mock_executor(MockVhdxCompactor::succeeding(10_000, 2_000));
    exec_benign.runner().enqueue_response(
        "wsl.exe",
        Ok(ProcessOutput {
            exit_code: 1,
            stdout: "Windows Subsystem for Linux has no installed distributions.\r\n"
                .chars()
                .flat_map(|c| [c, '\0'])
                .collect(),
            stderr: String::new(),
        }),
    );
    let report = exec_benign.execute(&tpl_shutdown, None).unwrap();
    assert_eq!(report.reclaimed_bytes, 8_000);
    assert_eq!(exec_benign.vhdx_compactor().recorded_paths().len(), 1);
    assert!(!report.warnings.is_empty());

    // 4. Independent lock verification blocks compaction even when `shutdown_wsl_first == false`.
    let exec_locked = mock_executor(MockVhdxCompactor::succeeding(10_000, 2_000))
        .with_vhdx_lock_verifier(MockVhdxLockVerifier::always_locked("vmmem.exe"));
    let tpl_no_shutdown = CommandTemplate::CompactVhdx {
        vhdx_path: vhdx.clone(),
        shutdown_wsl_first: false,
        allow_diskpart_fallback: true,
    };
    let lock_err = exec_locked.execute(&tpl_no_shutdown, None).unwrap_err();
    assert_eq!(lock_err.code(), "locked_by_processes");
    assert!(exec_locked.vhdx_compactor().recorded_paths().is_empty());
    assert!(exec_locked.runner().recorded_invocations().is_empty());

    // 5. Polling helper: retries until unlocked, fails with `locked_by_processes` on timeout,
    //    and respects cooperative cancellation.
    let attempts = AtomicUsize::new(0);
    poll_vhdx_unlocked_with(
        &vhdx,
        Duration::from_secs(10),
        Duration::from_secs(1),
        None,
        |_| {
            if attempts.fetch_add(1, Ordering::SeqCst) < 2 {
                VhdxLockProbeOutcome::Locked {
                    processes: Vec::new(),
                    reason: "still busy".to_string(),
                }
            } else {
                VhdxLockProbeOutcome::Unlocked
            }
        },
        |_| {},
    )
    .expect("should succeed once unlocked within 10s");
    assert_eq!(attempts.load(Ordering::SeqCst), 3);

    let timeout_attempts = AtomicUsize::new(0);
    let timeout_err = poll_vhdx_unlocked_with(
        &vhdx,
        Duration::from_secs(3),
        Duration::from_secs(1),
        None,
        |_| {
            timeout_attempts.fetch_add(1, Ordering::SeqCst);
            VhdxLockProbeOutcome::Locked {
                processes: Vec::new(),
                reason: "check failed".to_string(),
            }
        },
        |_| {},
    )
    .unwrap_err();
    assert_eq!(timeout_err.code(), "locked_by_processes");
    assert_eq!(timeout_attempts.load(Ordering::SeqCst), 4);

    let cancel = CancelToken::new();
    let cancel_clone = cancel.clone();
    let cancel_err = poll_vhdx_unlocked_with(
        &vhdx,
        Duration::from_secs(10),
        Duration::from_secs(1),
        Some(&cancel),
        |_| {
            cancel_clone.cancel();
            VhdxLockProbeOutcome::Locked {
                processes: Vec::new(),
                reason: "busy".to_string(),
            }
        },
        |_| {},
    )
    .unwrap_err();
    assert_eq!(cancel_err.code(), "operation_cancelled");

    // 6. Real Windows exclusive-open probe detects an active exclusive writer handle.
    #[cfg(windows)]
    {
        use core_actions::VhdxLockVerifier;
        use core_actions::WindowsVhdxLockVerifier;
        use std::os::windows::fs::OpenOptionsExt;
        let _holder = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&vhdx)
            .unwrap();
        let verifier = WindowsVhdxLockVerifier {
            timeout: Duration::from_millis(50),
            interval: Duration::from_millis(25),
        };
        let err = verifier.verify_unlocked(&vhdx, None).unwrap_err();
        assert_eq!(err.code(), "locked_by_processes");
    }

    // 7. Context-pinned Docker prune invocation & reclaimed-size parser.
    let inv = build_docker_prune_invocation(
        &CommandTemplate::DockerBuilderPrune {
            until_hours: Some(24),
            keep_storage_mb: Some(1024),
            all: true,
        },
        "desktop-linux",
    )
    .unwrap();
    assert_eq!(
        inv.args,
        vec![
            "--context",
            "desktop-linux",
            "builder",
            "prune",
            "--force",
            "--all",
            "--filter",
            "until=24h",
            "--keep-storage",
            "1024MB",
        ]
    );
    assert!(
        build_docker_prune_invocation(&CommandTemplate::DockerImagePruneDangling, "--bad").is_err()
    );
    assert_eq!(
        parse_docker_prune_reclaimed_bytes("Total: 1.5GB\n"),
        Some(1_500_000_000)
    );
    assert_eq!(
        parse_docker_prune_reclaimed_bytes("Deleted Images:\nTotal reclaimed space: 0B\n"),
        Some(0)
    );
    assert_eq!(parse_docker_prune_reclaimed_bytes("no summary"), None);
}
