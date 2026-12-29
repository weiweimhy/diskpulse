#![cfg(windows)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use core_mft::decode_tree_binary;
use core_protocol::{
    normalize_volume, read_json_frame, write_json_frame, BackendKind, HelperConnectionState,
    IpcCommand, IpcErrorCode, IpcRequestEnvelope, IpcResponse, IpcResponseEnvelope,
    PrivilegedBackend, ScanMode, ScanVolumeIpcRequest, IPC_PROTOCOL_VERSION,
};
use core_rules::InstalledSoftwareInventory;
use diskpulse_helper::pipe::{NamedPipeClient, PipeConnectError};
use diskpulse_helper::security::{open_process_for_wait, query_process_creation_time};
use diskpulse_helper::{
    collect_current_user_context, generate_helper_pipe_name, query_current_process_creation_time,
    query_current_process_sid, run_server, DirectProcessLauncher, HelperClientConfig,
    HelperLaunchSpec, HelperLauncher, HelperServerConfig, OnDemandHelperBackend, ServerExitReason,
};

fn helper_exe_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_diskpulse-helper"))
}

struct TempTestDir(PathBuf);

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let unique = format!(
            "{prefix}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(unique);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Helper sub-process entrypoint invoked only when `DISKPULSE_TEST_ROGUE_PIPE` is set.
/// Attempts to connect to another PID's Named Pipe and send a `Ping`; must be rejected with
/// zero response bytes read from the Helper server.
#[test]
fn rogue_pipe_probe_child() {
    let Ok(pipe_name) = std::env::var("DISKPULSE_TEST_ROGUE_PIPE") else {
        return;
    };

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut client = loop {
        match NamedPipeClient::connect(&pipe_name) {
            Ok(c) => break c,
            Err(PipeConnectError::NotReady(_)) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(PipeConnectError::AccessDenied(_)) => {
                // Access denied at DACL layer is also a valid rejection.
                return;
            }
            Err(err) => panic!("unexpected rogue probe connect error: {err:?}"),
        }
    };

    let user_ctx = collect_current_user_context().unwrap();
    let req = IpcRequestEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        request_id: 1,
        user_context: user_ctx,
        command: IpcCommand::Ping,
    };

    // Either the write fails immediately or the subsequent read returns PipeBroken (EOF) because
    // the server calls DisconnectNamedPipe before reading/writing a single byte.
    let _ = write_json_frame(&mut client, &req);
    let resp: Result<IpcResponseEnvelope, _> = read_json_frame(&mut client);
    assert!(
        resp.is_err(),
        "rogue third-party PID must never receive a response envelope from Helper, got {resp:?}"
    );
    assert_eq!(resp.unwrap_err().code, IpcErrorCode::PipeBroken);
}

/// Helper sub-process entrypoint invoked only when `DISKPULSE_TEST_DUMMY_UI` is set.
/// Sleeps until terminated by the parent test to simulate a live UI process crashing/exiting.
#[test]
fn dummy_ui_sleep_child() {
    if std::env::var("DISKPULSE_TEST_DUMMY_UI").is_err() {
        return;
    }
    std::thread::sleep(Duration::from_secs(30));
}

#[test]
fn end_to_end_ping_status_volumes_scan_inventory_reserved_and_shutdown() {
    let user_ctx = collect_current_user_context().unwrap();
    let backend = OnDemandHelperBackend::with_launcher(
        HelperClientConfig {
            helper_exe_override: Some(helper_exe_path()),
            idle_timeout_secs: 30,
            startup_timeout: Duration::from_secs(10),
        },
        Arc::new(DirectProcessLauncher),
    );

    // 1. status() before first request must remain Stopped and never spawn Helper.
    assert_eq!(backend.backend_kind(), BackendKind::OnDemandHelper);
    let initial = backend.status();
    assert_eq!(initial.state, HelperConnectionState::Stopped);
    assert_eq!(initial.helper_pid, None);

    // 2. Ping launches real diskpulse-helper.exe, verifies kernel PID binding & handshake.
    let pong = backend.ping(&user_ctx).unwrap();
    assert!(pong.helper_pid > 0);
    assert_ne!(pong.helper_pid, std::process::id());
    assert_eq!(pong.helper_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(pong.idle_timeout_ms, 30_000);

    let connected = backend.status();
    assert_eq!(connected.state, HelperConnectionState::Connected);
    assert_eq!(connected.helper_pid, Some(pong.helper_pid));
    let pipe_name = connected.pipe_name.as_deref().unwrap();
    let (embedded_pid, _) = core_protocol::parse_helper_pipe_name(pipe_name).unwrap();
    assert_eq!(embedded_pid, std::process::id());

    // 3. GetStatus & ListVolumes reuse the exact same Helper process.
    let remote_status = backend.get_remote_status(&user_ctx).unwrap();
    assert_eq!(remote_status.helper_pid, Some(pong.helper_pid));
    assert_eq!(remote_status.state, HelperConnectionState::Connected);

    let volumes = backend.list_volumes(&user_ctx).unwrap();
    assert!(!volumes.is_empty());
    assert!(volumes.iter().any(|v| v.is_system_drive));

    // 4. ScanVolume(force_fallback=true) over a bounded sandbox directory + BinaryTreeV1 decode.
    let sandbox = TempTestDir::new("diskpulse_ipc_scan");
    let nested = sandbox.path().join("alpha").join("beta");
    fs::create_dir_all(&nested).unwrap();
    fs::write(sandbox.path().join("root_a.bin"), vec![0xAAu8; 8192]).unwrap();
    fs::write(nested.join("deep_b.log"), vec![0xBBu8; 16_384]).unwrap();

    let sandbox_str = sandbox.path().to_string_lossy().into_owned();
    let vol_prefix = &sandbox_str[..2];
    let canonical_vol = normalize_volume(vol_prefix).unwrap();

    let mut scan_req = ScanVolumeIpcRequest::new(&canonical_vol);
    scan_req.force_fallback = true;
    scan_req.query_vss = false;
    scan_req.fallback_root_override = Some(sandbox_str.clone());

    let scan_out = backend.scan_volume(&user_ctx, &scan_req).unwrap();
    assert_eq!(scan_out.meta.summary.volume, canonical_vol);
    assert_eq!(scan_out.meta.summary.scan_mode, ScanMode::WalkFallback);
    assert!(scan_out.meta.summary.is_accounting_consistent());
    assert_eq!(
        scan_out.meta.binary_byte_len as usize,
        scan_out.binary_tree_payload.len()
    );

    let decoded_tree = decode_tree_binary(&scan_out.binary_tree_payload).unwrap();
    assert_eq!(decoded_tree.len(), scan_out.meta.binary_node_count as usize);
    assert_eq!(decoded_tree.volume(), canonical_vol);
    assert_eq!(decoded_tree.stats().total_files, 2);
    assert_eq!(decoded_tree.stats().total_dirs, 2);
    assert_eq!(decoded_tree.stats().total_logical_bytes, 8192 + 16_384);
    assert!(decoded_tree
        .find_by_path(&format!(r"{canonical_vol}\alpha\beta\deep_b.log"))
        .is_some());

    // 5. CollectSoftwareInventory succeeds using explicit user_ctx.user_sid.
    let inv_payload = backend.collect_software_inventory(&user_ctx).unwrap();
    let inv: InstalledSoftwareInventory = serde_json::from_str(&inv_payload.json).unwrap();
    assert!(
        !inv.uninstall_entries.is_empty() || !inv.appx_packages.is_empty(),
        "expected local Windows host to report at least one installed app or Appx package"
    );

    // 6. Reserved P3/V1.5 commands return standardized UnsupportedCommand without dropping pipe.
    let action_err = backend
        .send_command(
            &user_ctx,
            IpcCommand::ReservedAction {
                action: "quarantine".to_string(),
            },
        )
        .unwrap_err();
    assert_eq!(action_err.code, IpcErrorCode::UnsupportedCommand);

    let usn_err = backend
        .send_command(
            &user_ctx,
            IpcCommand::ReservedUsn {
                operation: "query_delta".to_string(),
            },
        )
        .unwrap_err();
    assert_eq!(usn_err.code, IpcErrorCode::UnsupportedCommand);

    // Confirm same Helper PID handled every single call.
    let pong2 = backend.ping(&user_ctx).unwrap();
    assert_eq!(pong2.helper_pid, pong.helper_pid);

    // 7. Explicit Shutdown cleanly exits the Helper process with zero leftover process.
    let helper_watch = open_process_for_wait(pong.helper_pid).ok();
    backend.shutdown().unwrap();
    assert_eq!(backend.status().state, HelperConnectionState::Stopped);
    if let Some(handle) = helper_watch {
        assert!(
            handle.wait_signaled(2_000),
            "Helper process did not exit after Shutdown"
        );
        assert_eq!(handle.try_process_exit_code(), Some(0));
    }
}

#[test]
fn rejects_unauthorized_third_party_pid_before_io_and_allows_legitimate_client() {
    let my_pid = std::process::id();
    let my_creation_ft = query_current_process_creation_time().unwrap();
    let my_sid = query_current_process_sid().unwrap();
    let pipe_name = generate_helper_pipe_name(my_pid).unwrap();
    let user_ctx = collect_current_user_context().unwrap();

    let spec = HelperLaunchSpec {
        helper_exe: helper_exe_path(),
        pipe_name: pipe_name.clone(),
        client_pid: my_pid,
        client_creation_ft: my_creation_ft,
        client_sid: my_sid,
        idle_timeout_secs: 30,
    };
    let launched = DirectProcessLauncher.launch(&spec).unwrap();

    // Wait briefly for the pipe server to begin listening.
    std::thread::sleep(Duration::from_millis(120));

    // Spawn a distinct OS process (different PID) to probe the Named Pipe.
    let current_test_exe = std::env::current_exe().unwrap();
    let rogue_status = Command::new(&current_test_exe)
        .args(["--exact", "rogue_pipe_probe_child"])
        .env("DISKPULSE_TEST_ROGUE_PIPE", &pipe_name)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .status()
        .unwrap();
    assert!(
        rogue_status.success(),
        "rogue child probe assertion failed (exit={rogue_status:?})"
    );

    // Helper must still be alive waiting for the legitimate client!
    assert_eq!(
        launched.try_exit_code(),
        None,
        "Helper must survive a rejected rogue probe and continue waiting for legitimate UI"
    );

    // Now the legitimate UI PID connects, passes 3-layer auth, and completes Ping + Shutdown.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut client = loop {
        match NamedPipeClient::connect(&pipe_name) {
            Ok(c) => break c,
            Err(PipeConnectError::NotReady(_)) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => {
                panic!("legitimate client failed to connect after rogue rejection: {err:?}")
            }
        }
    };
    assert_eq!(client.server_process_id().unwrap(), launched.pid);

    let ping_req = IpcRequestEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        request_id: 1,
        user_context: user_ctx.clone(),
        command: IpcCommand::Ping,
    };
    write_json_frame(&mut client, &ping_req).unwrap();
    let ping_resp: IpcResponseEnvelope = read_json_frame(&mut client).unwrap();
    match ping_resp.result.unwrap() {
        IpcResponse::Pong(pong) => assert_eq!(pong.helper_pid, launched.pid),
        other => panic!("unexpected response: {other:?}"),
    }

    let shutdown_req = IpcRequestEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        request_id: 2,
        user_context: user_ctx,
        command: IpcCommand::Shutdown {
            reason: "test_complete".to_string(),
        },
    };
    write_json_frame(&mut client, &shutdown_req).unwrap();
    let shutdown_resp: IpcResponseEnvelope = read_json_frame(&mut client).unwrap();
    assert!(matches!(
        shutdown_resp.result.unwrap(),
        IpcResponse::Ack { .. }
    ));
    drop(client);

    let exit_code = launched
        .wait_for_exit(Duration::from_secs(3))
        .expect("Helper did not exit after Shutdown");
    assert_eq!(exit_code, 0);
}

#[test]
fn auto_exits_on_short_idle_timeout() {
    let my_pid = std::process::id();
    let my_creation_ft = query_current_process_creation_time().unwrap();
    let my_sid = query_current_process_sid().unwrap();
    let pipe_name = generate_helper_pipe_name(my_pid).unwrap();
    let user_ctx = collect_current_user_context().unwrap();

    let server_cfg = HelperServerConfig {
        pipe_name: pipe_name.clone(),
        client_pid: my_pid,
        client_creation_ft: my_creation_ft,
        client_sid: my_sid,
        idle_timeout: Duration::from_millis(400),
        startup_timeout: Duration::from_secs(5),
    };

    let server_thread = std::thread::spawn(move || run_server(server_cfg));

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut client = loop {
        match NamedPipeClient::connect(&pipe_name) {
            Ok(c) => break c,
            Err(PipeConnectError::NotReady(_)) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(err) => panic!("failed to connect to short-idle server: {err:?}"),
        }
    };

    let ping_req = IpcRequestEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        request_id: 1,
        user_context: user_ctx,
        command: IpcCommand::Ping,
    };
    write_json_frame(&mut client, &ping_req).unwrap();
    let ping_resp: IpcResponseEnvelope = read_json_frame(&mut client).unwrap();
    assert!(matches!(ping_resp.result.unwrap(), IpcResponse::Pong(_)));

    // Stay idle beyond 400ms and verify the server exits cleanly with IdleTimeout.
    let started_idle = Instant::now();
    let exit_reason = server_thread.join().unwrap().unwrap();
    let elapsed = started_idle.elapsed();
    assert_eq!(exit_reason, ServerExitReason::IdleTimeout);
    assert!(
        elapsed >= Duration::from_millis(300) && elapsed < Duration::from_secs(3),
        "unexpected idle timeout duration: {elapsed:?}"
    );
}

#[test]
fn auto_exits_promptly_when_ui_process_terminates() {
    let current_test_exe = std::env::current_exe().unwrap();
    let mut dummy_ui = Command::new(&current_test_exe)
        .args(["--exact", "dummy_ui_sleep_child"])
        .env("DISKPULSE_TEST_DUMMY_UI", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let dummy_pid = dummy_ui.id();
    let dummy_creation_ft = query_process_creation_time(dummy_pid).unwrap();
    let my_sid = query_current_process_sid().unwrap();
    let pipe_name = generate_helper_pipe_name(dummy_pid).unwrap();

    let spec = HelperLaunchSpec {
        helper_exe: helper_exe_path(),
        pipe_name,
        client_pid: dummy_pid,
        client_creation_ft: dummy_creation_ft,
        client_sid: my_sid,
        idle_timeout_secs: 300,
    };
    let helper = DirectProcessLauncher.launch(&spec).unwrap();

    // Give Helper time to initialize pipe and enter accept wait.
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(
        helper.try_exit_code(),
        None,
        "Helper should still be waiting while dummy UI is alive"
    );

    // Simulate abrupt UI crash / Task Manager kill.
    let killed_at = Instant::now();
    let _ = dummy_ui.kill();
    let _ = dummy_ui.wait();

    let exit_code = helper
        .wait_for_exit(Duration::from_millis(1_500))
        .expect("Helper must exit promptly when bound UI process terminates");
    let elapsed = killed_at.elapsed();
    assert_eq!(exit_code, 0);
    assert!(
        elapsed < Duration::from_millis(1_500),
        "Helper took too long to exit after UI termination: {elapsed:?}"
    );
}

#[test]
fn enforces_user_sid_match_and_recovers_after_helper_crash() {
    let user_ctx = collect_current_user_context().unwrap();
    let backend = OnDemandHelperBackend::with_launcher(
        HelperClientConfig {
            helper_exe_override: Some(helper_exe_path()),
            idle_timeout_secs: 30,
            startup_timeout: Duration::from_secs(10),
        },
        Arc::new(DirectProcessLauncher),
    );

    let pong1 = backend.ping(&user_ctx).unwrap();

    // Request with a mismatched SID must be rejected with AuthRejected.
    let mut forged_ctx = user_ctx.clone();
    forged_ctx.user_sid = "S-1-5-21-1111111111-2222222222-3333333333-500".to_string();
    let forged_err = backend.ping(&forged_ctx).unwrap_err();
    assert_eq!(forged_err.code, IpcErrorCode::AuthRejected);

    // Simulate external termination of the Helper process.
    let proc_handle = open_process_for_wait(pong1.helper_pid).unwrap();
    assert!(proc_handle.terminate_process(99));
    assert!(proc_handle.wait_signaled(2_000));

    // Next request must transparently clear the broken session, relaunch a fresh Helper, and succeed.
    let pong2 = backend.ping(&user_ctx).unwrap();
    assert_ne!(pong2.helper_pid, pong1.helper_pid);

    backend.shutdown().unwrap();
    assert_eq!(backend.status().state, HelperConnectionState::Stopped);
}

#[test]
fn rejects_duplicate_pipe_instance_squatting() {
    use diskpulse_helper::build_helper_pipe_sddl;
    use diskpulse_helper::pipe::NamedPipeServer;

    let my_pid = std::process::id();
    let my_sid = query_current_process_sid().unwrap();
    let pipe_name = generate_helper_pipe_name(my_pid).unwrap();
    let sddl = build_helper_pipe_sddl(&my_sid, &my_sid).unwrap();

    let _first = NamedPipeServer::create(&pipe_name, &sddl).unwrap();
    let second = NamedPipeServer::create(&pipe_name, &sddl);
    assert!(
        second.is_err(),
        "FILE_FLAG_FIRST_PIPE_INSTANCE + nMaxInstances=1 must reject duplicate pipe creation"
    );
}

#[test]
fn rev_r1_029_helper_rejects_non_dry_run_compact_vhdx_with_wsl_shutdown() {
    use core_actions::CommandTemplate;

    let user_ctx = collect_current_user_context().unwrap();
    let backend = OnDemandHelperBackend::with_launcher(
        HelperClientConfig {
            helper_exe_override: Some(helper_exe_path()),
            idle_timeout_secs: 30,
            startup_timeout: Duration::from_secs(10),
        },
        Arc::new(DirectProcessLauncher),
    );

    let tpl = CommandTemplate::CompactVhdx {
        vhdx_path: PathBuf::from(r"C:\Users\Alice\AppData\Local\Docker\wsl\disk\docker_data.vhdx"),
        shutdown_wsl_first: true,
        allow_diskpart_fallback: true,
    };
    let tpl_json = serde_json::to_string(&tpl).unwrap();

    // Non-dry-run CompactVhdx with `shutdown_wsl_first = true` MUST be rejected in Helper
    // so cross-account UAC never runs `wsl --shutdown` under Administrator instead of the user.
    let err = backend
        .execute_command_template(&user_ctx, &tpl_json, false)
        .unwrap_err();
    assert_eq!(err.code, IpcErrorCode::InvalidRequest);
    assert!(
        err.message.contains("shutdown_wsl_first"),
        "expected clear rejection message, got: {}",
        err.message
    );

    // Dry-run preview remains allowed!
    let preview_json = backend
        .execute_command_template(&user_ctx, &tpl_json, true)
        .unwrap();
    assert!(preview_json.contains("compact_vhdx"));

    backend.shutdown().unwrap();
}

#[test]
fn rev_r1_034_hung_handshake_respects_startup_timeout_and_shutdown_blocks_relaunch() {
    use core_protocol::IpcError;
    use diskpulse_helper::client::{HelperLaunchSpec, HelperLauncher, LaunchedHelperProcess};
    use diskpulse_helper::pipe::{AcceptOutcome, NamedPipeServer};
    use diskpulse_helper::{build_helper_pipe_sddl, query_current_process_sid};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    // Part 1: A hung Helper that opens the pipe and accepts the connection, but never replies to
    // the initial `Ping` handshake, MUST fail with `HelperStartTimeout` within `startup_timeout`.
    struct HungHandshakeLauncher {
        stop_flag: Arc<AtomicBool>,
    }
    impl HelperLauncher for HungHandshakeLauncher {
        fn launch(&self, spec: &HelperLaunchSpec) -> Result<LaunchedHelperProcess, IpcError> {
            let my_sid = query_current_process_sid()?;
            let sddl = build_helper_pipe_sddl(&my_sid, &my_sid)?;
            let mut server = NamedPipeServer::create(&spec.pipe_name, &sddl)?;
            let stop = Arc::clone(&self.stop_flag);
            std::thread::spawn(move || {
                if let Ok(AcceptOutcome::Connected) =
                    server.accept_with_timeout(Duration::from_secs(3), None)
                {
                    // Intentionally hang without responding to Ping until test stops us.
                    while !stop.load(Ordering::Acquire) {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                }
            });
            let handle = diskpulse_helper::security::open_process_for_watch(std::process::id())?;
            Ok(LaunchedHelperProcess {
                pid: std::process::id(),
                process_handle: handle,
            })
        }
    }

    let stop_flag = Arc::new(AtomicBool::new(false));
    let hung_backend = OnDemandHelperBackend::with_launcher(
        HelperClientConfig {
            helper_exe_override: Some(std::env::current_exe().unwrap()),
            idle_timeout_secs: 30,
            startup_timeout: Duration::from_millis(500),
        },
        Arc::new(HungHandshakeLauncher {
            stop_flag: Arc::clone(&stop_flag),
        }),
    );

    let user_ctx = collect_current_user_context().unwrap();
    let t0 = Instant::now();
    let err = hung_backend.ping(&user_ctx).unwrap_err();
    let elapsed = t0.elapsed();
    stop_flag.store(true, Ordering::Release);
    assert_eq!(
        err.code,
        IpcErrorCode::HelperStartTimeout,
        "hung Ping handshake must return HelperStartTimeout, got: {err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "hung Ping handshake exceeded startup_timeout budget: {elapsed:?}"
    );

    // Part 2: Explicit `shutdown()` while a read-only request is blocked on an active session
    // MUST NOT cause the interrupted request to auto-relaunch the Helper / re-prompt UAC!
    struct CountingDirectLauncher {
        launches: Arc<AtomicUsize>,
    }
    impl HelperLauncher for CountingDirectLauncher {
        fn launch(&self, spec: &HelperLaunchSpec) -> Result<LaunchedHelperProcess, IpcError> {
            self.launches.fetch_add(1, Ordering::SeqCst);
            DirectProcessLauncher.launch(spec)
        }
    }
    let launches = Arc::new(AtomicUsize::new(0));
    let backend = Arc::new(OnDemandHelperBackend::with_launcher(
        HelperClientConfig {
            helper_exe_override: Some(helper_exe_path()),
            idle_timeout_secs: 30,
            startup_timeout: Duration::from_secs(10),
        },
        Arc::new(CountingDirectLauncher {
            launches: Arc::clone(&launches),
        }),
    ));
    let _ = backend.ping(&user_ctx).unwrap();
    assert_eq!(launches.load(Ordering::SeqCst), 1);

    // Launch a scan on one thread and concurrently invoke `shutdown()` from another thread.
    let b_scan = Arc::clone(&backend);
    let ctx_scan = user_ctx.clone();
    let scan_thread = std::thread::spawn(move || {
        let mut req = ScanVolumeIpcRequest::new("C:");
        req.force_fallback = true;
        req.query_vss = false;
        let _ = b_scan.scan_volume(&ctx_scan, &req);
    });
    std::thread::sleep(Duration::from_millis(50));
    backend.shutdown().unwrap();
    let _ = scan_thread.join();

    assert_eq!(
        launches.load(Ordering::SeqCst),
        1,
        "explicit shutdown() must NEVER trigger an automatic Helper relaunch"
    );
    assert_eq!(backend.status().state, HelperConnectionState::Stopped);
}

#[test]
fn e43b_helper_rejects_non_elevated_docker_templates_and_wsl_shutdown() {
    use core_actions::CommandTemplate;

    let user_ctx = collect_current_user_context().unwrap();
    let backend = OnDemandHelperBackend::with_launcher(
        HelperClientConfig {
            helper_exe_override: Some(helper_exe_path()),
            idle_timeout_secs: 30,
            startup_timeout: Duration::from_secs(10),
        },
        Arc::new(DirectProcessLauncher),
    );

    let docker_templates = [
        CommandTemplate::DockerBuilderPrune {
            until_hours: None,
            keep_storage_mb: None,
            all: false,
        },
        CommandTemplate::DockerBuilderPrune {
            until_hours: Some(48),
            keep_storage_mb: Some(2048),
            all: true,
        },
        CommandTemplate::DockerImagePruneDangling,
    ];
    for tpl in &docker_templates {
        let json = serde_json::to_string(tpl).unwrap();
        for dry_run in [false, true] {
            let err = backend
                .execute_command_template(&user_ctx, &json, dry_run)
                .unwrap_err();
            assert_eq!(
                err.code,
                IpcErrorCode::InvalidRequest,
                "helper must reject {} (dry_run={dry_run})",
                tpl.template_id()
            );
            assert!(
                err.message.contains("does not require elevation"),
                "unexpected message: {}",
                err.message
            );
        }
    }

    let compact_wsl = CommandTemplate::CompactVhdx {
        vhdx_path: PathBuf::from(r"C:\Users\Alice\AppData\Local\wsl\ext4.vhdx"),
        shutdown_wsl_first: true,
        allow_diskpart_fallback: true,
    };
    let compact_json = serde_json::to_string(&compact_wsl).unwrap();
    let err = backend
        .execute_command_template(&user_ctx, &compact_json, false)
        .unwrap_err();
    assert_eq!(err.code, IpcErrorCode::InvalidRequest);
    assert!(err.message.contains("shutdown_wsl_first"));

    backend.shutdown().unwrap();
}

#[test]
fn e44c_helper_wof_capability_authorization_boundaries_and_oversized_frame_rejection() {
    use core_actions::{
        CommandTemplate, WofAlgorithm, WofCompactBatchRequest, WofCompactMode,
        WofExpectedBeforeState, WofTargetEntry,
    };
    use core_protocol::{
        require_backend_capability, CAP_WOF_COMPACT_PRIVILEGED_V1, MAX_JSON_CONTROL_FRAME_BYTES,
    };

    let user_ctx = collect_current_user_context().unwrap();
    let backend = OnDemandHelperBackend::with_launcher(
        HelperClientConfig {
            helper_exe_override: Some(helper_exe_path()),
            idle_timeout_secs: 30,
            startup_timeout: Duration::from_secs(10),
        },
        Arc::new(DirectProcessLauncher),
    );

    // 1. Ping advertises `wof_compact_privileged_v1` capability.
    let pong = require_backend_capability(&backend, &user_ctx, CAP_WOF_COMPACT_PRIVILEGED_V1)
        .expect("Helper must advertise wof_compact_privileged_v1");
    assert!(pong.has_capability(CAP_WOF_COMPACT_PRIVILEGED_V1));

    let make_req = |root: &str, rel: &str| WofCompactBatchRequest {
        mode: WofCompactMode::Compress,
        algorithm: WofAlgorithm::Xpress8k,
        target_root: root.to_string(),
        relative_paths: vec![WofTargetEntry {
            rel_path: rel.to_string(),
            file_id: 42,
            volume_serial: 0x1234_5678,
            expected_before_state: WofExpectedBeforeState::Uncompressed {
                logical_bytes: Some(65_536),
            },
        }],
        allow_compact_fallback: true,
    };

    // 2. WofCompactUser MUST be rejected by Helper for both dry_run=false and dry_run=true.
    let user_json = serde_json::to_string(&CommandTemplate::WofCompactUser(make_req(
        r"D:\Apps\Demo",
        r"bin\app.dll",
    )))
    .unwrap();
    for dry_run in [false, true] {
        let err = backend
            .execute_command_template(&user_ctx, &user_json, dry_run)
            .unwrap_err();
        assert_eq!(err.code, IpcErrorCode::InvalidRequest);
        assert!(err.message.contains("does not require elevation"));
    }

    // 3. WofCompactPrivileged MUST reject non-whitelisted roots, blacklisted roots, and bad rel_paths.
    for (root, rel) in [
        (r"C:\Temp\ArbitraryApp", r"bin\app.dll"),
        (r"C:\Windows\System32", r"kernel32.dll"),
        (r"C:\Program Files\WindowsApps\SomePkg", r"app.dll"),
        (r"C:\Program Files\MyGame\EasyAntiCheat", r"eac.dll"),
        (r"C:\Program Files\MyGame", r"EasyAntiCheat\eac.dll"),
        (r"C:\Program Files\MyApp", r"..\escape.dll"),
        (r"C:\Program Files\MyApp", r"bin\app.dll:ads"),
        (r"C:\Program Files\MyApp", r"bin\*.dll"),
    ] {
        let json =
            serde_json::to_string(&CommandTemplate::WofCompactPrivileged(make_req(root, rel)))
                .unwrap();
        let err = backend
            .execute_command_template(&user_ctx, &json, true)
            .expect_err(&format!("Helper must reject root='{root}' rel='{rel}'"));
        assert_eq!(err.code, IpcErrorCode::InvalidRequest);
    }

    // 4. Valid WofCompactPrivileged dry-run inside Program Files succeeds.
    let ok_json = serde_json::to_string(&CommandTemplate::WofCompactPrivileged(make_req(
        r"C:\Program Files\DiskPulseE44cTestApp",
        r"bin\app.dll",
    )))
    .unwrap();
    let preview = backend
        .execute_command_template(&user_ctx, &ok_json, true)
        .expect("valid WofCompactPrivileged dry-run should succeed");
    assert!(preview.contains("wof_compact_privileged"));

    // 4b. P1-2: Spoofing client `local_app_data` / `user_profile` with a valid SID MUST NOT
    //     expand the Helper's privileged WOF app-root whitelist.
    let mut spoofed_ctx = user_ctx.clone();
    spoofed_ctx.local_app_data = r"C:\Temp".to_string();
    spoofed_ctx.user_profile = r"C:\SpoofedProfile".to_string();
    for forged_root in [
        r"C:\Temp\Programs\InjectedApp",
        r"C:\SpoofedProfile\AppData\Local\Programs\InjectedApp",
    ] {
        let forged_json = serde_json::to_string(&CommandTemplate::WofCompactPrivileged(make_req(
            forged_root,
            r"bin\app.dll",
        )))
        .unwrap();
        let err = backend
            .execute_command_template(&spoofed_ctx, &forged_json, true)
            .expect_err(&format!(
                "Helper MUST reject spoofed user_context root '{forged_root}'"
            ));
        assert_eq!(err.code, IpcErrorCode::InvalidRequest);
        assert!(
            err.detail
                .as_deref()
                .unwrap_or("")
                .contains("privileged_root_not_allowed"),
            "expected privileged_root_not_allowed for '{forged_root}', got: {err:?}"
        );
    }

    // 5. Oversized > 16 MiB JSON control frame is cleanly rejected with InvalidRequest.
    let huge = "A".repeat(MAX_JSON_CONTROL_FRAME_BYTES + 128);
    let huge_err = backend
        .execute_command_template(&user_ctx, &huge, true)
        .unwrap_err();
    assert_eq!(huge_err.code, IpcErrorCode::InvalidRequest);

    backend.shutdown().unwrap();
}

#[cfg(windows)]
#[test]
fn e51b_helper_privileged_junction_capability_dry_run_consistency_and_negative_security_gates() {
    use core_actions::{
        JunctionLedgerEntry, JunctionState, PrivilegedJunctionOp, RecoveryStrategy,
    };
    use core_protocol::{
        require_backend_capability, CancelToken, CAP_JUNCTION_PRIVILEGED_V1,
        MAX_JSON_CONTROL_FRAME_BYTES,
    };

    let user_ctx = collect_current_user_context().unwrap();
    let backend = OnDemandHelperBackend::with_launcher(
        HelperClientConfig {
            helper_exe_override: Some(helper_exe_path()),
            idle_timeout_secs: 30,
            startup_timeout: Duration::from_secs(10),
        },
        Arc::new(DirectProcessLauncher),
    );

    // 1. Ping advertises `junction_privileged_v1` capability.
    let pong = require_backend_capability(&backend, &user_ctx, CAP_JUNCTION_PRIVILEGED_V1)
        .expect("Helper must advertise junction_privileged_v1");
    assert!(pong.has_capability(CAP_JUNCTION_PRIVILEGED_V1));

    // 2. dry_run consistency enforcement: PlanMigrate requires dry_run=true; mutating ops require dry_run=false.
    let plan_json = serde_json::to_string(&PrivilegedJunctionOp::PlanMigrate {
        source_path: PathBuf::from(r"C:\Program Files\DiskPulseE51bNonExistent"),
        target_path: PathBuf::from(r"C:\DiskPulseE51bTarget"),
    })
    .unwrap();
    let err = backend
        .execute_junction_action(&user_ctx, &plan_json, false)
        .unwrap_err();
    assert_eq!(err.code, IpcErrorCode::InvalidRequest);
    assert!(err.message.contains("dry_run"));

    let dummy_entry = JunctionLedgerEntry {
        id: "jnc-test-1".to_string(),
        source_path: r"C:\Program Files\DiskPulseE51bApp".to_string(),
        target_path: r"C:\DiskPulseE51bTarget".to_string(),
        size_bytes: 1024,
        state: JunctionState::Verified,
        sha256_root: Some("a".repeat(64)),
        created_at: 1,
        updated_at: 1,
    };
    for mutating_op in [
        PrivilegedJunctionOp::CopyAndVerifyStaging {
            source_path: PathBuf::from(r"C:\Program Files\DiskPulseE51bApp"),
            target_path: PathBuf::from(r"C:\DiskPulseE51bTarget"),
        },
        PrivilegedJunctionOp::SwapAndActivate {
            source_path: PathBuf::from(r"C:\Program Files\DiskPulseE51bApp"),
            target_path: PathBuf::from(r"C:\DiskPulseE51bTarget"),
            expected_sha256_root: "a".repeat(64),
        },
        PrivilegedJunctionOp::RecoverInterrupted {
            entry: dummy_entry.clone(),
            strategy: RecoveryStrategy::Rollback,
        },
        PrivilegedJunctionOp::RestoreActive {
            entry: JunctionLedgerEntry {
                state: JunctionState::Active,
                ..dummy_entry
            },
        },
    ] {
        let json = serde_json::to_string(&mutating_op).unwrap();
        let err = backend
            .execute_junction_action(&user_ctx, &json, true)
            .expect_err("mutating op with dry_run=true MUST fail");
        assert_eq!(err.code, IpcErrorCode::InvalidRequest);
        assert!(err.message.contains("dry_run"));
    }

    // 3. Negative security gates: non-whitelisted, OS-excluded, blacklist, anti-cheat, cross-user, UNC, loop.
    for (src, dst) in [
        (r"C:\Temp\ArbitraryApp", r"C:\Moved\App"),
        (r"C:\Windows\System32", r"C:\Moved\Sys32"),
        (r"C:\Windows\Temp", r"C:\Moved\WinTemp"),
        (r"C:\Program Files\WindowsApps\SomePkg", r"C:\Moved\Pkg"),
        (r"C:\Program Files\Windows Defender\Defs", r"C:\Moved\Def"),
        (r"C:\Program Files\Windows NT\Accessories", r"C:\Moved\NT"),
        (
            r"C:\Program Files\Common Files\Microsoft Shared\Ink",
            r"C:\Moved\Ink",
        ),
        (
            r"C:\ProgramData\Microsoft\Windows\Caches",
            r"C:\Moved\PDCache",
        ),
        (r"C:\ProgramData\Package Cache\vs", r"C:\Moved\PkgCache"),
        (r"C:\ProgramData\ssh", r"C:\Moved\Ssh"),
        (r"C:\Program Files\MyGame\EasyAntiCheat", r"C:\Moved\EAC"),
        (r"C:\Program Files\MyApp", r"C:\Moved\EasyAntiCheat"),
        (
            r"C:\Users\OtherUserXyz\AppData\Local\Programs\App",
            r"C:\Moved\Other",
        ),
        (r"C:\Program Files\MyApp", r"C:\Users\OtherUserXyz\MovedApp"),
        (r"\\server\share\App", r"C:\Moved\Unc"),
        (r"C:\Program Files\MyApp", r"C:\Program Files\MyApp\Nested"),
    ] {
        let json = serde_json::to_string(&PrivilegedJunctionOp::PlanMigrate {
            source_path: PathBuf::from(src),
            target_path: PathBuf::from(dst),
        })
        .unwrap();
        let err = backend
            .execute_junction_action(&user_ctx, &json, true)
            .expect_err(&format!("Helper MUST reject src='{src}' dst='{dst}'"));
        assert_eq!(
            err.code,
            IpcErrorCode::InvalidRequest,
            "expected InvalidRequest for src='{src}' dst='{dst}', got {err:?}"
        );
    }

    // 4. Spoofing client `user_profile` / `local_app_data` MUST NOT expand privileged_junction_source_roots.
    let mut spoofed_ctx = user_ctx.clone();
    spoofed_ctx.user_profile = r"C:\SpoofedUserProfile".to_string();
    spoofed_ctx.local_app_data = r"C:\Temp".to_string();
    for forged_src in [
        r"C:\SpoofedUserProfile\AppData\Local\Programs\InjectedApp",
        r"C:\Temp\Programs\InjectedApp",
    ] {
        let json = serde_json::to_string(&PrivilegedJunctionOp::PlanMigrate {
            source_path: PathBuf::from(forged_src),
            target_path: PathBuf::from(r"C:\Moved\Forged"),
        })
        .unwrap();
        let err = backend
            .execute_junction_action(&spoofed_ctx, &json, true)
            .expect_err(&format!(
                "Helper MUST reject spoofed user_context root '{forged_src}'"
            ));
        assert_eq!(err.code, IpcErrorCode::InvalidRequest);
    }

    // 5. Tampered RecoverInterrupted & RestoreActive entries MUST be rejected before touching disk.
    for bad_src in [
        r"C:\Temp\TamperedSource",
        r"C:\Program Files\Windows Defender\Tampered",
        r"C:\Program Files\Game\BattlEye",
    ] {
        let rec_json = serde_json::to_string(&PrivilegedJunctionOp::RecoverInterrupted {
            entry: JunctionLedgerEntry {
                id: "jnc-tampered".to_string(),
                source_path: bad_src.to_string(),
                target_path: r"C:\Moved\Tampered".to_string(),
                size_bytes: 128,
                state: JunctionState::Copying,
                sha256_root: None,
                created_at: 1,
                updated_at: 1,
            },
            strategy: RecoveryStrategy::Rollback,
        })
        .unwrap();
        let err = backend
            .execute_junction_action(&user_ctx, &rec_json, false)
            .expect_err(&format!(
                "Helper MUST reject tampered RecoverInterrupted '{bad_src}'"
            ));
        assert_eq!(err.code, IpcErrorCode::InvalidRequest);

        let res_json = serde_json::to_string(&PrivilegedJunctionOp::RestoreActive {
            entry: JunctionLedgerEntry {
                id: "jnc-tampered-active".to_string(),
                source_path: bad_src.to_string(),
                target_path: r"C:\Moved\Tampered".to_string(),
                size_bytes: 128,
                state: JunctionState::Active,
                sha256_root: Some("b".repeat(64)),
                created_at: 1,
                updated_at: 1,
            },
        })
        .unwrap();
        let err = backend
            .execute_junction_action(&user_ctx, &res_json, false)
            .expect_err(&format!(
                "Helper MUST reject tampered RestoreActive '{bad_src}'"
            ));
        assert_eq!(err.code, IpcErrorCode::InvalidRequest);
    }

    // 6. Cooperative cancellation & oversized > 16 MiB frame rejection.
    let pre_cancelled = CancelToken::new();
    pre_cancelled.cancel();
    let copy_json = serde_json::to_string(&PrivilegedJunctionOp::CopyAndVerifyStaging {
        source_path: PathBuf::from(r"C:\Program Files\DiskPulseE51bApp"),
        target_path: PathBuf::from(r"C:\DiskPulseE51bTarget"),
    })
    .unwrap();
    let cancel_err = backend
        .execute_junction_action_with_progress(
            &user_ctx,
            &copy_json,
            false,
            Some(&pre_cancelled),
            &mut |_| {},
        )
        .unwrap_err();
    assert_eq!(cancel_err.code, IpcErrorCode::OperationCancelled);

    let huge = "J".repeat(MAX_JSON_CONTROL_FRAME_BYTES + 128);
    let huge_err = backend
        .execute_junction_action(&user_ctx, &huge, true)
        .unwrap_err();
    assert_eq!(huge_err.code, IpcErrorCode::InvalidRequest);

    backend.shutdown().unwrap();
}

#[cfg(windows)]
#[test]
fn e55b_msix_move_package_enforces_same_user_elevation_and_system_package_guards() {
    use core_actions::{CommandTemplate, MsixMoveRequest};
    use core_protocol::{CAP_MSIX_CROSS_ACCOUNT_V1, CAP_MSIX_SAME_USER_ELEVATED_V1};

    let user_ctx = collect_current_user_context().unwrap();
    let backend = OnDemandHelperBackend::with_launcher(
        HelperClientConfig {
            helper_exe_override: Some(helper_exe_path()),
            idle_timeout_secs: 30,
            startup_timeout: Duration::from_secs(10),
        },
        Arc::new(DirectProcessLauncher),
    );

    let pong = backend.ping(&user_ctx).expect("Helper ping should succeed");
    if pong.is_elevated {
        assert!(
            pong.has_capability(CAP_MSIX_SAME_USER_ELEVATED_V1),
            "same-user elevated DirectProcessLauncher Helper must advertise {CAP_MSIX_SAME_USER_ELEVATED_V1}"
        );
        assert!(!pong.has_capability(CAP_MSIX_CROSS_ACCOUNT_V1));
    } else {
        assert!(!pong.has_capability(CAP_MSIX_SAME_USER_ELEVATED_V1));
        assert!(!pong.has_capability(CAP_MSIX_CROSS_ACCOUNT_V1));
    }

    // 1. Read-only probe_only dry-run: when non-elevated must return msix_requires_same_user_elevation;
    //    when same-user elevated must either succeed or return honest msix_blocked_by_unpackaged_identity.
    let probe_json = serde_json::to_string(&CommandTemplate::MsixMovePackage(MsixMoveRequest {
        package_full_name: String::new(),
        target_volume: "D:".to_string(),
        add_package_volume_if_missing: false,
        probe_only: true,
    }))
    .unwrap();

    match backend.execute_command_template(&user_ctx, &probe_json, true) {
        Ok(plan_json) => {
            assert!(
                pong.is_elevated,
                "unprivileged Helper must never pass MSIX dry-run probe"
            );
            assert!(plan_json.contains("msix_move_package"));
        }
        Err(err) => {
            assert_eq!(err.code, IpcErrorCode::InvalidRequest);
            if pong.is_elevated {
                assert!(
                    err.message.contains("msix_blocked_by_unpackaged_identity"),
                    "unexpected elevated MSIX probe error: {err:?}"
                );
            } else {
                assert!(
                    err.message.contains("msix_requires_same_user_elevation"),
                    "expected msix_requires_same_user_elevation when unprivileged, got: {err:?}"
                );
            }
        }
    }

    // 2. Non-dry-run with probe_only=true MUST always fail with InvalidRequest.
    let err = backend
        .execute_command_template(&user_ctx, &probe_json, false)
        .unwrap_err();
    assert_eq!(err.code, IpcErrorCode::InvalidRequest);

    // 3. System MSIX package MUST always be rejected with InvalidRequest (even in dry-run).
    let sys_json = serde_json::to_string(&CommandTemplate::MsixMovePackage(MsixMoveRequest {
        package_full_name: "Microsoft.WindowsStore_22405.1401.0.0_x64__8wekyb3d8bbwe".to_string(),
        target_volume: "D:".to_string(),
        add_package_volume_if_missing: false,
        probe_only: false,
    }))
    .unwrap();
    let sys_err = backend
        .execute_command_template(&user_ctx, &sys_json, true)
        .unwrap_err();
    assert_eq!(sys_err.code, IpcErrorCode::InvalidRequest);

    backend.shutdown().unwrap();
}
