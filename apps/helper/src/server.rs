//! On-demand elevated Helper server (`diskpulse-helper.exe`): CLI argument validation,
//! hardened Named Pipe accept loop with pre-I/O 3-layer client verification, UI process
//! lifetime binding, idle auto-exit, and IPC command dispatch.

use std::path::Path;
use std::time::{Duration, Instant};

use core_actions::{
    execute_msix_move_with, is_privileged_junction_auth_error, measure_msix_install_location_bytes,
    validate_wof_batch_request, ActionError, CommandExecutionReport, CommandExecutor,
    CommandStepResult, CommandTemplate, JunctionConfig, JunctionManager, MsixInventoryHint,
    MsixMoveDeps, MsixRuntime, MsixRuntimeBackendContext, PathGuard, PrivilegedJunctionOp,
    PrivilegedQuarantineOp, QuarantineConfig, QuarantineManager, QuarantineModePolicy,
    WindowsMsixRuntime, WindowsMsixVolumeFsProbe, WindowsRestartManager, WindowsVolumeProbe,
    MSIX_ELEVATION_REQUIRED_GUIDANCE,
};
use core_mft::{
    encode_tree_binary, query_volume_filesystem, reconcile_scan_result,
    scan_and_reconcile_volume_with_progress_and_cancel,
    walk_directory_tree_with_progress_and_cancel, MftError, ReconcileOptions, ScanOptions,
    VolumeScanResult, WalkOptions,
};
use core_protocol::{
    clamp_helper_idle_timeout_secs, normalize_volume, parse_helper_pipe_name,
    write_binary_attachment, write_json_frame, write_progress_frame, BackendKind, CancelToken,
    HelperConnectionState, HelperStatus, IpcCommand, IpcError, IpcErrorCode, IpcProgressEvent,
    IpcRequestEnvelope, IpcResponse, IpcResponseEnvelope, PongInfo, ScanMode, ScanVolumeIpcRequest,
    ScanVolumeMeta, CAP_JUNCTION_PRIVILEGED_V1, CAP_MSIX_CROSS_ACCOUNT_V1,
    CAP_MSIX_SAME_USER_ELEVATED_V1, CAP_WOF_COMPACT_PRIVILEGED_V1, DEFAULT_BINARY_CHUNK_BYTES,
    DEFAULT_HELPER_IDLE_TIMEOUT_SECS, HELPER_STARTUP_TIMEOUT_SECS, IPC_PROTOCOL_VERSION,
};
use core_rules::{AppxSource, InstalledSoftwareInventory, UninstallSource};

use crate::security::{
    is_current_process_elevated, query_current_process_sid, validate_windows_sid,
};
use crate::volumes::list_local_volumes;

/// Bounded timeout for writing a response (including large `BinaryTreeV1` streams) to the pipe.
const RESPONSE_WRITE_TIMEOUT: Duration = Duration::from_secs(120);

/// Runtime configuration for the Helper Named Pipe server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperServerConfig {
    pub pipe_name: String,
    pub client_pid: u32,
    pub client_creation_ft: u64,
    pub client_sid: String,
    pub idle_timeout: Duration,
    pub startup_timeout: Duration,
}

/// Reason why [`run_server`] terminated cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerExitReason {
    ShutdownRequested,
    IdleTimeout,
    ClientExited,
    StartupTimeout,
    PeerDisconnected,
}

/// Parses and strictly validates Helper CLI arguments:
/// `--pipe <name> --client-pid <u32> --client-creation-ft <u64> --client-sid <sid> [--idle-timeout-secs <u64>]`
///
/// Enforces:
/// - Pipe name matches `\\.\pipe\DiskPulse.Helper.<client_pid>.<32_lowercase_hex>`
/// - Pipe-embedded PID strictly matches `--client-pid`
/// - `--client-sid` passes syntax + Win32 `ConvertStringSidToSidW` validation
/// - `--idle-timeout-secs` is hard-clamped to `30..=1800` seconds.
pub fn parse_cli_args<I, S>(args: I) -> Result<HelperServerConfig, IpcError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut pipe_name: Option<String> = None;
    let mut client_pid: Option<u32> = None;
    let mut client_creation_ft: Option<u64> = None;
    let mut client_sid: Option<String> = None;
    let mut idle_timeout_secs: u64 = DEFAULT_HELPER_IDLE_TIMEOUT_SECS;

    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        let key = arg.as_ref();
        match key {
            "--pipe" => {
                let val = next_arg_value(&mut iter, "--pipe")?;
                pipe_name = Some(val);
            }
            "--client-pid" => {
                let val = next_arg_value(&mut iter, "--client-pid")?;
                let parsed = val.parse::<u32>().map_err(|_| {
                    IpcError::new(
                        IpcErrorCode::InvalidRequest,
                        format!("invalid --client-pid value: '{val}'"),
                    )
                })?;
                if parsed == 0 {
                    return Err(IpcError::new(
                        IpcErrorCode::InvalidRequest,
                        "--client-pid must be non-zero",
                    ));
                }
                client_pid = Some(parsed);
            }
            "--client-creation-ft" => {
                let val = next_arg_value(&mut iter, "--client-creation-ft")?;
                let parsed = val.parse::<u64>().map_err(|_| {
                    IpcError::new(
                        IpcErrorCode::InvalidRequest,
                        format!("invalid --client-creation-ft value: '{val}'"),
                    )
                })?;
                if parsed == 0 {
                    return Err(IpcError::new(
                        IpcErrorCode::InvalidRequest,
                        "--client-creation-ft must be non-zero",
                    ));
                }
                client_creation_ft = Some(parsed);
            }
            "--client-sid" => {
                let val = next_arg_value(&mut iter, "--client-sid")?;
                client_sid = Some(val);
            }
            "--idle-timeout-secs" => {
                let val = next_arg_value(&mut iter, "--idle-timeout-secs")?;
                let parsed = val.parse::<u64>().map_err(|_| {
                    IpcError::new(
                        IpcErrorCode::InvalidRequest,
                        format!("invalid --idle-timeout-secs value: '{val}'"),
                    )
                })?;
                idle_timeout_secs = clamp_helper_idle_timeout_secs(parsed);
            }
            unknown => {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidRequest,
                    format!("unexpected CLI argument: '{unknown}'"),
                ));
            }
        }
    }

    let pipe_name = pipe_name
        .ok_or_else(|| IpcError::new(IpcErrorCode::InvalidRequest, "missing required --pipe"))?;
    let client_pid = client_pid.ok_or_else(|| {
        IpcError::new(
            IpcErrorCode::InvalidRequest,
            "missing required --client-pid",
        )
    })?;
    let client_creation_ft = client_creation_ft.ok_or_else(|| {
        IpcError::new(
            IpcErrorCode::InvalidRequest,
            "missing required --client-creation-ft",
        )
    })?;
    let client_sid = client_sid.ok_or_else(|| {
        IpcError::new(
            IpcErrorCode::InvalidRequest,
            "missing required --client-sid",
        )
    })?;

    let (pipe_pid, _) = parse_helper_pipe_name(&pipe_name)?;
    if pipe_pid != client_pid {
        return Err(IpcError::new(
            IpcErrorCode::InvalidRequest,
            format!("--pipe embedded PID ({pipe_pid}) does not match --client-pid ({client_pid})"),
        ));
    }

    validate_windows_sid(&client_sid)?;

    Ok(HelperServerConfig {
        pipe_name,
        client_pid,
        client_creation_ft,
        client_sid,
        idle_timeout: Duration::from_secs(idle_timeout_secs),
        startup_timeout: Duration::from_secs(HELPER_STARTUP_TIMEOUT_SECS),
    })
}

fn next_arg_value<I, S>(iter: &mut I, flag: &str) -> Result<String, IpcError>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    iter.next().map(|s| s.as_ref().to_string()).ok_or_else(|| {
        IpcError::new(
            IpcErrorCode::InvalidRequest,
            format!("missing value for CLI flag {flag}"),
        )
    })
}

/// Entrypoint executed by `diskpulse-helper.exe`.
pub fn run_from_env_args() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config = match parse_cli_args(&args) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("[diskpulse-helper] CLI error: {err}");
            return 2;
        }
    };

    match run_server(config) {
        Ok(_reason) => 0,
        Err(err) => {
            eprintln!("[diskpulse-helper] fatal error: {err}");
            1
        }
    }
}

/// Runs the hardened Named Pipe server loop on Windows.
#[cfg(windows)]
pub fn run_server(config: HelperServerConfig) -> Result<ServerExitReason, IpcError> {
    use crate::pipe::{AcceptOutcome, NamedPipeServer, NextRequestOutcome};
    use crate::security::{
        build_helper_pipe_sddl, open_process_for_watch, query_current_process_sid,
        query_handle_creation_time, query_handle_token_sid,
    };

    // Validate pipe name and SID invariants even when constructed programmatically in tests.
    let (pipe_pid, _) = parse_helper_pipe_name(&config.pipe_name)?;
    if pipe_pid != config.client_pid {
        return Err(IpcError::new(
            IpcErrorCode::InvalidRequest,
            "pipe_name embedded PID does not match client_pid",
        ));
    }
    validate_windows_sid(&config.client_sid)?;

    // 1. Bind immediately to the expected UI process handle and verify CreationTime + SID
    //    before even opening the pipe (prevents orphan Helper against a dead/recycled PID).
    let ui_handle = open_process_for_watch(config.client_pid)?;
    let observed_ft = query_handle_creation_time(ui_handle.raw())?;
    if observed_ft != config.client_creation_ft {
        return Err(IpcError::new(
            IpcErrorCode::AuthRejected,
            format!(
                "UI process CreationTime mismatch at startup: expected {}, actual {observed_ft}",
                config.client_creation_ft
            ),
        ));
    }
    let observed_sid = query_handle_token_sid(ui_handle.raw())?;
    if !observed_sid.eq_ignore_ascii_case(&config.client_sid) {
        return Err(IpcError::new(
            IpcErrorCode::AuthRejected,
            format!(
                "UI process token SID mismatch at startup: expected '{}', actual '{observed_sid}'",
                config.client_sid
            ),
        ));
    }

    // 2. Build strict SDDL + Medium MIC and create the single-instance Named Pipe.
    let helper_sid = query_current_process_sid()?;
    let sddl = build_helper_pipe_sddl(&helper_sid, &config.client_sid)?;
    let mut pipe = NamedPipeServer::create(&config.pipe_name, &sddl)?;

    // 3. Accept loop within startup_timeout: reject rogue clients without reading/writing a single
    //    byte and continue waiting within the remaining startup window for the legitimate UI.
    let startup_deadline = Instant::now() + config.startup_timeout;
    loop {
        let remaining = startup_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(ServerExitReason::StartupTimeout);
        }

        match pipe.accept_with_timeout(remaining, Some(ui_handle.raw())) {
            Ok(AcceptOutcome::TimedOut) => return Ok(ServerExitReason::StartupTimeout),
            Ok(AcceptOutcome::ClientExited) => return Ok(ServerExitReason::ClientExited),
            Ok(AcceptOutcome::Connected) => {
                match pipe.verify_client_identity(
                    config.client_pid,
                    config.client_creation_ft,
                    &config.client_sid,
                ) {
                    Ok(_verified_pid) => break,
                    Err(err) => {
                        eprintln!(
                            "[diskpulse-helper] rejected unauthorized pipe client before I/O: {err}"
                        );
                        pipe.disconnect_rejected();
                        // Continue waiting for the legitimate UI client within remaining window.
                    }
                }
            }
            Err(err) if err.code == IpcErrorCode::PipeBroken => {
                // Tolerate transient disconnect during startup handshake (e.g. aborted probe) and
                // keep waiting within remaining `startup_timeout` for the authenticated UI client.
                pipe.disconnect_rejected();
            }
            Err(err) => return Err(err),
        }
    }

    // 4. Authenticated request loop with idle auto-exit and UI-exit wake-up.
    let started_at = Instant::now();
    let mut last_activity = Instant::now();
    let is_elevated = is_current_process_elevated();

    loop {
        let remaining_idle = config.idle_timeout.saturating_sub(last_activity.elapsed());
        if remaining_idle.is_zero() {
            pipe.disconnect_clean();
            return Ok(ServerExitReason::IdleTimeout);
        }

        let req = match pipe.read_next_request_envelope(remaining_idle, Some(ui_handle.raw()))? {
            NextRequestOutcome::IdleTimeout => {
                pipe.disconnect_clean();
                return Ok(ServerExitReason::IdleTimeout);
            }
            NextRequestOutcome::ClientExited => {
                pipe.disconnect_rejected();
                return Ok(ServerExitReason::ClientExited);
            }
            NextRequestOutcome::PeerDisconnected => {
                pipe.disconnect_rejected();
                return Ok(ServerExitReason::PeerDisconnected);
            }
            NextRequestOutcome::Request(req) => req,
        };

        let is_shutdown = matches!(req.command, IpcCommand::Shutdown { .. });
        let uptime_ms = started_at.elapsed().as_millis() as u64;
        let idle_timeout_ms = config.idle_timeout.as_millis() as u64;
        let remaining_idle_ms = config
            .idle_timeout
            .saturating_sub(last_activity.elapsed())
            .as_millis() as u64;

        let cancel = CancelToken::new();
        let mut progress_pipe_broken = false;
        let mut last_progress_phase: Option<(String, bool)> = None;
        let mut last_progress_sent = Instant::now() - Duration::from_secs(1);
        let ui_raw = ui_handle.raw();

        let (resp_envelope, binary_attachment) = {
            let cancel_for_cb = cancel.clone();
            let mut emit_progress = |ev: IpcProgressEvent| {
                if progress_pipe_broken {
                    return;
                }
                let is_terminal = matches!(ev.phase.as_str(), "done" | "cancelled" | "failed");
                let changed = last_progress_phase
                    .as_ref()
                    .is_none_or(|(p, c)| *p != ev.phase || *c != ev.cancellable);
                if !is_terminal
                    && !changed
                    && last_progress_sent.elapsed() < Duration::from_millis(80)
                {
                    return;
                }
                last_progress_phase = Some((ev.phase.clone(), ev.cancellable));
                last_progress_sent = Instant::now();
                let mut writer = pipe.writer(Duration::from_secs(5), Some(ui_raw));
                if write_progress_frame(&mut writer, &ev).is_err() {
                    // Client disconnected or timed out; mark stream tainted so we NEVER write a
                    // trailing response frame onto a potentially partial/broken pipe.
                    progress_pipe_broken = true;
                    cancel_for_cb.cancel();
                }
            };
            dispatch_request(
                &req,
                &config,
                is_elevated,
                uptime_ms,
                idle_timeout_ms,
                remaining_idle_ms,
                &cancel,
                &mut emit_progress,
            )
        };

        if progress_pipe_broken {
            pipe.disconnect_rejected();
            return Ok(ServerExitReason::PeerDisconnected);
        }

        let write_res = {
            let mut writer = pipe.writer(RESPONSE_WRITE_TIMEOUT, Some(ui_handle.raw()));
            write_json_frame(&mut writer, &resp_envelope).and_then(|()| {
                if let Some(binary) = binary_attachment {
                    write_binary_attachment(&mut writer, &binary, DEFAULT_BINARY_CHUNK_BYTES)
                } else {
                    Ok(())
                }
            })
        };
        if let Err(err) = write_res {
            if err.code == IpcErrorCode::PipeBroken && cancel.is_cancelled() {
                pipe.disconnect_rejected();
                return Ok(ServerExitReason::PeerDisconnected);
            }
            return Err(err);
        }

        last_activity = Instant::now();

        if is_shutdown && resp_envelope.result.is_ok() {
            pipe.disconnect_clean();
            return Ok(ServerExitReason::ShutdownRequested);
        }
    }
}

#[cfg(not(windows))]
pub fn run_server(_config: HelperServerConfig) -> Result<ServerExitReason, IpcError> {
    Err(IpcError::new(
        IpcErrorCode::InternalError,
        "diskpulse-helper Named Pipe server is only supported on Windows",
    ))
}

#[allow(clippy::too_many_arguments)]
fn dispatch_request(
    req: &IpcRequestEnvelope,
    config: &HelperServerConfig,
    is_elevated: bool,
    uptime_ms: u64,
    idle_timeout_ms: u64,
    remaining_idle_ms: u64,
    cancel: &CancelToken,
    emit_progress: &mut dyn FnMut(IpcProgressEvent),
) -> (IpcResponseEnvelope, Option<Vec<u8>>) {
    let make_err = |err: IpcError| {
        (
            IpcResponseEnvelope {
                protocol_version: IPC_PROTOCOL_VERSION,
                request_id: req.request_id,
                result: Err(err.to_payload()),
                has_binary_attachment: false,
            },
            None,
        )
    };

    if req.protocol_version != IPC_PROTOCOL_VERSION {
        return make_err(IpcError::new(
            IpcErrorCode::ProtocolVersionMismatch,
            format!(
                "unsupported protocol_version {}, expected {}",
                req.protocol_version, IPC_PROTOCOL_VERSION
            ),
        ));
    }

    if let Err(err) = req.user_context.validate() {
        return make_err(err);
    }

    if !req
        .user_context
        .user_sid
        .eq_ignore_ascii_case(&config.client_sid)
    {
        return make_err(IpcError::new(
            IpcErrorCode::AuthRejected,
            "request user_context.user_sid does not match authenticated client SID",
        ));
    }

    match &req.command {
        IpcCommand::Ping => {
            let mut capabilities = vec![
                CAP_WOF_COMPACT_PRIVILEGED_V1.to_string(),
                CAP_JUNCTION_PRIVILEGED_V1.to_string(),
            ];
            if is_elevated {
                match query_current_process_sid() {
                    Ok(helper_sid) if helper_sid.eq_ignore_ascii_case(&config.client_sid) => {
                        capabilities.push(CAP_MSIX_SAME_USER_ELEVATED_V1.to_string());
                    }
                    _ => {
                        capabilities.push(CAP_MSIX_CROSS_ACCOUNT_V1.to_string());
                    }
                }
            }
            (
                IpcResponseEnvelope {
                    protocol_version: IPC_PROTOCOL_VERSION,
                    request_id: req.request_id,
                    result: Ok(IpcResponse::Pong(PongInfo {
                        helper_pid: std::process::id(),
                        helper_version: env!("CARGO_PKG_VERSION").to_string(),
                        is_elevated,
                        uptime_ms,
                        idle_timeout_ms,
                        remaining_idle_ms,
                        capabilities,
                    })),
                    has_binary_attachment: false,
                },
                None,
            )
        }
        IpcCommand::GetStatus => (
            IpcResponseEnvelope {
                protocol_version: IPC_PROTOCOL_VERSION,
                request_id: req.request_id,
                result: Ok(IpcResponse::Status(HelperStatus {
                    backend_kind: BackendKind::OnDemandHelper,
                    state: HelperConnectionState::Connected,
                    helper_pid: Some(std::process::id()),
                    is_elevated,
                    pipe_name: Some(config.pipe_name.clone()),
                    uptime_ms: Some(uptime_ms),
                    idle_timeout_ms,
                    remaining_idle_ms: Some(remaining_idle_ms),
                    last_error: None,
                })),
                has_binary_attachment: false,
            },
            None,
        ),
        IpcCommand::ListVolumes => (
            IpcResponseEnvelope {
                protocol_version: IPC_PROTOCOL_VERSION,
                request_id: req.request_id,
                result: Ok(IpcResponse::Volumes(list_local_volumes())),
                has_binary_attachment: false,
            },
            None,
        ),
        IpcCommand::ScanVolume(scan_req) => {
            match execute_scan_volume(scan_req, cancel, emit_progress) {
                Ok((meta, binary)) => (
                    IpcResponseEnvelope {
                        protocol_version: IPC_PROTOCOL_VERSION,
                        request_id: req.request_id,
                        result: Ok(IpcResponse::ScanVolumeMeta(meta)),
                        has_binary_attachment: true,
                    },
                    Some(binary),
                ),
                Err(err) => make_err(err),
            }
        }
        IpcCommand::CollectSoftwareInventory {
            include_machine_hives,
        } => {
            let expand_env = core_rules::EnvContext::from_user_context(
                &req.user_context.user_profile,
                Some(req.user_context.local_app_data.as_str()).filter(|s| !s.trim().is_empty()),
                &req.user_context.user_env_overrides,
            );
            let mut inventory = InstalledSoftwareInventory::collect_for_user_sid_with_env(
                Some(&req.user_context.user_sid),
                &expand_env,
            );
            if !include_machine_hives {
                let warnings = inventory.diagnostics.warnings.clone();
                let user_uninstall = inventory
                    .uninstall_entries
                    .into_iter()
                    .filter(|e| {
                        matches!(e.source, UninstallSource::Hkcu | UninstallSource::HkuUser)
                    })
                    .collect();
                let user_appx = inventory
                    .appx_packages
                    .into_iter()
                    .filter(|p| matches!(p.source, AppxSource::UserRepository))
                    .collect();
                inventory = InstalledSoftwareInventory::from_entries(user_uninstall, user_appx);
                inventory.diagnostics.warnings = warnings;
            }
            match serde_json::to_string(&inventory) {
                Ok(json) => (
                    IpcResponseEnvelope {
                        protocol_version: IPC_PROTOCOL_VERSION,
                        request_id: req.request_id,
                        result: Ok(IpcResponse::SoftwareInventoryJson { json }),
                        has_binary_attachment: false,
                    },
                    None,
                ),
                Err(err) => make_err(IpcError::with_detail(
                    IpcErrorCode::InternalError,
                    "failed to serialize software inventory",
                    err.to_string(),
                )),
            }
        }
        IpcCommand::Shutdown { reason } => (
            IpcResponseEnvelope {
                protocol_version: IPC_PROTOCOL_VERSION,
                request_id: req.request_id,
                result: Ok(IpcResponse::Ack {
                    message: format!("helper shutting down ({reason})"),
                }),
                has_binary_attachment: false,
            },
            None,
        ),
        IpcCommand::ExecuteCommandTemplate {
            template_json,
            dry_run,
            stream_progress,
        } => match execute_command_template_ipc(
            &req.user_context,
            &config.client_sid,
            is_elevated,
            template_json,
            *dry_run,
            *stream_progress,
            cancel,
            emit_progress,
        ) {
            Ok(json) => (
                IpcResponseEnvelope {
                    protocol_version: IPC_PROTOCOL_VERSION,
                    request_id: req.request_id,
                    result: Ok(IpcResponse::CommandExecutionJson { json }),
                    has_binary_attachment: false,
                },
                None,
            ),
            Err(err) => make_err(err),
        },
        IpcCommand::ExecuteQuarantineAction {
            action_json,
            dry_run,
        } => match execute_quarantine_action_ipc(&req.user_context, action_json, *dry_run) {
            Ok(json) => (
                IpcResponseEnvelope {
                    protocol_version: IPC_PROTOCOL_VERSION,
                    request_id: req.request_id,
                    result: Ok(IpcResponse::QuarantineActionJson { json }),
                    has_binary_attachment: false,
                },
                None,
            ),
            Err(err) => make_err(err),
        },
        IpcCommand::ExecuteJunctionAction {
            action_json,
            dry_run,
            stream_progress,
        } => match execute_junction_action_ipc(
            &req.user_context,
            &config.client_sid,
            action_json,
            *dry_run,
            *stream_progress,
            cancel,
            emit_progress,
        ) {
            Ok(json) => (
                IpcResponseEnvelope {
                    protocol_version: IPC_PROTOCOL_VERSION,
                    request_id: req.request_id,
                    result: Ok(IpcResponse::JunctionActionJson { json }),
                    has_binary_attachment: false,
                },
                None,
            ),
            Err(err) => make_err(err),
        },
        IpcCommand::ReservedAction { action } => make_err(IpcError::new(
            IpcErrorCode::UnsupportedCommand,
            format!("reserved P3 action command '{action}' is not enabled in P2.5"),
        )),
        IpcCommand::ReservedUsn { operation } => make_err(IpcError::new(
            IpcErrorCode::UnsupportedCommand,
            format!("reserved V1.5 USN command '{operation}' is not enabled in V1 Helper"),
        )),
        IpcCommand::GetUsnTelemetry { .. }
        | IpcCommand::GetLiveTreeSnapshot { .. }
        | IpcCommand::AcknowledgeUsnAlerts { .. }
        | IpcCommand::ConfigureServiceWatch(_) => make_err(IpcError::new(
            IpcErrorCode::UnsupportedCommand,
            "V1.5 sentinel USN commands are only supported by DiskPulseService",
        )),
    }
}

fn execute_scan_volume(
    req: &ScanVolumeIpcRequest,
    cancel: &CancelToken,
    emit_progress: &mut dyn FnMut(IpcProgressEvent),
) -> Result<(ScanVolumeMeta, Vec<u8>), IpcError> {
    let canonical = normalize_volume(&req.volume).map_err(|_| {
        IpcError::new(
            IpcErrorCode::InvalidRequest,
            format!("invalid volume identifier: '{}'", req.volume),
        )
    })?;
    let stream_progress = req.stream_progress;

    let scan_opts = ScanOptions {
        allow_fallback: req.allow_fallback,
        force_fallback: req.force_fallback,
        walk: WalkOptions::default(),
    };
    let reconcile_opts = ReconcileOptions {
        include_ntfs_meta_highlight: req.include_ntfs_meta_highlight,
        min_vhdx_bytes: 0,
        max_vhdx_highlights: req.max_vhdx_highlights,
        query_vss: req.query_vss,
    };

    let reconciled = if let Some(override_root) = req.fallback_root_override.as_deref() {
        if !req.force_fallback {
            return Err(IpcError::new(
                IpcErrorCode::InvalidRequest,
                "fallback_root_override requires force_fallback = true",
            ));
        }
        let root_path = Path::new(override_root);
        let normalized_root = override_root.replace('/', "\\");
        let expected_prefix = format!(r"{canonical}\");
        if !normalized_root
            .get(..expected_prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(&expected_prefix))
            && !normalized_root.eq_ignore_ascii_case(&canonical)
        {
            return Err(IpcError::new(
                IpcErrorCode::InvalidRequest,
                format!(
                    "fallback_root_override '{override_root}' does not belong to volume '{canonical}'"
                ),
            ));
        }
        if !root_path.is_dir() {
            return Err(IpcError::new(
                IpcErrorCode::InvalidRequest,
                format!("fallback_root_override does not exist or is not a directory: '{override_root}'"),
            ));
        }
        let canon_path = std::fs::canonicalize(root_path).map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InvalidRequest,
                format!("failed to canonicalize fallback_root_override '{override_root}'"),
                err.to_string(),
            )
        })?;
        let canon_str = canon_path.to_string_lossy().replace('/', "\\");
        let stripped = canon_str.strip_prefix(r"\\?\").unwrap_or(&canon_str);
        if !stripped
            .get(..expected_prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(&expected_prefix))
            && !stripped.eq_ignore_ascii_case(&canonical)
        {
            return Err(IpcError::new(
                IpcErrorCode::InvalidRequest,
                format!(
                    "canonical fallback_root_override '{stripped}' resolves outside volume '{canonical}'"
                ),
            ));
        }

        let started = Instant::now();
        let tree = walk_directory_tree_with_progress_and_cancel(
            root_path,
            &canonical,
            &scan_opts.walk,
            Some(cancel),
            &mut |wp| {
                if stream_progress {
                    emit_progress(IpcProgressEvent {
                        phase: "walking_fs".to_string(),
                        phase_label: "正在遍历目录树".to_string(),
                        files_done: wp.files_done,
                        files_total: None,
                        bytes_done: wp.bytes_done,
                        bytes_total: None,
                        percent: None,
                        cancellable: true,
                        current_item: wp.current_item,
                    });
                }
            },
        )
        .map_err(|err| match err {
            MftError::Cancelled => IpcError::new(
                IpcErrorCode::OperationCancelled,
                format!("fallback scan cancelled on '{override_root}'"),
            ),
            other => IpcError::with_detail(
                IpcErrorCode::ScanFailed,
                format!("fallback scan failed on '{override_root}'"),
                other.to_string(),
            ),
        })?;
        if cancel.is_cancelled() {
            return Err(IpcError::new(
                IpcErrorCode::OperationCancelled,
                format!("fallback scan cancelled on '{override_root}'"),
            ));
        }
        if stream_progress {
            emit_progress(IpcProgressEvent {
                phase: "reconciling".to_string(),
                phase_label: "正在执行物理空间三方对账".to_string(),
                files_done: tree.len() as u64,
                files_total: Some(tree.len() as u64),
                bytes_done: 0,
                bytes_total: None,
                percent: Some(92),
                cancellable: true,
                current_item: None,
            });
        }
        let fs_info = query_volume_filesystem(&canonical).ok();
        let scan = VolumeScanResult {
            volume: canonical.clone(),
            volume_label: fs_info
                .as_ref()
                .map(|i| i.label.clone())
                .filter(|l| !l.is_empty()),
            filesystem: fs_info.map(|i| i.filesystem),
            scan_mode: ScanMode::WalkFallback,
            tree,
            mft_stats: None,
            fallback_reason: Some("forced fallback walk on override root".to_string()),
            scan_duration_ms: started.elapsed().as_millis() as u64,
        };
        let summary = reconcile_scan_result(&scan, &reconcile_opts).map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::ScanFailed,
                format!("volume reconciliation failed for '{canonical}'"),
                err.to_string(),
            )
        })?;
        core_mft::ReconciledVolumeScan { scan, summary }
    } else {
        scan_and_reconcile_volume_with_progress_and_cancel(
            &canonical,
            &scan_opts,
            &reconcile_opts,
            Some(cancel),
            &mut |sp| {
                if stream_progress {
                    emit_progress(IpcProgressEvent {
                        phase: sp.phase,
                        phase_label: sp.phase_label,
                        files_done: sp.files_done,
                        files_total: sp.files_total,
                        bytes_done: sp.bytes_done,
                        bytes_total: sp.bytes_total,
                        percent: sp.percent,
                        cancellable: true,
                        current_item: sp.current_item,
                    });
                }
            },
        )
        .map_err(|err| match err {
            MftError::Cancelled => IpcError::new(
                IpcErrorCode::OperationCancelled,
                format!("volume scan cancelled for '{canonical}'"),
            ),
            other => IpcError::with_detail(
                IpcErrorCode::ScanFailed,
                format!("volume scan failed for '{canonical}'"),
                other.to_string(),
            ),
        })?
    };

    let binary_node_count = u32::try_from(reconciled.scan.tree.len()).map_err(|_| {
        IpcError::new(
            IpcErrorCode::ScanFailed,
            "directory tree node count exceeded u32::MAX",
        )
    })?;
    let binary = encode_tree_binary(&reconciled.scan.tree).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InternalError,
            "failed to encode BinaryTreeV1 payload",
            err.to_string(),
        )
    })?;
    let mft_record_count = reconciled
        .scan
        .mft_stats
        .as_ref()
        .map(|stats| stats.total_record_slots);

    let meta = ScanVolumeMeta {
        summary: reconciled.summary,
        fallback_reason: reconciled.scan.fallback_reason,
        mft_record_count,
        binary_node_count,
        binary_byte_len: binary.len() as u64,
    };

    Ok((meta, binary))
}

#[allow(clippy::too_many_arguments)]
fn execute_command_template_ipc(
    user_ctx: &core_protocol::UserContext,
    verified_client_sid: &str,
    is_elevated: bool,
    template_json: &str,
    dry_run: bool,
    stream_progress: bool,
    cancel: &CancelToken,
    emit_progress: &mut dyn FnMut(IpcProgressEvent),
) -> Result<String, IpcError> {
    let template: CommandTemplate = serde_json::from_str(template_json).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InvalidRequest,
            "invalid strongly-typed CommandTemplate payload",
            err.to_string(),
        )
    })?;

    // Defense in depth: never execute normal-privilege user-scoped templates (e.g. EmptyRecycleBin,
    // WslManageMove, package-manager caches) inside the elevated Helper where `PATH`/`HKCU`/token
    // may belong to a different Administrator account under cross-account UAC.
    if !template.requires_elevation() {
        return Err(IpcError::new(
            IpcErrorCode::InvalidRequest,
            format!(
                "command template '{}' does not require elevation and must run in normal-privilege UI context",
                template.template_id()
            ),
        ));
    }

    // REV-R1-029: Under cross-account UAC (`AGENTS.md §3.1`), running `wsl.exe --shutdown` inside
    // the elevated Helper token targets the Administrator account instead of the real interactive
    // user's WSL2/Docker instances. Reject non-dry-run `shutdown_wsl_first = true` in the Helper
    // so callers MUST shut down WSL in the normal-privilege user session first.
    if !dry_run
        && matches!(
            template,
            CommandTemplate::CompactVhdx {
                shutdown_wsl_first: true,
                ..
            }
        )
    {
        return Err(IpcError::new(
            IpcErrorCode::InvalidRequest,
            "CompactVhdx with shutdown_wsl_first=true is forbidden in elevated Helper context; run `wsl --shutdown` in the normal-privilege user session first and pass shutdown_wsl_first=false",
        ));
    }

    // P1-2: Never trust client-supplied `user_context.local_app_data` / `user_context.user_profile`
    // for privileged WOF allowlists; resolve user profile strictly from HKLM ProfileList for the
    // authenticated `verified_client_sid`.
    let guard = PathGuard::from_privileged_ipc_context(user_ctx, verified_client_sid);

    // E4.4c: Independently authorize `WofCompactPrivileged` on the privileged side (app-root
    // whitelist + `ActionKind::Compress` + bounded relative paths + command-line & frame caps),
    // never trusting frontend elevation hints.
    if let CommandTemplate::WofCompactPrivileged(ref wof_req) = template {
        if let Err(err) = validate_wof_batch_request(
            wof_req,
            template.template_id(),
            &guard,
            true,
            !dry_run,
            None,
        ) {
            return Err(IpcError::with_detail(
                IpcErrorCode::InvalidRequest,
                format!(
                    "command template '{}' authorization/validation rejected [{}]",
                    template.template_id(),
                    err.code()
                ),
                err.to_string(),
            ));
        }
    }

    // E5.5b: MSIX native volume move / probe strictly enforces same-user elevation
    // (`is_elevated && helper_token_sid == verified_client_sid`), never runs under cross-account
    // UAC, and preserves exact WinRT HRESULTs for Gate B unpackaged-identity downgrade.
    if let CommandTemplate::MsixMovePackage(ref msix_req) = template {
        if !is_elevated {
            return Err(IpcError::with_detail(
                IpcErrorCode::InvalidRequest,
                "msix_requires_same_user_elevation",
                MSIX_ELEVATION_REQUIRED_GUIDANCE,
            ));
        }
        let helper_sid = query_current_process_sid().map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InvalidRequest,
                "msix_blocked_cross_account_or_service",
                format!("failed to verify helper token SID: {err}"),
            )
        })?;
        if !helper_sid.eq_ignore_ascii_case(verified_client_sid) {
            return Err(IpcError::with_detail(
                IpcErrorCode::InvalidRequest,
                "msix_blocked_cross_account_or_service",
                format!(
                    "helper token SID '{helper_sid}' does not match interactive user SID '{verified_client_sid}'"
                ),
            ));
        }

        let runtime = WindowsMsixRuntime;
        let backend_ctx = MsixRuntimeBackendContext::ElevatedSameUser {
            user_sid: verified_client_sid.to_string(),
        };

        if dry_run {
            if let Err(err) = runtime.probe_move_capability() {
                if err.is_unpackaged_identity_blocked() {
                    return Err(IpcError::with_detail(
                        IpcErrorCode::InvalidRequest,
                        "msix_blocked_by_unpackaged_identity",
                        format!(
                            "hresult=0x{:08X}; {}: {}",
                            err.hresult.unwrap_or(0) as u32,
                            err.operation,
                            err.message
                        ),
                    ));
                }
                return Err(IpcError::with_detail(
                    IpcErrorCode::InternalError,
                    "msix_operation_failed",
                    format!(
                        "hresult={:?}; {}: {}",
                        err.hresult, err.operation, err.message
                    ),
                ));
            }
            let executor = CommandExecutor::new_windows(guard);
            let plan = executor.plan(&template).map_err(|err| {
                IpcError::with_detail(
                    IpcErrorCode::InvalidRequest,
                    format!(
                        "command template '{}' dry-run rejected [{}]",
                        template.template_id(),
                        err.code()
                    ),
                    err.to_string(),
                )
            })?;
            return serde_json::to_string(&plan).map_err(|err| {
                IpcError::with_detail(
                    IpcErrorCode::InternalError,
                    "failed to serialize ValidatedCommandPlan",
                    err.to_string(),
                )
            });
        }

        let vol_probe = WindowsVolumeProbe;
        let fs_probe = WindowsMsixVolumeFsProbe;
        let msix_deps = MsixMoveDeps {
            runtime: &runtime,
            vol_probe: &vol_probe,
            fs_probe: &fs_probe,
        };
        // P1-1: Independently collect read-only InboxStore + target package size hints in the
        // privileged Helper rather than passing an empty slice that disables InboxStore & headroom
        // enforcement.
        let helper_inventory = InstalledSoftwareInventory::collect_local();
        let inventory_hints = build_msix_inventory_hints_from_inventory(
            &helper_inventory,
            &msix_req.package_full_name,
        );
        let outcome = execute_msix_move_with(
            &msix_deps,
            msix_req,
            &backend_ctx,
            &inventory_hints,
            Some(cancel),
            &mut |ap| {
                if stream_progress {
                    emit_progress(IpcProgressEvent {
                        phase: ap.phase,
                        phase_label: ap.phase_label,
                        files_done: ap.files_done,
                        files_total: ap.files_total,
                        bytes_done: ap.bytes_done,
                        bytes_total: ap.bytes_total,
                        percent: ap.percent,
                        cancellable: ap.cancellable,
                        current_item: ap.current_item,
                    });
                }
            },
        )
        .map_err(|err| match err {
            ActionError::Cancelled { message, .. } => {
                IpcError::new(IpcErrorCode::OperationCancelled, message)
            }
            ActionError::MsixBlockedByUnpackagedIdentity {
                operation,
                hresult,
                reason,
            } => IpcError::with_detail(
                IpcErrorCode::InvalidRequest,
                "msix_blocked_by_unpackaged_identity",
                format!(
                    "hresult=0x{:08X}; {operation}: {reason}",
                    hresult.unwrap_or(0) as u32
                ),
            ),
            ActionError::MsixBlockedCrossAccountOrService { reason } => IpcError::with_detail(
                IpcErrorCode::InvalidRequest,
                "msix_blocked_cross_account_or_service",
                reason,
            ),
            ActionError::MsixSystemPackageBlocked { .. }
            | ActionError::MsixConfirmationRequired { .. }
            | ActionError::InvalidCommandParameter { .. }
            | ActionError::UnsupportedFilesystem { .. }
            | ActionError::InsufficientSpace { .. } => {
                IpcError::with_detail(IpcErrorCode::InvalidRequest, err.code(), err.to_string())
            }
            other => {
                IpcError::with_detail(IpcErrorCode::InternalError, other.code(), other.to_string())
            }
        })?;

        let report = CommandExecutionReport {
            template_id: template.template_id().to_string(),
            target_summary: format!("{} -> {}", outcome.package_full_name, outcome.target_volume),
            requires_elevation: true,
            reclaimed_bytes: 0,
            steps: vec![CommandStepResult {
                step_label: format!(
                    "PackageManager::MovePackageToVolumeAsync -> {}",
                    outcome.target_volume
                ),
                command_preview: format!(
                    "PackageManager::MovePackageToVolumeAsync(\"{}\", DeploymentOptions::None, {})",
                    outcome.package_full_name, outcome.target_volume
                ),
                exit_code: Some(0),
                stdout: format!(
                    "moved={} added_volume={} progress_events={}",
                    outcome.package_full_name,
                    outcome.added_package_volume,
                    outcome.progress_events
                ),
                stderr: String::new(),
                success: true,
            }],
            vhdx_stats: None,
            wof_report: None,
            msix_outcome: Some(outcome),
            warnings: Vec::new(),
        };
        return serde_json::to_string(&report).map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InternalError,
                "failed to serialize CommandExecutionReport",
                err.to_string(),
            )
        });
    }

    let executor = CommandExecutor::new_windows(guard);

    if dry_run {
        let plan = executor.plan(&template).map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InvalidRequest,
                format!(
                    "command template '{}' dry-run failed",
                    template.template_id()
                ),
                err.to_string(),
            )
        })?;
        serde_json::to_string(&plan).map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InternalError,
                "failed to serialize ValidatedCommandPlan",
                err.to_string(),
            )
        })
    } else {
        // Helper never touches user SQLite; desktop UI records the immutable audit_logs row.
        let report = executor
            .execute_with_progress_and_cancel(&template, None, Some(cancel), &mut |ap| {
                if stream_progress {
                    emit_progress(IpcProgressEvent {
                        phase: ap.phase,
                        phase_label: ap.phase_label,
                        files_done: ap.files_done,
                        files_total: ap.files_total,
                        bytes_done: ap.bytes_done,
                        bytes_total: ap.bytes_total,
                        percent: ap.percent,
                        cancellable: ap.cancellable,
                        current_item: ap.current_item,
                    });
                }
            })
            .map_err(|err| match err {
                ActionError::Cancelled { message, .. } => {
                    IpcError::new(IpcErrorCode::OperationCancelled, message)
                }
                ActionError::LockedByProcesses { .. } => IpcError::with_detail(
                    IpcErrorCode::InternalError,
                    format!(
                        "command template '{}' blocked: locked_by_processes",
                        template.template_id()
                    ),
                    err.to_string(),
                ),
                other => IpcError::with_detail(
                    IpcErrorCode::InternalError,
                    format!(
                        "command template '{}' execution failed",
                        template.template_id()
                    ),
                    other.to_string(),
                ),
            })?;
        serde_json::to_string(&report).map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InternalError,
                "failed to serialize CommandExecutionReport",
                err.to_string(),
            )
        })
    }
}

fn execute_quarantine_action_ipc(
    user_ctx: &core_protocol::UserContext,
    action_json: &str,
    dry_run: bool,
) -> Result<String, IpcError> {
    let op: PrivilegedQuarantineOp = serde_json::from_str(action_json).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InvalidRequest,
            "invalid strongly-typed PrivilegedQuarantineOp payload",
            err.to_string(),
        )
    })?;

    if dry_run == op.is_mutating() {
        return Err(IpcError::new(
            IpcErrorCode::InvalidRequest,
            "ExecuteQuarantineAction dry_run flag does not match PrivilegedQuarantineOp kind",
        ));
    }

    let mode_policy = match &op {
        PrivilegedQuarantineOp::PlanQuarantine { mode_policy, .. }
        | PrivilegedQuarantineOp::ExecuteQuarantine { mode_policy, .. } => *mode_policy,
        _ => QuarantineModePolicy::Auto,
    };

    let guard = PathGuard::from_user_context(user_ctx);
    let rm = WindowsRestartManager;
    let vol_probe = WindowsVolumeProbe;
    let cfg = QuarantineConfig {
        mode_policy,
        ..QuarantineConfig::default()
    };
    let mgr = QuarantineManager::new(&guard, &rm, &vol_probe, cfg);
    let response = mgr.execute_privileged_op(&op);
    serde_json::to_string(&response).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InternalError,
            "failed to serialize PrivilegedQuarantineResponse",
            err.to_string(),
        )
    })
}

fn execute_junction_action_ipc(
    user_ctx: &core_protocol::UserContext,
    verified_client_sid: &str,
    action_json: &str,
    dry_run: bool,
    stream_progress: bool,
    cancel: &CancelToken,
    emit_progress: &mut dyn FnMut(IpcProgressEvent),
) -> Result<String, IpcError> {
    let op: PrivilegedJunctionOp = serde_json::from_str(action_json).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InvalidRequest,
            "invalid strongly-typed PrivilegedJunctionOp payload",
            err.to_string(),
        )
    })?;

    if dry_run == op.is_mutating() {
        return Err(IpcError::new(
            IpcErrorCode::InvalidRequest,
            "ExecuteJunctionAction dry_run flag does not match PrivilegedJunctionOp kind",
        ));
    }

    // Zero-trust of client-supplied UserContext for allowlists: resolve OS-verified profile
    // exclusively from HKLM ProfileList for `verified_client_sid` (Spec 09 §3.3).
    let guard = PathGuard::from_privileged_ipc_context(user_ctx, verified_client_sid);
    let rm = WindowsRestartManager;
    let vol_probe = WindowsVolumeProbe;
    let mgr = JunctionManager::new(&guard, &rm, &vol_probe, JunctionConfig::default());

    let response = mgr
        .execute_privileged_op_with_progress_and_cancel(
            &op,
            Some(verified_client_sid),
            None,
            Some(cancel),
            |ap| {
                if stream_progress {
                    emit_progress(IpcProgressEvent {
                        phase: ap.phase,
                        phase_label: ap.phase_label,
                        files_done: ap.files_done,
                        files_total: ap.files_total,
                        bytes_done: ap.bytes_done,
                        bytes_total: ap.bytes_total,
                        percent: ap.percent,
                        cancellable: ap.cancellable,
                        current_item: ap.current_item,
                    });
                }
            },
        )
        .map_err(|err| match err {
            ActionError::Cancelled { message, .. } => {
                IpcError::new(IpcErrorCode::OperationCancelled, message)
            }
            ref auth_err if is_privileged_junction_auth_error(auth_err) => IpcError::with_detail(
                IpcErrorCode::InvalidRequest,
                format!(
                    "privileged junction authorization rejected [{}]",
                    auth_err.code()
                ),
                auth_err.to_string(),
            ),
            other => IpcError::with_detail(
                IpcErrorCode::InternalError,
                "privileged junction execution failed",
                other.to_string(),
            ),
        })?;

    serde_json::to_string(&response).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InternalError,
            "failed to serialize PrivilegedJunctionResponse",
            err.to_string(),
        )
    })
}

/// Builds authoritative read-only [`MsixInventoryHint`] records inside the privileged Helper
/// from the local `InstalledSoftwareInventory` (propagating `InboxStore` flags for all packages
/// and measuring on-disk size for the requested target package so 10% headroom enforcement is
/// never bypassed by empty hints; P1-1).
fn build_msix_inventory_hints_from_inventory(
    inventory: &InstalledSoftwareInventory,
    target_package_full_name: &str,
) -> Vec<MsixInventoryHint> {
    let target_trimmed = target_package_full_name.trim();
    inventory
        .appx_packages
        .iter()
        .map(|pkg| {
            let estimated_bytes = if pkg.package_full_name.eq_ignore_ascii_case(target_trimmed) {
                pkg.install_location
                    .as_deref()
                    .map(|loc| measure_msix_install_location_bytes(Path::new(loc)))
                    .unwrap_or(0)
            } else {
                0
            };
            MsixInventoryHint {
                package_full_name: pkg.package_full_name.clone(),
                package_name: pkg.package_name.clone(),
                package_family_name: pkg.package_family_name.clone(),
                is_inbox_store: matches!(pkg.source, AppxSource::InboxStore),
                display_name: pkg.display_name.clone(),
                install_location: pkg.install_location.clone(),
                estimated_bytes,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p1_1_helper_rebuilds_msix_inbox_and_target_size_hints_from_local_inventory() {
        let pkg_dir = std::env::temp_dir().join(format!(
            "diskpulse_helper_msix_hint_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&pkg_dir);
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(pkg_dir.join("payload.bin"), vec![0x5Au8; 2048]).unwrap();

        let inv = InstalledSoftwareInventory {
            uninstall_entries: Vec::new(),
            appx_packages: vec![
                core_rules::AppxPackageEntry {
                    package_full_name: "Microsoft.InboxApp_1.0.0.0_x64__8wekyb3d8bbwe".to_string(),
                    package_name: "Microsoft.InboxApp".to_string(),
                    package_family_name: "Microsoft.InboxApp_8wekyb3d8bbwe".to_string(),
                    display_name: Some("InboxApp".to_string()),
                    install_location: None,
                    source: AppxSource::InboxStore,
                },
                core_rules::AppxPackageEntry {
                    package_full_name: "Studio.Game_2.0.0.0_x64__abc123def456".to_string(),
                    package_name: "Studio.Game".to_string(),
                    package_family_name: "Studio.Game_abc123def456".to_string(),
                    display_name: Some("Game".to_string()),
                    install_location: Some(pkg_dir.display().to_string()),
                    source: AppxSource::AllUserStore,
                },
            ],
            diagnostics: Default::default(),
        };

        let hints = build_msix_inventory_hints_from_inventory(
            &inv,
            "Studio.Game_2.0.0.0_x64__abc123def456",
        );
        assert_eq!(hints.len(), 2);
        let inbox = hints
            .iter()
            .find(|h| h.package_full_name.starts_with("Microsoft.InboxApp"))
            .unwrap();
        assert!(inbox.is_inbox_store);
        let game = hints
            .iter()
            .find(|h| h.package_full_name.starts_with("Studio.Game"))
            .unwrap();
        assert!(!game.is_inbox_store);
        assert_eq!(game.estimated_bytes, 2048);

        let _ = std::fs::remove_dir_all(&pkg_dir);
    }

    #[test]
    fn cli_parser_validates_pipe_pid_sid_and_clamps_idle_timeout() {
        let pipe = r"\\.\pipe\DiskPulse.Helper.1234.0123456789abcdeffedcba9876543210";
        let sid = "S-1-5-21-3623811015-3361044348-30300820-1013";

        let cfg = parse_cli_args([
            "--pipe",
            pipe,
            "--client-pid",
            "1234",
            "--client-creation-ft",
            "133500000000000000",
            "--client-sid",
            sid,
            "--idle-timeout-secs",
            "5",
        ])
        .unwrap();
        assert_eq!(cfg.client_pid, 1234);
        assert_eq!(cfg.idle_timeout, Duration::from_secs(30));

        // Clamp upper bound
        let cfg_hi = parse_cli_args([
            "--pipe",
            pipe,
            "--client-pid",
            "1234",
            "--client-creation-ft",
            "133500000000000000",
            "--client-sid",
            sid,
            "--idle-timeout-secs",
            "99999",
        ])
        .unwrap();
        assert_eq!(cfg_hi.idle_timeout, Duration::from_secs(1800));

        // Reject PID mismatch between --pipe and --client-pid
        let err = parse_cli_args([
            "--pipe",
            pipe,
            "--client-pid",
            "9999",
            "--client-creation-ft",
            "133500000000000000",
            "--client-sid",
            sid,
        ])
        .unwrap_err();
        assert_eq!(err.code, IpcErrorCode::InvalidRequest);
    }
}
