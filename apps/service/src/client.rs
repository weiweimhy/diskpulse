//! Client-side [`PrivilegedBackend`] implementation (`WindowsServiceBackend`),
//! pluggable [`ServiceEndpointVerifier`] (`ScmServiceVerifier` for production Windows SCM and
//! `DirectProcessServiceVerifier` for automated non-UAC/non-SCM tests), and executable resolver.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, Instant};

use core_protocol::{
    read_binary_attachment, read_json_frame, read_json_frame_with_progress, write_json_frame,
    BackendKind, CancelToken, ConfigureServiceWatchRequest, HelperConnectionState, HelperStatus,
    InstalledSoftwareInventoryPayload, IpcCommand, IpcError, IpcErrorCode, IpcProgressEvent,
    IpcRequestEnvelope, IpcResponse, IpcResponseEnvelope, PongInfo, PrivilegedBackend,
    ScanVolumeIpcOutput, ScanVolumeIpcRequest, UserContext, UsnTelemetrySnapshot, VolumeDriveInfo,
    IPC_PROTOCOL_VERSION, SERVICE_EXE_NAME, SERVICE_PIPE_NAME,
};

use crate::scm::{query_service_status, ServiceRuntimeStatus};
use crate::security::{extract_exe_path_from_scm_command_line, paths_refer_to_same_exe};

#[cfg(windows)]
use crate::pipe::{PipeConnectError, ServicePipeClient};

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const DEFAULT_ESTABLISHED_IO_TIMEOUT: Duration = Duration::from_secs(600);

/// Verified service endpoint details returned by [`ServiceEndpointVerifier`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedServiceEndpoint {
    pub pipe_name: String,
    pub expected_pid: u32,
    pub binary_path: PathBuf,
}

/// Pluggable kernel/SCM verification strategy for locating and validating the running service.
pub trait ServiceEndpointVerifier: Send + Sync {
    fn verify_running(&self) -> Result<VerifiedServiceEndpoint, IpcError>;
    fn is_installed(&self) -> bool;
}

/// Production Windows SCM verifier (callable under normal user privileges via `SC_MANAGER_CONNECT`).
#[derive(Debug, Clone, Default)]
pub struct ScmServiceVerifier {
    pub expected_service_exe: Option<PathBuf>,
    pub pipe_name: Option<String>,
}

impl ScmServiceVerifier {
    pub fn new(expected_service_exe: Option<PathBuf>) -> Self {
        Self {
            expected_service_exe,
            pipe_name: None,
        }
    }

    /// Evaluates a queried [`ServiceRuntimeStatus`] against Spec 07 §2.2.4 invariants.
    pub fn validate_scm_status(
        &self,
        status: &ServiceRuntimeStatus,
    ) -> Result<VerifiedServiceEndpoint, IpcError> {
        if !status.installed {
            return Err(IpcError::new(
                IpcErrorCode::HelperNotFound,
                "DiskPulseService is not installed",
            ));
        }
        if !status.running {
            return Err(IpcError::new(
                IpcErrorCode::PipeBroken,
                format!(
                    "DiskPulseService is not running (state={})",
                    status.state_label
                ),
            ));
        }
        let pid = status.pid.filter(|&p| p != 0).ok_or_else(|| {
            IpcError::new(
                IpcErrorCode::AuthRejected,
                "DiskPulseService reported SERVICE_RUNNING without a valid PID",
            )
        })?;

        let account = status.service_account.as_deref().unwrap_or("");
        if !account.eq_ignore_ascii_case("LocalSystem")
            && !account.eq_ignore_ascii_case(r"NT AUTHORITY\SYSTEM")
        {
            return Err(IpcError::new(
                IpcErrorCode::AuthRejected,
                format!(
                    "DiskPulseService account mismatch: expected LocalSystem, observed '{account}'"
                ),
            ));
        }

        let raw_bin = status.binary_path.as_deref().unwrap_or("");
        let actual_exe = extract_exe_path_from_scm_command_line(raw_bin);
        let expected_exe = self
            .expected_service_exe
            .clone()
            .or_else(|| resolve_service_executable(None).ok());

        if let Some(expected) = expected_exe {
            if !paths_refer_to_same_exe(&actual_exe, &expected) {
                return Err(IpcError::new(
                    IpcErrorCode::AuthRejected,
                    format!(
                        "DiskPulseService binary path mismatch: expected '{}', observed '{}'",
                        expected.display(),
                        actual_exe.display()
                    ),
                ));
            }
        } else if !actual_exe
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case(SERVICE_EXE_NAME))
        {
            return Err(IpcError::new(
                IpcErrorCode::AuthRejected,
                format!(
                    "DiskPulseService binary filename mismatch: observed '{}'",
                    actual_exe.display()
                ),
            ));
        }

        Ok(VerifiedServiceEndpoint {
            pipe_name: self
                .pipe_name
                .clone()
                .unwrap_or_else(|| SERVICE_PIPE_NAME.to_string()),
            expected_pid: pid,
            binary_path: actual_exe,
        })
    }
}

impl ServiceEndpointVerifier for ScmServiceVerifier {
    fn verify_running(&self) -> Result<VerifiedServiceEndpoint, IpcError> {
        let status = query_service_status()?;
        self.validate_scm_status(&status)
    }

    fn is_installed(&self) -> bool {
        query_service_status().is_ok_and(|s| s.installed)
    }
}

/// Non-SCM endpoint verifier for automated tests connecting to a directly launched
/// `DiskPulseSvc.exe --test-pipe ...` or in-process `ServicePipeServerHandle`.
#[derive(Debug, Clone)]
pub struct DirectProcessServiceVerifier {
    pub pipe_name: String,
    pub expected_pid: u32,
    pub binary_path: PathBuf,
    pub active: Arc<AtomicBool>,
}

impl DirectProcessServiceVerifier {
    pub fn new(pipe_name: impl Into<String>, expected_pid: u32, binary_path: PathBuf) -> Self {
        Self {
            pipe_name: pipe_name.into(),
            expected_pid,
            binary_path,
            active: Arc::new(AtomicBool::new(true)),
        }
    }
}

impl ServiceEndpointVerifier for DirectProcessServiceVerifier {
    fn verify_running(&self) -> Result<VerifiedServiceEndpoint, IpcError> {
        if !self.active.load(Ordering::Acquire) || self.expected_pid == 0 {
            return Err(IpcError::new(
                IpcErrorCode::PipeBroken,
                "direct test service endpoint is marked inactive",
            ));
        }
        Ok(VerifiedServiceEndpoint {
            pipe_name: self.pipe_name.clone(),
            expected_pid: self.expected_pid,
            binary_path: self.binary_path.clone(),
        })
    }

    fn is_installed(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }
}

/// Configuration for [`WindowsServiceBackend`].
#[derive(Debug, Clone)]
pub struct WindowsServiceClientConfig {
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
}

impl Default for WindowsServiceClientConfig {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            io_timeout: DEFAULT_ESTABLISHED_IO_TIMEOUT,
        }
    }
}

/// Resolves `DiskPulseSvc.exe` placed alongside the desktop executable (or in Cargo target dir
/// under debug builds).
pub fn resolve_service_executable(override_path: Option<&PathBuf>) -> Result<PathBuf, IpcError> {
    if let Some(path) = override_path {
        if path.is_file() {
            return Ok(path.clone());
        }
        return Err(IpcError::new(
            IpcErrorCode::HelperNotFound,
            format!("configured service binary not found: '{}'", path.display()),
        ));
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(SERVICE_EXE_NAME);
            if sibling.is_file() {
                return Ok(sibling);
            }
        }

        #[cfg(debug_assertions)]
        {
            if let Ok(env_path) = std::env::var("DISKPULSE_SERVICE_PATH") {
                let candidate = PathBuf::from(env_path.trim());
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
            for ancestor in exe.ancestors().skip(1).take(8) {
                for profile in ["debug", "release"] {
                    let candidate = ancestor.join("target").join(profile).join(SERVICE_EXE_NAME);
                    if candidate.is_file() {
                        return Ok(candidate);
                    }
                    let direct = ancestor.join(profile).join(SERVICE_EXE_NAME);
                    if direct.is_file() {
                        return Ok(direct);
                    }
                }
            }
        }
    }

    Err(IpcError::new(
        IpcErrorCode::HelperNotFound,
        format!("could not locate '{SERVICE_EXE_NAME}' next to the desktop executable"),
    ))
}

struct ActiveServiceSession {
    #[cfg(windows)]
    pipe: ServicePipeClient,
    pid: u32,
    pipe_name: String,
    is_elevated: bool,
    connected_at: Instant,
    next_request_id: u64,
}

#[derive(Default)]
struct ServiceBackendInner {
    session: Option<ActiveServiceSession>,
    last_error: Option<String>,
}

#[derive(Default, Clone)]
struct ServiceStatusSnapshot {
    pid: Option<u32>,
    is_elevated: bool,
    pipe_name: Option<String>,
    connected_at: Option<Instant>,
    last_error: Option<String>,
}

/// V1.5 [`PrivilegedBackend`] client connecting to `DiskPulseService` over
/// `\\.\pipe\DiskPulse.Service.v1` with kernel SCM PID anti-spoofing.
///
/// Crucially, [`Self::shutdown`] only closes the UI's local pipe handle and NEVER sends a stop
/// control to the background Windows Service.
pub struct WindowsServiceBackend {
    config: WindowsServiceClientConfig,
    verifier: Arc<dyn ServiceEndpointVerifier>,
    inner: Mutex<ServiceBackendInner>,
    status_snapshot: Mutex<ServiceStatusSnapshot>,
}

impl WindowsServiceBackend {
    pub fn new_default() -> Self {
        Self::with_verifier(
            WindowsServiceClientConfig::default(),
            Arc::new(ScmServiceVerifier::default()),
        )
    }

    pub fn with_verifier(
        config: WindowsServiceClientConfig,
        verifier: Arc<dyn ServiceEndpointVerifier>,
    ) -> Self {
        Self {
            config,
            verifier,
            inner: Mutex::new(ServiceBackendInner::default()),
            status_snapshot: Mutex::new(ServiceStatusSnapshot::default()),
        }
    }

    /// Returns `true` when the Windows Service is currently running & passes verifier checks
    /// (zero UAC).
    pub fn is_ready(&self) -> bool {
        self.verifier.verify_running().is_ok()
    }

    /// Returns `true` if `DiskPulseService` is registered in SCM.
    pub fn is_installed(&self) -> bool {
        self.verifier.is_installed()
    }

    /// Clears any cached local pipe session (e.g., after `PipeBroken`) without stopping the service.
    pub fn invalidate_connection(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.session = None;
            self.sync_snapshot(&guard);
        }
    }

    fn sync_snapshot(&self, guard: &ServiceBackendInner) {
        if let Ok(mut snap) = self.status_snapshot.lock() {
            match &guard.session {
                Some(s) => {
                    snap.pid = Some(s.pid);
                    snap.is_elevated = s.is_elevated;
                    snap.pipe_name = Some(s.pipe_name.clone());
                    snap.connected_at = Some(s.connected_at);
                    snap.last_error = guard.last_error.clone();
                }
                None => {
                    snap.pid = None;
                    snap.is_elevated = false;
                    snap.pipe_name = None;
                    snap.connected_at = None;
                    snap.last_error = guard.last_error.clone();
                }
            }
        }
    }

    /// Queries the service's live `GetStatus` over IPC.
    pub fn get_remote_status(&self, user_ctx: &UserContext) -> Result<HelperStatus, IpcError> {
        let (resp, _) = self.execute_command(user_ctx, IpcCommand::GetStatus, false)?;
        match resp {
            IpcResponse::Status(status) => Ok(status),
            other => Err(IpcError::new(
                IpcErrorCode::InternalError,
                format!("unexpected response to GetStatus: {other:?}"),
            )),
        }
    }

    /// Lists local Windows volumes via the service (`IpcCommand::ListVolumes`).
    pub fn list_volumes(&self, user_ctx: &UserContext) -> Result<Vec<VolumeDriveInfo>, IpcError> {
        let (resp, _) = self.execute_command(user_ctx, IpcCommand::ListVolumes, false)?;
        match resp {
            IpcResponse::Volumes(volumes) => Ok(volumes),
            other => Err(IpcError::new(
                IpcErrorCode::InternalError,
                format!("unexpected response to ListVolumes: {other:?}"),
            )),
        }
    }

    /// Sends an arbitrary [`IpcCommand`] (useful for protocol error verification in tests).
    pub fn send_command(
        &self,
        user_ctx: &UserContext,
        command: IpcCommand,
    ) -> Result<(IpcResponse, Option<Vec<u8>>), IpcError> {
        let expect_binary = matches!(
            command,
            IpcCommand::ScanVolume(_) | IpcCommand::GetLiveTreeSnapshot { .. }
        );
        self.execute_command(user_ctx, command, expect_binary)
    }

    fn execute_command(
        &self,
        user_ctx: &UserContext,
        command: IpcCommand,
        expect_binary: bool,
    ) -> Result<(IpcResponse, Option<Vec<u8>>), IpcError> {
        self.execute_command_with_progress(user_ctx, command, expect_binary, false, None, None)
    }

    fn execute_command_with_progress(
        &self,
        user_ctx: &UserContext,
        command: IpcCommand,
        expect_binary: bool,
        initial_cancellable: bool,
        cancel: Option<&CancelToken>,
        mut on_progress: Option<&mut dyn FnMut(IpcProgressEvent)>,
    ) -> Result<(IpcResponse, Option<Vec<u8>>), IpcError> {
        user_ctx.validate()?;

        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(IpcError::new(
                IpcErrorCode::OperationCancelled,
                "操作在发送至哨兵服务前已取消",
            ));
        }

        let mut guard = self.inner.lock().map_err(|_| {
            IpcError::new(
                IpcErrorCode::InternalError,
                "WindowsServiceBackend state mutex poisoned",
            )
        })?;

        let had_existing = guard.session.is_some();
        if !had_existing {
            if let Err(err) = self.connect_and_handshake_locked(&mut guard, user_ctx) {
                self.sync_snapshot(&guard);
                return Err(err);
            }
            self.sync_snapshot(&guard);
        }

        let attempt = send_on_active_service_session(
            &mut guard,
            user_ctx,
            &command,
            expect_binary,
            initial_cancellable,
            cancel,
            &mut on_progress,
        );

        let outcome = match attempt {
            Ok(ok) => {
                guard.last_error = None;
                Ok(ok)
            }
            Err(err) if err.code == IpcErrorCode::OperationCancelled => {
                guard.session = None;
                guard.last_error = None;
                Err(err)
            }
            Err(err)
                if had_existing
                    && err.code == IpcErrorCode::PipeBroken
                    && !cancel.is_some_and(CancelToken::is_cancelled)
                    && is_idempotent_service_cmd(&command) =>
            {
                guard.session = None;
                self.sync_snapshot(&guard);
                if let Err(conn_err) = self.connect_and_handshake_locked(&mut guard, user_ctx) {
                    self.sync_snapshot(&guard);
                    return Err(conn_err);
                }
                self.sync_snapshot(&guard);
                let retry = send_on_active_service_session(
                    &mut guard,
                    user_ctx,
                    &command,
                    expect_binary,
                    initial_cancellable,
                    cancel,
                    &mut on_progress,
                );
                if let Err(ref e) = retry {
                    guard.last_error = Some(e.to_string());
                    if e.code == IpcErrorCode::PipeBroken
                        || e.code == IpcErrorCode::OperationCancelled
                    {
                        guard.session = None;
                    }
                } else {
                    guard.last_error = None;
                }
                retry
            }
            Err(err) => {
                guard.last_error = Some(err.to_string());
                if err.code == IpcErrorCode::PipeBroken {
                    guard.session = None;
                }
                Err(err)
            }
        };

        self.sync_snapshot(&guard);
        outcome
    }

    fn connect_and_handshake_locked(
        &self,
        guard: &mut ServiceBackendInner,
        user_ctx: &UserContext,
    ) -> Result<(), IpcError> {
        #[cfg(not(windows))]
        {
            let _ = (guard, user_ctx);
            return Err(IpcError::new(
                IpcErrorCode::InternalError,
                "WindowsServiceBackend is only supported on Windows",
            ));
        }

        #[cfg(windows)]
        {
            let endpoint = self.verifier.verify_running().inspect_err(|err| {
                guard.last_error = Some(err.to_string());
            })?;

            let deadline = Instant::now() + self.config.connect_timeout;
            let mut pipe = loop {
                match ServicePipeClient::connect(&endpoint.pipe_name) {
                    Ok(client) => break client,
                    Err(PipeConnectError::NotReady(_)) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Err(PipeConnectError::NotReady(code)) => {
                        let err = IpcError::with_detail(
                            IpcErrorCode::PipeBroken,
                            format!(
                                "timed out waiting for service Named Pipe '{}'",
                                endpoint.pipe_name
                            ),
                            format!("win32_error={code}"),
                        );
                        guard.last_error = Some(err.to_string());
                        return Err(err);
                    }
                    Err(PipeConnectError::AccessDenied(detail)) => {
                        let err = IpcError::with_detail(
                            IpcErrorCode::AuthRejected,
                            "access denied opening DiskPulseService Named Pipe",
                            detail,
                        );
                        guard.last_error = Some(err.to_string());
                        return Err(err);
                    }
                    Err(PipeConnectError::Other(detail)) => {
                        let err = IpcError::with_detail(
                            IpcErrorCode::PipeBroken,
                            "failed to connect to DiskPulseService Named Pipe",
                            detail,
                        );
                        guard.last_error = Some(err.to_string());
                        return Err(err);
                    }
                }
            };

            // Spec 07 §2.2.4 item 3: GetNamedPipeServerProcessId == scm_pid
            let server_pid = pipe.server_process_id().inspect_err(|err| {
                guard.last_error = Some(err.to_string());
            })?;
            if server_pid != endpoint.expected_pid {
                let err = IpcError::new(
                    IpcErrorCode::AuthRejected,
                    format!(
                        "Service Named Pipe PID mismatch (possible pipe squatting): expected PID {}, observed server PID {server_pid}",
                        endpoint.expected_pid
                    ),
                );
                guard.last_error = Some(err.to_string());
                return Err(err);
            }

            // Spec 07 §2.2.4 item 4: Ping handshake verifying PongInfo.helper_pid == scm_pid
            pipe.set_io_timeout(Some(self.config.connect_timeout));
            let ping_req = IpcRequestEnvelope {
                protocol_version: IPC_PROTOCOL_VERSION,
                request_id: 1,
                user_context: user_ctx.clone(),
                command: IpcCommand::Ping,
            };
            write_json_frame(&mut pipe, &ping_req).inspect_err(|err| {
                guard.last_error = Some(err.to_string());
            })?;
            let ping_resp: IpcResponseEnvelope = read_json_frame(&mut pipe).inspect_err(|err| {
                guard.last_error = Some(err.to_string());
            })?;
            if ping_resp.protocol_version != IPC_PROTOCOL_VERSION {
                let err = IpcError::new(
                    IpcErrorCode::ProtocolVersionMismatch,
                    format!(
                        "Service responded with protocol_version {}, expected {}",
                        ping_resp.protocol_version, IPC_PROTOCOL_VERSION
                    ),
                );
                guard.last_error = Some(err.to_string());
                return Err(err);
            }
            let pong = match ping_resp.result {
                Ok(IpcResponse::Pong(pong)) => pong,
                Ok(other) => {
                    let err = IpcError::new(
                        IpcErrorCode::InternalError,
                        format!("unexpected service Ping response: {other:?}"),
                    );
                    guard.last_error = Some(err.to_string());
                    return Err(err);
                }
                Err(payload) => {
                    let err = IpcError::from_payload(payload);
                    guard.last_error = Some(err.to_string());
                    return Err(err);
                }
            };
            if pong.helper_pid != endpoint.expected_pid {
                let err = IpcError::new(
                    IpcErrorCode::AuthRejected,
                    format!(
                        "Service Ping PID ({}) does not match SCM/verified PID ({})",
                        pong.helper_pid, endpoint.expected_pid
                    ),
                );
                guard.last_error = Some(err.to_string());
                return Err(err);
            }

            pipe.set_io_timeout(Some(self.config.io_timeout));
            guard.session = Some(ActiveServiceSession {
                pipe,
                pid: server_pid,
                pipe_name: endpoint.pipe_name,
                is_elevated: pong.is_elevated,
                connected_at: Instant::now(),
                next_request_id: 2,
            });
            guard.last_error = None;
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn send_on_active_service_session(
    guard: &mut ServiceBackendInner,
    user_ctx: &UserContext,
    command: &IpcCommand,
    expect_binary: bool,
    initial_cancellable: bool,
    cancel: Option<&CancelToken>,
    on_progress: &mut Option<&mut dyn FnMut(IpcProgressEvent)>,
) -> Result<(IpcResponse, Option<Vec<u8>>), IpcError> {
    #[cfg(not(windows))]
    {
        let _ = (
            guard,
            user_ctx,
            command,
            expect_binary,
            initial_cancellable,
            cancel,
            on_progress,
        );
        return Err(IpcError::new(
            IpcErrorCode::InternalError,
            "WindowsServiceBackend is only supported on Windows",
        ));
    }

    #[cfg(windows)]
    {
        let session = guard.session.as_mut().ok_or_else(|| {
            IpcError::new(
                IpcErrorCode::PipeBroken,
                "no active WindowsService IPC session",
            )
        })?;

        let req_id = session.next_request_id;
        session.next_request_id = session.next_request_id.wrapping_add(1).max(1);

        let envelope = IpcRequestEnvelope {
            protocol_version: IPC_PROTOCOL_VERSION,
            request_id: req_id,
            user_context: user_ctx.clone(),
            command: command.clone(),
        };

        write_json_frame(&mut session.pipe, &envelope)?;

        let allow_cancel = Arc::new(AtomicBool::new(initial_cancellable));
        if let Some(tok) = cancel {
            session
                .pipe
                .set_cancel_gate(Some((tok.clone(), Arc::clone(&allow_cancel))));
        }

        let resp_res: Result<IpcResponseEnvelope, IpcError> =
            read_json_frame_with_progress(&mut session.pipe, |ev| {
                allow_cancel.store(ev.cancellable, Ordering::Release);
                if let Some(cb) = on_progress.as_deref_mut() {
                    cb(ev);
                }
            });
        session.pipe.set_cancel_gate(None);

        let resp_env = match resp_res {
            Ok(env) => env,
            Err(err) => {
                guard.session = None;
                if allow_cancel.load(Ordering::Acquire)
                    && cancel.is_some_and(CancelToken::is_cancelled)
                {
                    return Err(IpcError::new(
                        IpcErrorCode::OperationCancelled,
                        "操作已取消",
                    ));
                }
                return Err(err);
            }
        };

        if resp_env.protocol_version != IPC_PROTOCOL_VERSION {
            guard.session = None;
            return Err(IpcError::new(
                IpcErrorCode::ProtocolVersionMismatch,
                format!(
                    "Service returned protocol_version {}, expected {}",
                    resp_env.protocol_version, IPC_PROTOCOL_VERSION
                ),
            ));
        }
        if resp_env.request_id != req_id {
            guard.session = None;
            return Err(IpcError::new(
                IpcErrorCode::PipeBroken,
                format!(
                    "Service IPC response request_id mismatch: expected {req_id}, got {}",
                    resp_env.request_id
                ),
            ));
        }

        let response = match resp_env.result {
            Ok(resp) => resp,
            Err(err_payload) => {
                return Err(IpcError::from_payload(err_payload));
            }
        };

        let binary = if resp_env.has_binary_attachment {
            let expected_len = match &response {
                IpcResponse::ScanVolumeMeta(meta) => usize::try_from(meta.binary_byte_len).ok(),
                _ => None,
            };
            let bytes = match read_binary_attachment(&mut session.pipe, expected_len) {
                Ok(b) => b,
                Err(err) => {
                    guard.session = None;
                    return Err(err);
                }
            };
            Some(bytes)
        } else if expect_binary {
            guard.session = None;
            return Err(IpcError::new(
                IpcErrorCode::PipeBroken,
                "expected binary attachment stream from Service, got has_binary_attachment=false",
            ));
        } else {
            None
        };

        Ok((response, binary))
    }
}

impl PrivilegedBackend for WindowsServiceBackend {
    fn backend_kind(&self) -> BackendKind {
        BackendKind::WindowsService
    }

    fn status(&self) -> HelperStatus {
        match self.inner.try_lock() {
            Ok(guard) => {
                self.sync_snapshot(&guard);
                match &guard.session {
                    Some(session) => HelperStatus {
                        backend_kind: BackendKind::WindowsService,
                        state: HelperConnectionState::Connected,
                        helper_pid: Some(session.pid),
                        is_elevated: session.is_elevated,
                        pipe_name: Some(session.pipe_name.clone()),
                        uptime_ms: Some(session.connected_at.elapsed().as_millis() as u64),
                        idle_timeout_ms: 0,
                        remaining_idle_ms: None,
                        last_error: guard.last_error.clone(),
                    },
                    None => {
                        if let Ok(endpoint) = self.verifier.verify_running() {
                            HelperStatus {
                                backend_kind: BackendKind::WindowsService,
                                state: HelperConnectionState::Connected,
                                helper_pid: Some(endpoint.expected_pid),
                                is_elevated: true,
                                pipe_name: Some(endpoint.pipe_name),
                                uptime_ms: None,
                                idle_timeout_ms: 0,
                                remaining_idle_ms: None,
                                last_error: guard.last_error.clone(),
                            }
                        } else {
                            let mut s = HelperStatus::stopped(BackendKind::WindowsService, 0);
                            s.last_error = guard.last_error.clone();
                            s
                        }
                    }
                }
            }
            Err(TryLockError::WouldBlock) => {
                let Ok(snap) = self.status_snapshot.lock() else {
                    let mut s = HelperStatus::stopped(BackendKind::WindowsService, 0);
                    s.state = HelperConnectionState::Unavailable;
                    return s;
                };
                if let (Some(pid), Some(connected_at)) = (snap.pid, snap.connected_at) {
                    HelperStatus {
                        backend_kind: BackendKind::WindowsService,
                        state: HelperConnectionState::Connected,
                        helper_pid: Some(pid),
                        is_elevated: snap.is_elevated,
                        pipe_name: snap.pipe_name.clone(),
                        uptime_ms: Some(connected_at.elapsed().as_millis() as u64),
                        idle_timeout_ms: 0,
                        remaining_idle_ms: None,
                        last_error: snap.last_error.clone(),
                    }
                } else {
                    let mut s = HelperStatus::stopped(BackendKind::WindowsService, 0);
                    s.last_error = snap.last_error.clone();
                    s
                }
            }
            Err(TryLockError::Poisoned(_)) => {
                let mut s = HelperStatus::stopped(BackendKind::WindowsService, 0);
                s.state = HelperConnectionState::Unavailable;
                s
            }
        }
    }

    fn ping(&self, user_ctx: &UserContext) -> Result<PongInfo, IpcError> {
        let (resp, _) = self.execute_command(user_ctx, IpcCommand::Ping, false)?;
        match resp {
            IpcResponse::Pong(pong) => Ok(pong),
            other => Err(IpcError::new(
                IpcErrorCode::InternalError,
                format!("unexpected response to Ping: {other:?}"),
            )),
        }
    }

    fn scan_volume(
        &self,
        user_ctx: &UserContext,
        req: &ScanVolumeIpcRequest,
    ) -> Result<ScanVolumeIpcOutput, IpcError> {
        let (resp, binary) =
            self.execute_command(user_ctx, IpcCommand::ScanVolume(req.clone()), true)?;
        match (resp, binary) {
            (IpcResponse::ScanVolumeMeta(meta), Some(binary_tree_payload)) => {
                Ok(ScanVolumeIpcOutput {
                    meta,
                    binary_tree_payload,
                })
            }
            (other, _) => Err(IpcError::new(
                IpcErrorCode::InternalError,
                format!("unexpected response to ScanVolume: {other:?}"),
            )),
        }
    }

    fn scan_volume_with_progress(
        &self,
        user_ctx: &UserContext,
        req: &ScanVolumeIpcRequest,
        cancel: Option<&CancelToken>,
        on_progress: &mut dyn FnMut(IpcProgressEvent),
    ) -> Result<ScanVolumeIpcOutput, IpcError> {
        let mut streaming_req = req.clone();
        streaming_req.stream_progress = true;
        let (resp, binary) = self.execute_command_with_progress(
            user_ctx,
            IpcCommand::ScanVolume(streaming_req),
            true,
            true,
            cancel,
            Some(on_progress),
        )?;
        match (resp, binary) {
            (IpcResponse::ScanVolumeMeta(meta), Some(binary_tree_payload)) => {
                Ok(ScanVolumeIpcOutput {
                    meta,
                    binary_tree_payload,
                })
            }
            (other, _) => Err(IpcError::new(
                IpcErrorCode::InternalError,
                format!("unexpected response to ScanVolume: {other:?}"),
            )),
        }
    }

    fn collect_software_inventory(
        &self,
        user_ctx: &UserContext,
    ) -> Result<InstalledSoftwareInventoryPayload, IpcError> {
        let (resp, _) = self.execute_command(
            user_ctx,
            IpcCommand::CollectSoftwareInventory {
                include_machine_hives: true,
            },
            false,
        )?;
        match resp {
            IpcResponse::SoftwareInventoryJson { json } => {
                Ok(InstalledSoftwareInventoryPayload { json })
            }
            other => Err(IpcError::new(
                IpcErrorCode::InternalError,
                format!("unexpected response to CollectSoftwareInventory: {other:?}"),
            )),
        }
    }

    fn execute_command_template(
        &self,
        user_ctx: &UserContext,
        template_json: &str,
        dry_run: bool,
    ) -> Result<String, IpcError> {
        let (resp, _) = self.execute_command(
            user_ctx,
            IpcCommand::ExecuteCommandTemplate {
                template_json: template_json.to_string(),
                dry_run,
                stream_progress: false,
            },
            false,
        )?;
        match resp {
            IpcResponse::CommandExecutionJson { json } => Ok(json),
            other => Err(IpcError::new(
                IpcErrorCode::InternalError,
                format!("unexpected response to ExecuteCommandTemplate: {other:?}"),
            )),
        }
    }

    fn execute_command_template_with_progress(
        &self,
        user_ctx: &UserContext,
        template_json: &str,
        dry_run: bool,
        cancel: Option<&CancelToken>,
        on_progress: &mut dyn FnMut(IpcProgressEvent),
    ) -> Result<String, IpcError> {
        let (resp, _) = self.execute_command_with_progress(
            user_ctx,
            IpcCommand::ExecuteCommandTemplate {
                template_json: template_json.to_string(),
                dry_run,
                stream_progress: !dry_run,
            },
            false,
            false,
            cancel,
            Some(on_progress),
        )?;
        match resp {
            IpcResponse::CommandExecutionJson { json } => Ok(json),
            other => Err(IpcError::new(
                IpcErrorCode::InternalError,
                format!("unexpected response to ExecuteCommandTemplate: {other:?}"),
            )),
        }
    }

    fn execute_quarantine_action(
        &self,
        user_ctx: &UserContext,
        action_json: &str,
        dry_run: bool,
    ) -> Result<String, IpcError> {
        let (resp, _) = self.execute_command(
            user_ctx,
            IpcCommand::ExecuteQuarantineAction {
                action_json: action_json.to_string(),
                dry_run,
            },
            false,
        )?;
        match resp {
            IpcResponse::QuarantineActionJson { json } => Ok(json),
            other => Err(IpcError::new(
                IpcErrorCode::InternalError,
                format!("unexpected response to ExecuteQuarantineAction: {other:?}"),
            )),
        }
    }

    fn execute_junction_action(
        &self,
        user_ctx: &UserContext,
        action_json: &str,
        dry_run: bool,
    ) -> Result<String, IpcError> {
        let (resp, _) = self.execute_command(
            user_ctx,
            IpcCommand::ExecuteJunctionAction {
                action_json: action_json.to_string(),
                dry_run,
                stream_progress: false,
            },
            false,
        )?;
        match resp {
            IpcResponse::JunctionActionJson { json } => Ok(json),
            other => Err(IpcError::new(
                IpcErrorCode::InternalError,
                format!("unexpected response to ExecuteJunctionAction: {other:?}"),
            )),
        }
    }

    fn execute_junction_action_with_progress(
        &self,
        user_ctx: &UserContext,
        action_json: &str,
        dry_run: bool,
        cancel: Option<&CancelToken>,
        on_progress: &mut dyn FnMut(IpcProgressEvent),
    ) -> Result<String, IpcError> {
        let (resp, _) = self.execute_command_with_progress(
            user_ctx,
            IpcCommand::ExecuteJunctionAction {
                action_json: action_json.to_string(),
                dry_run,
                stream_progress: !dry_run,
            },
            false,
            false,
            cancel,
            Some(on_progress),
        )?;
        match resp {
            IpcResponse::JunctionActionJson { json } => Ok(json),
            other => Err(IpcError::new(
                IpcErrorCode::InternalError,
                format!("unexpected response to ExecuteJunctionAction: {other:?}"),
            )),
        }
    }

    fn query_usn_telemetry(
        &self,
        user_ctx: &UserContext,
        volume: Option<&str>,
    ) -> Result<UsnTelemetrySnapshot, IpcError> {
        let (resp, _) = self.execute_command(
            user_ctx,
            IpcCommand::GetUsnTelemetry {
                volume: volume.map(ToString::to_string),
            },
            false,
        )?;
        match resp {
            IpcResponse::UsnTelemetry(snapshot) => Ok(snapshot),
            other => Err(IpcError::new(
                IpcErrorCode::InternalError,
                format!("unexpected response to GetUsnTelemetry: {other:?}"),
            )),
        }
    }

    fn get_live_tree_snapshot(
        &self,
        user_ctx: &UserContext,
        volume: &str,
        force_rescan: bool,
    ) -> Result<ScanVolumeIpcOutput, IpcError> {
        let (resp, binary) = self.execute_command(
            user_ctx,
            IpcCommand::GetLiveTreeSnapshot {
                volume: volume.to_string(),
                force_rescan,
            },
            true,
        )?;
        match (resp, binary) {
            (IpcResponse::ScanVolumeMeta(meta), Some(binary_tree_payload)) => {
                Ok(ScanVolumeIpcOutput {
                    meta,
                    binary_tree_payload,
                })
            }
            (other, _) => Err(IpcError::new(
                IpcErrorCode::InternalError,
                format!("unexpected response to GetLiveTreeSnapshot: {other:?}"),
            )),
        }
    }

    fn acknowledge_usn_alerts(
        &self,
        user_ctx: &UserContext,
        alert_ids: &[String],
    ) -> Result<(), IpcError> {
        let (resp, _) = self.execute_command(
            user_ctx,
            IpcCommand::AcknowledgeUsnAlerts {
                alert_ids: alert_ids.to_vec(),
            },
            false,
        )?;
        match resp {
            IpcResponse::Ack { .. } => Ok(()),
            other => Err(IpcError::new(
                IpcErrorCode::InternalError,
                format!("unexpected response to AcknowledgeUsnAlerts: {other:?}"),
            )),
        }
    }

    fn configure_service_watch(
        &self,
        user_ctx: &UserContext,
        req: &ConfigureServiceWatchRequest,
    ) -> Result<(), IpcError> {
        let (resp, _) = self.execute_command(
            user_ctx,
            IpcCommand::ConfigureServiceWatch(req.clone()),
            false,
        )?;
        match resp {
            IpcResponse::Ack { .. } => Ok(()),
            other => Err(IpcError::new(
                IpcErrorCode::InternalError,
                format!("unexpected response to ConfigureServiceWatch: {other:?}"),
            )),
        }
    }

    /// Closes ONLY the UI client's local Named Pipe handle; NEVER stops `DiskPulseService`.
    fn shutdown(&self) -> Result<(), IpcError> {
        if let Ok(mut guard) = self.inner.lock() {
            guard.session = None;
            guard.last_error = None;
            self.sync_snapshot(&guard);
        }
        Ok(())
    }
}

fn is_idempotent_service_cmd(cmd: &IpcCommand) -> bool {
    match cmd {
        IpcCommand::Ping
        | IpcCommand::GetStatus
        | IpcCommand::ListVolumes
        | IpcCommand::ScanVolume(_)
        | IpcCommand::CollectSoftwareInventory { .. }
        | IpcCommand::GetUsnTelemetry { .. }
        | IpcCommand::GetLiveTreeSnapshot { .. } => true,
        IpcCommand::ExecuteCommandTemplate { dry_run, .. }
        | IpcCommand::ExecuteQuarantineAction { dry_run, .. }
        | IpcCommand::ExecuteJunctionAction { dry_run, .. } => *dry_run,
        IpcCommand::Shutdown { .. }
        | IpcCommand::ReservedAction { .. }
        | IpcCommand::ReservedUsn { .. }
        | IpcCommand::AcknowledgeUsnAlerts { .. }
        | IpcCommand::ConfigureServiceWatch(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scm_verifier_rejects_wrong_account_missing_pid_or_wrong_binary() {
        let verifier = ScmServiceVerifier {
            expected_service_exe: Some(PathBuf::from(r"C:\DiskPulse\DiskPulseSvc.exe")),
            pipe_name: None,
        };

        let not_installed = ServiceRuntimeStatus::default();
        assert_eq!(
            verifier
                .validate_scm_status(&not_installed)
                .unwrap_err()
                .code,
            IpcErrorCode::HelperNotFound
        );

        let wrong_account = ServiceRuntimeStatus {
            service_name: "DiskPulseService".to_string(),
            installed: true,
            running: true,
            pid: Some(4321),
            start_type: Some("auto_start".to_string()),
            binary_path: Some(r#""C:\DiskPulse\DiskPulseSvc.exe" --service"#.to_string()),
            service_account: Some("NT AUTHORITY\\NetworkService".to_string()),
            state_label: "running".to_string(),
        };
        assert_eq!(
            verifier
                .validate_scm_status(&wrong_account)
                .unwrap_err()
                .code,
            IpcErrorCode::AuthRejected
        );

        let wrong_exe = ServiceRuntimeStatus {
            service_account: Some("LocalSystem".to_string()),
            binary_path: Some(r#""C:\Evil\FakeSvc.exe" --service"#.to_string()),
            ..wrong_account.clone()
        };
        assert_eq!(
            verifier.validate_scm_status(&wrong_exe).unwrap_err().code,
            IpcErrorCode::AuthRejected
        );

        let valid = ServiceRuntimeStatus {
            service_account: Some("LocalSystem".to_string()),
            binary_path: Some(r#""C:\DiskPulse\DiskPulseSvc.exe" --service"#.to_string()),
            ..wrong_account
        };
        let verified = verifier.validate_scm_status(&valid).unwrap();
        assert_eq!(verified.expected_pid, 4321);
        assert_eq!(verified.pipe_name, SERVICE_PIPE_NAME);
    }
}
