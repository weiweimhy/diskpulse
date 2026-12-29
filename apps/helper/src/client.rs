//! Client-side [`PrivilegedBackend`] implementation (`OnDemandHelperBackend`), pluggable
//! process launcher (`RunAsLauncher` via UAC `ShellExecuteExW("runas")` and
//! `DirectProcessLauncher` for non-UAC integration tests), and client-side kernel PID binding.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, Instant};

use core_protocol::{
    clamp_helper_idle_timeout_secs, read_binary_attachment, read_json_frame,
    read_json_frame_with_progress, write_json_frame, BackendKind, CancelToken,
    HelperConnectionState, HelperStatus, InstalledSoftwareInventoryPayload, IpcCommand, IpcError,
    IpcErrorCode, IpcProgressEvent, IpcRequestEnvelope, IpcResponse, IpcResponseEnvelope, PongInfo,
    PrivilegedBackend, ScanVolumeIpcOutput, ScanVolumeIpcRequest, UserContext, VolumeDriveInfo,
    DEFAULT_HELPER_IDLE_TIMEOUT_SECS, HELPER_STARTUP_TIMEOUT_SECS, IPC_PROTOCOL_VERSION,
};

use crate::security::{
    generate_helper_pipe_name, paths_refer_to_same_exe, query_current_process_creation_time,
    try_query_process_image_path, OwnedHandle,
};

#[cfg(windows)]
use crate::pipe::{NamedPipeClient, PipeConnectError};

/// Executable filename of the V1 on-demand privileged Helper binary.
pub const HELPER_EXE_NAME: &str = "diskpulse-helper.exe";

/// Parameters handed to a [`HelperLauncher`] to start a Helper instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperLaunchSpec {
    pub helper_exe: PathBuf,
    pub pipe_name: String,
    pub client_pid: u32,
    pub client_creation_ft: u64,
    pub client_sid: String,
    pub idle_timeout_secs: u64,
}

impl HelperLaunchSpec {
    /// Builds the exact Spec 03 §3.2 CLI argument list (never carrying tokens or secrets).
    pub fn to_cli_args(&self) -> Vec<String> {
        vec![
            "--pipe".to_string(),
            self.pipe_name.clone(),
            "--client-pid".to_string(),
            self.client_pid.to_string(),
            "--client-creation-ft".to_string(),
            self.client_creation_ft.to_string(),
            "--client-sid".to_string(),
            self.client_sid.clone(),
            "--idle-timeout-secs".to_string(),
            self.idle_timeout_secs.to_string(),
        ]
    }
}

/// Handle and PID of a spawned Helper process returned by [`HelperLauncher::launch`].
#[derive(Debug)]
pub struct LaunchedHelperProcess {
    pub pid: u32,
    #[cfg(windows)]
    pub process_handle: OwnedHandle,
}

impl LaunchedHelperProcess {
    /// Returns `Some(exit_code)` if the Helper process has already terminated.
    pub fn try_exit_code(&self) -> Option<u32> {
        #[cfg(windows)]
        {
            self.process_handle.try_process_exit_code()
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    /// Waits up to `timeout` for the Helper process to exit cleanly, returning its exit code if it
    /// exited within the window.
    pub fn wait_for_exit(&self, timeout: Duration) -> Option<u32> {
        #[cfg(windows)]
        {
            let ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX - 1);
            if self.process_handle.wait_signaled(ms) {
                self.process_handle.try_process_exit_code().or(Some(0))
            } else {
                None
            }
        }
        #[cfg(not(windows))]
        {
            let _ = timeout;
            None
        }
    }

    /// Force-terminates the Helper process if it failed to exit after graceful shutdown.
    /// Returns `true` if `TerminateProcess` succeeded (note: returns `false` with
    /// `ERROR_ACCESS_DENIED` when a Medium-IL UI tries to terminate a High-IL Helper).
    pub fn force_terminate(&self) -> bool {
        #[cfg(windows)]
        {
            self.process_handle.terminate_process(1)
        }
        #[cfg(not(windows))]
        {
            false
        }
    }
}

/// Pluggable launch strategy for starting `diskpulse-helper.exe`.
///
/// Production desktop uses [`RunAsLauncher`] (`ShellExecuteExW("runas")`); automated tests inject
/// [`DirectProcessLauncher`] to run the real Helper binary without UAC prompts.
pub trait HelperLauncher: Send + Sync {
    fn launch(&self, spec: &HelperLaunchSpec) -> Result<LaunchedHelperProcess, IpcError>;
}

/// Production Windows UAC launcher backed by `ShellExecuteExW("runas")` with
/// `SEE_MASK_NOCLOSEPROCESS` so the UI acquires a kernel process handle for PID strong binding.
#[derive(Debug, Default, Clone, Copy)]
pub struct RunAsLauncher;

impl HelperLauncher for RunAsLauncher {
    fn launch(&self, spec: &HelperLaunchSpec) -> Result<LaunchedHelperProcess, IpcError> {
        #[cfg(windows)]
        {
            win_launch::launch_via_runas(spec)
        }
        #[cfg(not(windows))]
        {
            let _ = spec;
            Err(IpcError::new(
                IpcErrorCode::InternalError,
                "RunAsLauncher is only supported on Windows",
            ))
        }
    }
}

/// Non-UAC launcher that spawns `diskpulse-helper.exe` directly at the caller's privilege level
/// (used for automated end-to-end Named Pipe security and lifecycle tests).
#[derive(Debug, Default, Clone, Copy)]
pub struct DirectProcessLauncher;

impl HelperLauncher for DirectProcessLauncher {
    fn launch(&self, spec: &HelperLaunchSpec) -> Result<LaunchedHelperProcess, IpcError> {
        #[cfg(windows)]
        {
            win_launch::launch_direct(spec)
        }
        #[cfg(not(windows))]
        {
            let _ = spec;
            Err(IpcError::new(
                IpcErrorCode::InternalError,
                "DirectProcessLauncher is only supported on Windows",
            ))
        }
    }
}

#[cfg(windows)]
mod win_launch {
    use std::os::windows::io::IntoRawHandle;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    use core_protocol::{IpcError, IpcErrorCode};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        GetLastError, ERROR_CANCELLED, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, HANDLE,
    };
    use windows::Win32::System::Threading::GetProcessId;
    use windows::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS,
        SHELLEXECUTEINFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

    use super::{HelperLaunchSpec, LaunchedHelperProcess};
    use crate::security::{to_wide_null, OwnedHandle};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    fn quote_win32_arg(arg: &str) -> String {
        if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
            arg.to_string()
        } else {
            let escaped = arg.replace('"', "\\\"");
            format!("\"{escaped}\"")
        }
    }

    pub fn launch_via_runas(spec: &HelperLaunchSpec) -> Result<LaunchedHelperProcess, IpcError> {
        if !spec.helper_exe.is_file() {
            return Err(IpcError::new(
                IpcErrorCode::HelperNotFound,
                format!("helper binary not found at '{}'", spec.helper_exe.display()),
            ));
        }

        let verb = to_wide_null("runas");
        let file = to_wide_null(&spec.helper_exe);
        let params_str = spec
            .to_cli_args()
            .into_iter()
            .map(|a| quote_win32_arg(&a))
            .collect::<Vec<_>>()
            .join(" ");
        let params = to_wide_null(&params_str);
        let dir = spec.helper_exe.parent().map(to_wide_null);

        let mut sei = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
            lpVerb: PCWSTR(verb.as_ptr()),
            lpFile: PCWSTR(file.as_ptr()),
            lpParameters: PCWSTR(params.as_ptr()),
            lpDirectory: dir.as_ref().map_or(PCWSTR::null(), |d| PCWSTR(d.as_ptr())),
            nShow: SW_HIDE.0,
            ..Default::default()
        };

        // SAFETY: all wide string buffers outlive `ShellExecuteExW`, and `sei.hProcess` is
        // immediately wrapped in `OwnedHandle` on success.
        if let Err(err) = unsafe { ShellExecuteExW(&mut sei) } {
            let last = unsafe { GetLastError() };
            if last == ERROR_CANCELLED {
                return Err(IpcError::new(
                    IpcErrorCode::ElevationCancelled,
                    "UAC elevation prompt was cancelled by the user",
                ));
            }
            if last == ERROR_FILE_NOT_FOUND || last == ERROR_PATH_NOT_FOUND {
                return Err(IpcError::with_detail(
                    IpcErrorCode::HelperNotFound,
                    format!("helper binary not found at '{}'", spec.helper_exe.display()),
                    err.to_string(),
                ));
            }
            return Err(IpcError::with_detail(
                IpcErrorCode::InternalError,
                "ShellExecuteExW(runas) failed to launch diskpulse-helper.exe",
                format!("win32_error={}: {err}", last.0),
            ));
        }

        // SAFETY: `SEE_MASK_NOCLOSEPROCESS` transfers ownership of `sei.hProcess` to caller.
        let process_handle = unsafe { OwnedHandle::from_raw(sei.hProcess) }.ok_or_else(|| {
            IpcError::new(
                IpcErrorCode::InternalError,
                "ShellExecuteExW succeeded without returning a process handle",
            )
        })?;
        // SAFETY: `process_handle` is a valid process handle.
        let pid = unsafe { GetProcessId(process_handle.raw()) };
        if pid == 0 {
            return Err(IpcError::new(
                IpcErrorCode::InternalError,
                "GetProcessId returned 0 for launched Helper process",
            ));
        }

        Ok(LaunchedHelperProcess {
            pid,
            process_handle,
        })
    }

    pub fn launch_direct(spec: &HelperLaunchSpec) -> Result<LaunchedHelperProcess, IpcError> {
        if !spec.helper_exe.is_file() {
            return Err(IpcError::new(
                IpcErrorCode::HelperNotFound,
                format!("helper binary not found at '{}'", spec.helper_exe.display()),
            ));
        }

        let child = Command::new(&spec.helper_exe)
            .args(spec.to_cli_args())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|err| {
                IpcError::with_detail(
                    IpcErrorCode::InternalError,
                    format!(
                        "failed to spawn helper binary '{}'",
                        spec.helper_exe.display()
                    ),
                    err.to_string(),
                )
            })?;

        let pid = child.id();
        let raw_handle = HANDLE(child.into_raw_handle());
        // SAFETY: `into_raw_handle()` transfers exclusive ownership of the child process handle.
        let process_handle = unsafe { OwnedHandle::from_raw(raw_handle) }.ok_or_else(|| {
            IpcError::new(
                IpcErrorCode::InternalError,
                "spawned Helper process returned invalid handle",
            )
        })?;

        Ok(LaunchedHelperProcess {
            pid,
            process_handle,
        })
    }
}

/// Configuration for [`OnDemandHelperBackend`].
#[derive(Debug, Clone)]
pub struct HelperClientConfig {
    /// Explicit Helper binary path override (primarily for tests or custom packaging).
    pub helper_exe_override: Option<PathBuf>,
    /// Idle auto-exit timeout passed to Helper (`30..=1800` seconds; default `300`).
    pub idle_timeout_secs: u64,
    /// Maximum time to wait for Helper to create its Named Pipe and pass handshake (default `15s`).
    pub startup_timeout: Duration,
}

impl Default for HelperClientConfig {
    fn default() -> Self {
        Self {
            helper_exe_override: None,
            idle_timeout_secs: DEFAULT_HELPER_IDLE_TIMEOUT_SECS,
            startup_timeout: Duration::from_secs(HELPER_STARTUP_TIMEOUT_SECS),
        }
    }
}

/// Resolves the `diskpulse-helper.exe` executable path following Spec 03 §2.1:
/// 1. Explicit `override_path` if supplied
/// 2. `<current_exe_dir>/diskpulse-helper.exe` (portable & installed release layout)
/// 3. Development builds only (`cfg(debug_assertions)`): `DISKPULSE_HELPER_PATH` env var or
///    workspace `target/{debug,release}/diskpulse-helper.exe`.
pub fn resolve_helper_executable(override_path: Option<&PathBuf>) -> Result<PathBuf, IpcError> {
    if let Some(path) = override_path {
        if path.is_file() {
            return Ok(path.clone());
        }
        return Err(IpcError::new(
            IpcErrorCode::HelperNotFound,
            format!("configured helper binary not found: '{}'", path.display()),
        ));
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(HELPER_EXE_NAME);
            if sibling.is_file() {
                return Ok(sibling);
            }
        }

        #[cfg(debug_assertions)]
        {
            if let Ok(env_path) = std::env::var("DISKPULSE_HELPER_PATH") {
                let candidate = PathBuf::from(env_path.trim());
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
            for ancestor in exe.ancestors().skip(1).take(8) {
                for profile in ["debug", "release"] {
                    let candidate = ancestor.join("target").join(profile).join(HELPER_EXE_NAME);
                    if candidate.is_file() {
                        return Ok(candidate);
                    }
                    let direct = ancestor.join(profile).join(HELPER_EXE_NAME);
                    if direct.is_file() {
                        return Ok(direct);
                    }
                }
            }
        }
    }

    Err(IpcError::new(
        IpcErrorCode::HelperNotFound,
        format!("could not locate '{HELPER_EXE_NAME}' next to the desktop executable"),
    ))
}

struct ActiveSession {
    #[cfg(windows)]
    pipe: NamedPipeClient,
    process: Arc<Mutex<LaunchedHelperProcess>>,
    pid: u32,
    pipe_name: String,
    is_elevated: bool,
    connected_at: Instant,
    last_activity: Instant,
    idle_timeout_ms: u64,
    next_request_id: u64,
    user_context: UserContext,
}

#[derive(Default)]
struct BackendInner {
    session: Option<ActiveSession>,
    last_error: Option<String>,
}

/// Non-blocking snapshot of Helper lifecycle state so `status()` and emergency `shutdown()`
/// NEVER deadlock behind a long-running synchronous Named Pipe I/O call (e.g. `ScanVolume` or `DISM`).
///
/// Lock order invariant: `inner` -> `status_snapshot` -> `process` (strictly acyclic).
#[derive(Default, Clone)]
struct StatusSnapshot {
    process: Option<Arc<Mutex<LaunchedHelperProcess>>>,
    pid: Option<u32>,
    is_elevated: bool,
    pipe_name: Option<String>,
    connected_at: Option<Instant>,
    last_activity: Option<Instant>,
    idle_timeout_ms: u64,
    last_error: Option<String>,
}

/// V1 [`PrivilegedBackend`] implementation managing an on-demand `diskpulse-helper.exe` over a
/// cryptographically random, mutually authenticated Named Pipe with idle reuse.
pub struct OnDemandHelperBackend {
    config: HelperClientConfig,
    launcher: Arc<dyn HelperLauncher>,
    inner: Mutex<BackendInner>,
    status_snapshot: Mutex<StatusSnapshot>,
    /// Reference count of in-flight non-dry-run mutating `ExecuteCommandTemplate` calls
    /// (REV-R1-034: `AtomicUsize` instead of `AtomicBool` so concurrent validation errors can never
    /// prematurely clear an active mutating command guard).
    in_flight_mutating_commands: AtomicUsize,
    /// Monotonic generation incremented on explicit `shutdown()` so an interrupted read-only
    /// request observing `PipeBroken` does NOT transparently relaunch the Helper / re-prompt UAC.
    shutdown_generation: AtomicU64,
}

struct InFlightCounterGuard<'a>(&'a AtomicUsize);

impl Drop for InFlightCounterGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Bounded per-operation I/O timeout for established Helper IPC requests (10 minutes covers
/// full-volume MFT scans, DISM component cleanup, and multi-GB VHDX compaction while preventing
/// permanent mutex lockups on hung pipes).
const DEFAULT_ESTABLISHED_IO_TIMEOUT: Duration = Duration::from_secs(600);

impl OnDemandHelperBackend {
    /// Creates a production backend using [`RunAsLauncher`] (Windows UAC `ShellExecuteExW`).
    pub fn new(config: HelperClientConfig) -> Self {
        Self::with_launcher(config, Arc::new(RunAsLauncher))
    }

    /// Creates a backend with an explicit [`HelperLauncher`] (e.g. [`DirectProcessLauncher`] for
    /// non-UAC automated tests).
    pub fn with_launcher(config: HelperClientConfig, launcher: Arc<dyn HelperLauncher>) -> Self {
        let default_idle_ms = clamp_helper_idle_timeout_secs(config.idle_timeout_secs) * 1000;
        Self {
            config,
            launcher,
            inner: Mutex::new(BackendInner::default()),
            status_snapshot: Mutex::new(StatusSnapshot {
                idle_timeout_ms: default_idle_ms,
                ..StatusSnapshot::default()
            }),
            in_flight_mutating_commands: AtomicUsize::new(0),
            shutdown_generation: AtomicU64::new(0),
        }
    }

    fn sync_status_snapshot(&self, guard: &BackendInner) {
        let default_idle_ms = clamp_helper_idle_timeout_secs(self.config.idle_timeout_secs) * 1000;
        if let Ok(mut snap) = self.status_snapshot.lock() {
            match &guard.session {
                Some(session) => {
                    snap.process = Some(Arc::clone(&session.process));
                    snap.pid = Some(session.pid);
                    snap.is_elevated = session.is_elevated;
                    snap.pipe_name = Some(session.pipe_name.clone());
                    snap.connected_at = Some(session.connected_at);
                    snap.last_activity = Some(session.last_activity);
                    snap.idle_timeout_ms = session.idle_timeout_ms;
                    snap.last_error = guard.last_error.clone();
                }
                None => {
                    snap.process = None;
                    snap.pid = None;
                    snap.is_elevated = false;
                    snap.pipe_name = None;
                    snap.connected_at = None;
                    snap.last_activity = None;
                    snap.idle_timeout_ms = default_idle_ms;
                    snap.last_error = guard.last_error.clone();
                }
            }
        }
    }

    /// Queries the Helper's live `GetStatus` over IPC (launches Helper if not connected).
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

    /// Lists local Windows volumes via the Helper (`IpcCommand::ListVolumes`).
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

    /// Sends an arbitrary [`IpcCommand`] (useful for verifying reserved commands and protocol
    /// error handling in integration tests).
    pub fn send_command(
        &self,
        user_ctx: &UserContext,
        command: IpcCommand,
    ) -> Result<(IpcResponse, Option<Vec<u8>>), IpcError> {
        let expect_binary = matches!(command, IpcCommand::ScanVolume(_));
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
                "操作在发送至特权助手前已取消",
            ));
        }

        let mut guard = self.inner.lock().map_err(|_| {
            IpcError::new(
                IpcErrorCode::InternalError,
                "OnDemandHelperBackend state mutex poisoned",
            )
        })?;

        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(IpcError::new(
                IpcErrorCode::OperationCancelled,
                "操作在启动特权助手前已取消",
            ));
        }

        let had_existing_session = guard.session.is_some();
        if !had_existing_session {
            if let Err(err) = self.start_and_connect_locked(&mut guard, user_ctx) {
                self.sync_status_snapshot(&guard);
                return Err(err);
            }
            self.sync_status_snapshot(&guard);
        }

        let shutdown_gen_before = self.shutdown_generation.load(Ordering::Acquire);
        let attempt = send_on_active_session(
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
                // Close our pipe handle so Helper observes EOF/PipeBroken on its next progress
                // frame and triggers cooperative cancellation cleanly; never auto-relaunch.
                guard.session = None;
                guard.last_error = None;
                Err(err)
            }
            Err(err)
                if had_existing_session
                    && err.code == IpcErrorCode::PipeBroken
                    && !cancel.is_some_and(CancelToken::is_cancelled)
                    && is_idempotent_for_pipe_retry(&command)
                    && self.shutdown_generation.load(Ordering::Acquire) == shutdown_gen_before =>
            {
                // Reused Helper likely exited due to idle timeout or external termination; clear
                // stale session and transparently relaunch once (ONLY for read-only/idempotent
                // commands so mutating commands are never executed twice).
                guard.session = None;
                self.sync_status_snapshot(&guard);
                if let Err(start_err) = self.start_and_connect_locked(&mut guard, user_ctx) {
                    self.sync_status_snapshot(&guard);
                    return Err(start_err);
                }
                self.sync_status_snapshot(&guard);
                let retry = send_on_active_session(
                    &mut guard,
                    user_ctx,
                    &command,
                    expect_binary,
                    initial_cancellable,
                    cancel,
                    &mut on_progress,
                );
                if let Err(ref e) = retry {
                    if e.code == IpcErrorCode::OperationCancelled {
                        guard.session = None;
                        guard.last_error = None;
                    } else {
                        guard.last_error = Some(e.to_string());
                        if e.code == IpcErrorCode::PipeBroken {
                            guard.session = None;
                        }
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
        self.sync_status_snapshot(&guard);
        outcome
    }

    fn start_and_connect_locked(
        &self,
        guard: &mut BackendInner,
        user_ctx: &UserContext,
    ) -> Result<(), IpcError> {
        #[cfg(not(windows))]
        {
            let _ = (guard, user_ctx);
            return Err(IpcError::new(
                IpcErrorCode::InternalError,
                "OnDemandHelperBackend is only supported on Windows",
            ));
        }

        #[cfg(windows)]
        {
            let helper_exe = resolve_helper_executable(self.config.helper_exe_override.as_ref())?;
            let client_pid = std::process::id();
            let client_creation_ft = query_current_process_creation_time()?;
            let pipe_name = generate_helper_pipe_name(client_pid)?;
            let idle_timeout_secs = clamp_helper_idle_timeout_secs(self.config.idle_timeout_secs);

            let spec = HelperLaunchSpec {
                helper_exe: helper_exe.clone(),
                pipe_name: pipe_name.clone(),
                client_pid,
                client_creation_ft,
                client_sid: user_ctx.user_sid.clone(),
                idle_timeout_secs,
            };

            let launched = self.launcher.launch(&spec).inspect_err(|err| {
                guard.last_error = Some(err.to_string());
            })?;

            // Poll for the Named Pipe until startup_timeout, checking early exit on `launched`.
            let deadline = Instant::now() + self.config.startup_timeout;
            let mut pipe = loop {
                if let Some(exit_code) = launched.try_exit_code() {
                    let err = IpcError::new(
                        IpcErrorCode::HelperStartTimeout,
                        format!(
                            "Helper process (PID {}) exited prematurely with code {exit_code} before pipe became ready",
                            launched.pid
                        ),
                    );
                    guard.last_error = Some(err.to_string());
                    return Err(err);
                }

                match NamedPipeClient::connect(&pipe_name) {
                    Ok(client) => break client,
                    Err(PipeConnectError::NotReady(_)) => {
                        if Instant::now() >= deadline {
                            launched.force_terminate();
                            let err = IpcError::new(
                                IpcErrorCode::HelperStartTimeout,
                                format!(
                                    "timed out after {}s waiting for Helper Named Pipe '{}'",
                                    self.config.startup_timeout.as_secs(),
                                    pipe_name
                                ),
                            );
                            guard.last_error = Some(err.to_string());
                            return Err(err);
                        }
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Err(PipeConnectError::AccessDenied(detail)) => {
                        launched.force_terminate();
                        let err = IpcError::with_detail(
                            IpcErrorCode::AuthRejected,
                            "access denied opening Helper Named Pipe",
                            detail,
                        );
                        guard.last_error = Some(err.to_string());
                        return Err(err);
                    }
                    Err(PipeConnectError::Other(detail)) => {
                        launched.force_terminate();
                        let err = IpcError::with_detail(
                            IpcErrorCode::PipeBroken,
                            "failed to connect to Helper Named Pipe",
                            detail,
                        );
                        guard.last_error = Some(err.to_string());
                        return Err(err);
                    }
                }
            };

            // Layer 4 client-side strong binding (Spec 03 §3.3):
            // 1. Kernel GetNamedPipeServerProcessId(pipe) == GetProcessId(sei.hProcess)
            let server_pid = match pipe.server_process_id() {
                Ok(pid) => pid,
                Err(err) => {
                    drop(pipe);
                    launched.force_terminate();
                    guard.last_error = Some(err.to_string());
                    return Err(err);
                }
            };
            if server_pid != launched.pid {
                drop(pipe);
                launched.force_terminate();
                let err = IpcError::new(
                    IpcErrorCode::AuthRejected,
                    format!(
                        "Named Pipe server PID mismatch (possible pipe squatting): expected launched PID {}, observed server PID {server_pid}",
                        launched.pid
                    ),
                );
                guard.last_error = Some(err.to_string());
                return Err(err);
            }

            // 2. When same-privilege image path query succeeds, verify executable path matches.
            if let Ok(Some(actual_image)) = try_query_process_image_path(server_pid) {
                if !paths_refer_to_same_exe(&actual_image, &helper_exe) {
                    drop(pipe);
                    launched.force_terminate();
                    let err = IpcError::new(
                        IpcErrorCode::AuthRejected,
                        format!(
                            "Helper executable path mismatch: expected '{}', observed '{}'",
                            helper_exe.display(),
                            actual_image.display()
                        ),
                    );
                    guard.last_error = Some(err.to_string());
                    return Err(err);
                }
            }

            // 3. Initial Ping handshake strictly bounded by remaining `startup_timeout`
            //    (REV-R1-034) so a hung Helper never blocks `self.inner` indefinitely.
            let handshake_timeout = deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(200));
            pipe.set_io_timeout(Some(handshake_timeout));

            let ping_req = IpcRequestEnvelope {
                protocol_version: IPC_PROTOCOL_VERSION,
                request_id: 1,
                user_context: user_ctx.clone(),
                command: IpcCommand::Ping,
            };
            if let Err(err) = write_json_frame(&mut pipe, &ping_req) {
                drop(pipe);
                launched.force_terminate();
                let mapped = map_handshake_timeout_err(err, self.config.startup_timeout);
                guard.last_error = Some(mapped.to_string());
                return Err(mapped);
            }
            let read_handshake_timeout = deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(50));
            pipe.set_io_timeout(Some(read_handshake_timeout));
            let ping_resp: IpcResponseEnvelope = match read_json_frame(&mut pipe) {
                Ok(env) => env,
                Err(err) => {
                    drop(pipe);
                    launched.force_terminate();
                    let mapped = map_handshake_timeout_err(err, self.config.startup_timeout);
                    guard.last_error = Some(mapped.to_string());
                    return Err(mapped);
                }
            };
            pipe.set_io_timeout(Some(DEFAULT_ESTABLISHED_IO_TIMEOUT));
            if ping_resp.protocol_version != IPC_PROTOCOL_VERSION {
                drop(pipe);
                launched.force_terminate();
                let err = IpcError::new(
                    IpcErrorCode::ProtocolVersionMismatch,
                    format!(
                        "Helper responded with protocol_version {}, expected {}",
                        ping_resp.protocol_version, IPC_PROTOCOL_VERSION
                    ),
                );
                guard.last_error = Some(err.to_string());
                return Err(err);
            }
            let pong = match ping_resp.result {
                Ok(IpcResponse::Pong(pong)) => pong,
                Ok(other) => {
                    drop(pipe);
                    launched.force_terminate();
                    let err = IpcError::new(
                        IpcErrorCode::InternalError,
                        format!("unexpected initial handshake response: {other:?}"),
                    );
                    guard.last_error = Some(err.to_string());
                    return Err(err);
                }
                Err(payload) => {
                    drop(pipe);
                    launched.force_terminate();
                    let err = IpcError::from_payload(payload);
                    guard.last_error = Some(err.to_string());
                    return Err(err);
                }
            };
            if pong.helper_pid != server_pid {
                drop(pipe);
                launched.force_terminate();
                let err = IpcError::new(
                    IpcErrorCode::AuthRejected,
                    format!(
                        "Ping helper_pid ({}) does not match kernel server PID ({server_pid})",
                        pong.helper_pid
                    ),
                );
                guard.last_error = Some(err.to_string());
                return Err(err);
            }

            let now = Instant::now();
            let launched_pid = launched.pid;
            guard.session = Some(ActiveSession {
                pipe,
                process: Arc::new(Mutex::new(launched)),
                pid: launched_pid,
                pipe_name,
                is_elevated: pong.is_elevated,
                connected_at: now,
                last_activity: now,
                idle_timeout_ms: pong.idle_timeout_ms,
                next_request_id: 2,
                user_context: user_ctx.clone(),
            });
            guard.last_error = None;
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn send_on_active_session(
    guard: &mut BackendInner,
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
            "OnDemandHelperBackend is only supported on Windows",
        ));
    }

    #[cfg(windows)]
    {
        let session = guard.session.as_mut().ok_or_else(|| {
            IpcError::new(IpcErrorCode::PipeBroken, "no active Helper IPC session")
        })?;

        if session
            .process
            .lock()
            .ok()
            .and_then(|p| p.try_exit_code())
            .is_some()
        {
            return Err(IpcError::new(
                IpcErrorCode::PipeBroken,
                "Helper process has already exited",
            ));
        }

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
                // Any framing/protocol/cancel error during response read leaves the pipe stream
                // position undefined; drop the session so subsequent calls never read desynced bytes.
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
                    "Helper returned protocol_version {}, expected {}",
                    resp_env.protocol_version, IPC_PROTOCOL_VERSION
                ),
            ));
        }
        if resp_env.request_id != req_id {
            guard.session = None;
            return Err(IpcError::new(
                IpcErrorCode::PipeBroken,
                format!(
                    "IPC response request_id mismatch: expected {req_id}, got {}",
                    resp_env.request_id
                ),
            ));
        }

        let response = match resp_env.result {
            Ok(resp) => resp,
            Err(err_payload) => {
                session.last_activity = Instant::now();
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
                "expected binary attachment frame stream, but response set has_binary_attachment=false",
            ));
        } else {
            None
        };

        session.last_activity = Instant::now();
        session.user_context = user_ctx.clone();
        Ok((response, binary))
    }
}

impl PrivilegedBackend for OnDemandHelperBackend {
    fn backend_kind(&self) -> BackendKind {
        BackendKind::OnDemandHelper
    }

    fn status(&self) -> HelperStatus {
        let default_idle_ms = clamp_helper_idle_timeout_secs(self.config.idle_timeout_secs) * 1000;
        match self.inner.try_lock() {
            Ok(mut guard) => {
                // Reconcile dead process handle without triggering UAC or pipe I/O.
                let exited = guard.session.as_ref().is_some_and(|session| {
                    session
                        .process
                        .lock()
                        .ok()
                        .and_then(|p| p.try_exit_code())
                        .is_some()
                });
                if exited {
                    guard.session = None;
                }
                self.sync_status_snapshot(&guard);

                match &guard.session {
                    Some(session) => {
                        let uptime_ms = session.connected_at.elapsed().as_millis() as u64;
                        let elapsed_idle_ms = session.last_activity.elapsed().as_millis() as u64;
                        let remaining_idle_ms =
                            session.idle_timeout_ms.saturating_sub(elapsed_idle_ms);
                        HelperStatus {
                            backend_kind: BackendKind::OnDemandHelper,
                            state: HelperConnectionState::Connected,
                            helper_pid: Some(session.pid),
                            is_elevated: session.is_elevated,
                            pipe_name: Some(session.pipe_name.clone()),
                            uptime_ms: Some(uptime_ms),
                            idle_timeout_ms: session.idle_timeout_ms,
                            remaining_idle_ms: Some(remaining_idle_ms),
                            last_error: guard.last_error.clone(),
                        }
                    }
                    None => {
                        let mut status =
                            HelperStatus::stopped(BackendKind::OnDemandHelper, default_idle_ms);
                        status.last_error = guard.last_error.clone();
                        status
                    }
                }
            }
            Err(TryLockError::WouldBlock) => {
                // An IPC operation (e.g. ScanVolume or DISM) is currently holding `inner`.
                // Serve non-blocking status from `status_snapshot` so UI polling never stalls.
                let Ok(snap) = self.status_snapshot.lock() else {
                    let mut s = HelperStatus::stopped(BackendKind::OnDemandHelper, default_idle_ms);
                    s.state = HelperConnectionState::Unavailable;
                    s.last_error = Some("status snapshot mutex poisoned".to_string());
                    return s;
                };
                let process_alive = snap.process.as_ref().is_some_and(|proc_arc| {
                    proc_arc
                        .lock()
                        .ok()
                        .and_then(|p| p.try_exit_code())
                        .is_none()
                });
                if process_alive {
                    if let (Some(pid), Some(connected_at), Some(last_activity)) =
                        (snap.pid, snap.connected_at, snap.last_activity)
                    {
                        let uptime_ms = connected_at.elapsed().as_millis() as u64;
                        let elapsed_idle_ms = last_activity.elapsed().as_millis() as u64;
                        let remaining_idle_ms =
                            snap.idle_timeout_ms.saturating_sub(elapsed_idle_ms);
                        return HelperStatus {
                            backend_kind: BackendKind::OnDemandHelper,
                            state: HelperConnectionState::Connected,
                            helper_pid: Some(pid),
                            is_elevated: snap.is_elevated,
                            pipe_name: snap.pipe_name.clone(),
                            uptime_ms: Some(uptime_ms),
                            idle_timeout_ms: snap.idle_timeout_ms,
                            remaining_idle_ms: Some(remaining_idle_ms),
                            last_error: snap.last_error.clone(),
                        };
                    }
                }
                let mut status =
                    HelperStatus::stopped(BackendKind::OnDemandHelper, default_idle_ms);
                status.last_error = snap.last_error.clone();
                status
            }
            Err(TryLockError::Poisoned(_)) => {
                let mut s = HelperStatus::stopped(BackendKind::OnDemandHelper, default_idle_ms);
                s.state = HelperConnectionState::Unavailable;
                s.last_error = Some("backend mutex poisoned".to_string());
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
        // REV-R1-034: Validate `user_ctx` BEFORE incrementing the mutating reference counter so
        // invalid concurrent requests cannot perturb the guard state.
        user_ctx.validate()?;
        let _mutating_guard = if !dry_run {
            self.in_flight_mutating_commands
                .fetch_add(1, Ordering::AcqRel);
            Some(InFlightCounterGuard(&self.in_flight_mutating_commands))
        } else {
            None
        };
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
        user_ctx.validate()?;
        let _mutating_guard = if !dry_run {
            self.in_flight_mutating_commands
                .fetch_add(1, Ordering::AcqRel);
            Some(InFlightCounterGuard(&self.in_flight_mutating_commands))
        } else {
            None
        };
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
        user_ctx.validate()?;
        let _mutating_guard = if !dry_run {
            self.in_flight_mutating_commands
                .fetch_add(1, Ordering::AcqRel);
            Some(InFlightCounterGuard(&self.in_flight_mutating_commands))
        } else {
            None
        };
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
        user_ctx.validate()?;
        let _mutating_guard = if !dry_run {
            self.in_flight_mutating_commands
                .fetch_add(1, Ordering::AcqRel);
            Some(InFlightCounterGuard(&self.in_flight_mutating_commands))
        } else {
            None
        };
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
        user_ctx.validate()?;
        let _mutating_guard = if !dry_run {
            self.in_flight_mutating_commands
                .fetch_add(1, Ordering::AcqRel);
            Some(InFlightCounterGuard(&self.in_flight_mutating_commands))
        } else {
            None
        };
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

    fn shutdown(&self) -> Result<(), IpcError> {
        // REV-R1-034: Advance shutdown generation BEFORE waiting/terminating so any in-flight
        // read-only request interrupted by this shutdown never auto-relaunches the Helper.
        self.shutdown_generation.fetch_add(1, Ordering::AcqRel);

        let wait_ms = if self.in_flight_mutating_commands.load(Ordering::Acquire) > 0 {
            500
        } else {
            150
        };
        let deadline = Instant::now() + Duration::from_millis(wait_ms);
        let mut guard = loop {
            match self.inner.try_lock() {
                Ok(g) => break g,
                Err(TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        if self.in_flight_mutating_commands.load(Ordering::Acquire) > 0 {
                            // Never `TerminateProcess` a Helper that may currently have system
                            // services (`wuauserv`/`bits`/`WSearch`) stopped mid-cleanup; let it
                            // finish restoring services and exit cleanly on idle/EOF.
                            return Err(IpcError::new(
                                IpcErrorCode::InvalidRequest,
                                "特权助手正在执行系统维护命令，暂不可强制终止；请待命令完成后再释放权限",
                            ));
                        }
                        let terminated = if let Ok(snap) = self.status_snapshot.lock() {
                            if let Some(proc_arc) = snap.process.clone() {
                                drop(snap);
                                proc_arc
                                    .lock()
                                    .map(|proc_guard| proc_guard.force_terminate())
                                    .unwrap_or(false)
                            } else {
                                false
                            }
                        } else {
                            false
                        };
                        if !terminated {
                            // Under Windows Mandatory Integrity Control (NO_WRITE_UP), Medium-IL UI
                            // cannot `TerminateProcess` a High-IL Helper while a long scan is in
                            // flight; report honestly instead of pretending privileges were released.
                            return Err(IpcError::new(
                                IpcErrorCode::InvalidRequest,
                                "特权助手正在执行扫描或系统操作，受 Windows 完整性级别保护无法强行终止；请待当前操作完成后再释放权限",
                            ));
                        }
                        return Ok(());
                    }
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(TryLockError::Poisoned(_)) => return Ok(()),
            }
        };

        let Some(session) = guard.session.take() else {
            self.sync_status_snapshot(&guard);
            return Ok(());
        };
        guard.last_error = None;
        self.sync_status_snapshot(&guard);
        drop(guard);

        #[cfg(windows)]
        {
            let still_alive = session
                .process
                .lock()
                .ok()
                .and_then(|p| p.try_exit_code())
                .is_none();
            if still_alive {
                let req = IpcRequestEnvelope {
                    protocol_version: IPC_PROTOCOL_VERSION,
                    request_id: session.next_request_id,
                    user_context: session.user_context.clone(),
                    command: IpcCommand::Shutdown {
                        reason: "client_requested".to_string(),
                    },
                };
                // Send `Shutdown` frame on a helper thread so a hung pipe can never block
                // Tauri's `RunEvent::Exit` main thread indefinitely.
                let pipe = session.pipe;
                let (tx, rx) = std::sync::mpsc::channel();
                std::thread::spawn(move || {
                    let mut pipe = pipe;
                    pipe.set_io_timeout(Some(Duration::from_millis(750)));
                    if write_json_frame(&mut pipe, &req).is_ok() {
                        let _ = read_json_frame::<_, IpcResponseEnvelope>(&mut pipe);
                    }
                    drop(pipe);
                    let _ = tx.send(());
                });
                let _ = rx.recv_timeout(Duration::from_millis(800));
            } else {
                drop(session.pipe);
            }
        }

        if let Ok(proc_guard) = session.process.lock() {
            if proc_guard.wait_for_exit(Duration::from_secs(3)).is_none() {
                proc_guard.force_terminate();
                let _ = proc_guard.wait_for_exit(Duration::from_secs(2));
            }
        }

        Ok(())
    }
}

impl Drop for OnDemandHelperBackend {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

/// Returns `true` strictly for read-only / idempotent IPC commands that are safe to transparently
/// retry once if an idle Helper exited and broke the pipe. Mutating commands (e.g.
/// `ExecuteCommandTemplate { dry_run: false, .. }`) MUST NEVER be retried automatically.
fn is_idempotent_for_pipe_retry(cmd: &IpcCommand) -> bool {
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

#[cfg(windows)]
fn map_handshake_timeout_err(err: IpcError, startup_timeout: Duration) -> IpcError {
    let msg_lower = err.to_string().to_ascii_lowercase();
    if msg_lower.contains("timed out") {
        IpcError::with_detail(
            IpcErrorCode::HelperStartTimeout,
            format!(
                "Helper initial Ping handshake timed out after {}s",
                startup_timeout.as_secs()
            ),
            err.to_string(),
        )
    } else {
        err
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rev_r1_034_invalid_user_ctx_does_not_clear_active_mutating_counter() {
        let backend = OnDemandHelperBackend::new(HelperClientConfig::default());
        // Simulate another thread actively executing a mutating command (`count == 1`).
        backend
            .in_flight_mutating_commands
            .store(1, Ordering::Release);

        // A concurrent caller with an invalid `UserContext` fails validation BEFORE incrementing
        // and MUST NOT clear the active counter to 0!
        let bad_ctx = UserContext {
            username: Some("Alice".to_string()),
            user_sid: "not-a-valid-sid".to_string(),
            user_profile: String::new(),
            local_app_data: String::new(),
            user_env_overrides: std::collections::BTreeMap::new(),
        };
        let err = backend
            .execute_command_template(&bad_ctx, "{}", false)
            .unwrap_err();
        assert_eq!(err.code, IpcErrorCode::InvalidRequest);
        assert_eq!(
            backend.in_flight_mutating_commands.load(Ordering::Acquire),
            1,
            "failed validation must never decrement or clear an active mutating command counter"
        );
    }
}
