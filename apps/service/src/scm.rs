//! Windows Service Control Manager (SCM) integration for `DiskPulseService`:
//! - `install_service`: writes protected `%ProgramData%\DiskPulse\service-config.json`, creates or
//!   updates `DiskPulseService`, configures 24h failure restart actions (`5s / 5s / none`), and
//!   starts the service.
//! - `uninstall_service`: sends `SERVICE_CONTROL_STOP` (waiting up to 15s), calls `DeleteService`,
//!   and optionally purges `%ProgramData%\DiskPulse\`.
//! - `query_service_status`: normal-user read-only query of SCM status & configuration.
//! - `run_scm_service_dispatcher`: SCM `StartServiceCtrlDispatcherW` + `SERVICE_CONTROL_STOP` loop.

use std::path::PathBuf;

use core_protocol::{normalize_volume, IpcError, IpcErrorCode, SERVICE_NAME};
use serde::{Deserialize, Serialize};

use crate::config::{
    load_or_default_service_config, purge_service_data_dir, resolve_service_data_dir,
    save_service_config,
};
use crate::security::validate_windows_sid;

/// Options for `DiskPulseSvc.exe install`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInstallOptions {
    pub allowed_sid: String,
    pub ui_exe_path: Option<PathBuf>,
    pub watched_volumes: Vec<String>,
    pub demand_start: bool,
}

/// Observable SCM status returned by `query_service_status` and CLI `status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceRuntimeStatus {
    pub service_name: String,
    pub installed: bool,
    pub running: bool,
    pub pid: Option<u32>,
    pub start_type: Option<String>,
    pub binary_path: Option<String>,
    pub service_account: Option<String>,
    pub state_label: String,
}

impl Default for ServiceRuntimeStatus {
    fn default() -> Self {
        Self {
            service_name: SERVICE_NAME.to_string(),
            installed: false,
            running: false,
            pid: None,
            start_type: None,
            binary_path: None,
            service_account: None,
            state_label: "not_installed".to_string(),
        }
    }
}

/// Formats the SCM `lpBinaryPathName` command line for `DiskPulseSvc.exe`.
pub fn format_scm_binary_command_line(svc_exe_path: &std::path::Path) -> String {
    format!("\"{}\" --service", svc_exe_path.display())
}

/// Resolves the expected `diskpulse.exe` UI path from explicit override or sibling of `svc_exe`.
pub fn resolve_default_ui_exe_beside(svc_exe_path: &std::path::Path) -> PathBuf {
    svc_exe_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("diskpulse.exe")
}

/// Resolves the expected sibling `diskpulse-cli.exe` path strictly inside the same directory as `ui_exe`.
pub fn resolve_default_cli_exe_beside_ui(ui_exe_path: &std::path::Path) -> PathBuf {
    ui_exe_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join(crate::security::CLI_EXE_NAME)
}

/// Installs (or updates), configures failure recovery on, and starts `DiskPulseService`.
pub fn install_service(options: ServiceInstallOptions) -> Result<ServiceRuntimeStatus, IpcError> {
    validate_windows_sid(options.allowed_sid.trim())?;

    let svc_exe = std::env::current_exe().map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InternalError,
            "failed to resolve DiskPulseSvc.exe path",
            err.to_string(),
        )
    })?;
    let ui_exe = options
        .ui_exe_path
        .unwrap_or_else(|| resolve_default_ui_exe_beside(&svc_exe));

    let paths = resolve_service_data_dir();
    let mut cfg = load_or_default_service_config(&paths).unwrap_or_default();
    cfg.add_allowed_sid(&options.allowed_sid)?;
    cfg.ui_exe_path = Some(ui_exe.to_string_lossy().into_owned());
    if !options.watched_volumes.is_empty() {
        let mut vols = Vec::new();
        for v in &options.watched_volumes {
            if let Ok(norm) = normalize_volume(v) {
                if !vols
                    .iter()
                    .any(|existing: &String| existing.eq_ignore_ascii_case(&norm))
                {
                    vols.push(norm);
                }
            }
        }
        if !vols.is_empty() {
            cfg.watched_volumes = vols;
        }
    }
    cfg.demand_start = options.demand_start;
    save_service_config(&paths, &cfg, true)?;

    #[cfg(windows)]
    {
        win_scm::install_and_start_service(&svc_exe, options.demand_start)?;
        query_service_status()
    }
    #[cfg(not(windows))]
    {
        let _ = svc_exe;
        Err(IpcError::new(
            IpcErrorCode::InternalError,
            "Windows Service installation is only supported on Windows",
        ))
    }
}

/// Stops and deletes `DiskPulseService`, optionally purging `%ProgramData%\DiskPulse\`.
pub fn uninstall_service(purge_config: bool) -> Result<(), IpcError> {
    #[cfg(windows)]
    {
        win_scm::stop_and_delete_service()?;
    }
    if purge_config {
        let paths = resolve_service_data_dir();
        purge_service_data_dir(&paths)?;
    }
    Ok(())
}

/// Restarts `DiskPulseService` if it is currently installed and running so updated
/// `service-config.json` authorization rules (`allowed_sids`) take effect immediately.
pub fn restart_service_if_running() -> Result<bool, IpcError> {
    #[cfg(windows)]
    {
        win_scm::restart_if_running()
    }
    #[cfg(not(windows))]
    {
        Ok(false)
    }
}

/// Queries `DiskPulseService` status and config from Windows SCM (callable without admin).
pub fn query_service_status() -> Result<ServiceRuntimeStatus, IpcError> {
    #[cfg(windows)]
    {
        win_scm::query_status_windows()
    }
    #[cfg(not(windows))]
    {
        Ok(ServiceRuntimeStatus::default())
    }
}

/// Runs the Windows SCM `StartServiceCtrlDispatcherW` entrypoint (`DiskPulseSvc.exe --service`).
pub fn run_scm_service_dispatcher() -> Result<(), IpcError> {
    #[cfg(windows)]
    {
        win_scm::dispatch_service_main()
    }
    #[cfg(not(windows))]
    {
        Err(IpcError::new(
            IpcErrorCode::InternalError,
            "SCM service dispatcher is only supported on Windows",
        ))
    }
}

#[cfg(windows)]
mod win_scm {
    use std::ffi::{c_void, OsString};
    use std::os::windows::ffi::OsStringExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicIsize, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use core_protocol::{IpcError, IpcErrorCode, SERVICE_DISPLAY_NAME, SERVICE_NAME};
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        GetLastError, ERROR_INSUFFICIENT_BUFFER, ERROR_SERVICE_ALREADY_RUNNING,
        ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS, HANDLE, NO_ERROR,
    };
    use windows::Win32::System::Services::{
        ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
        CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QueryServiceConfigW,
        QueryServiceStatusEx, RegisterServiceCtrlHandlerExW, SetServiceStatus,
        StartServiceCtrlDispatcherW, StartServiceW, QUERY_SERVICE_CONFIGW, SC_ACTION,
        SC_ACTION_NONE, SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_ALL_ACCESS, SC_MANAGER_CONNECT,
        SC_STATUS_PROCESS_INFO, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS,
        SERVICE_AUTO_START, SERVICE_CONFIG_DESCRIPTION, SERVICE_CONFIG_FAILURE_ACTIONS,
        SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
        SERVICE_DEMAND_START, SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW,
        SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START,
        SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE,
        SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOPPED, SERVICE_STOP_PENDING,
        SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };
    use windows::Win32::System::Threading::{CreateEventW, SetEvent};

    use super::{
        format_scm_binary_command_line, resolve_default_ui_exe_beside, ServiceRuntimeStatus,
    };
    use crate::config::{load_or_default_service_config, resolve_service_data_dir};
    use crate::security::{to_wide_null, ClientImagePolicy, OwnedHandle};
    use crate::server::{run_pipe_server, ServiceServerConfig};

    const DELETE_ACCESS: u32 = 0x0001_0000;
    const FAILURE_RESET_PERIOD_SECS: u32 = 86_400; // 24h
    const FAILURE_RESTART_DELAY_MS: u32 = 5_000;
    const SERVICE_STOP_WAIT_TIMEOUT: Duration = Duration::from_secs(15);

    struct ScHandleGuard(SC_HANDLE);

    impl Drop for ScHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() && !self.0 .0.is_null() {
                unsafe {
                    let _ = CloseServiceHandle(self.0);
                }
            }
        }
    }

    static SCM_STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);
    static SCM_STOP_EVENT: AtomicUsize = AtomicUsize::new(0);

    pub fn install_and_start_service(svc_exe: &Path, demand_start: bool) -> Result<(), IpcError> {
        let scm_raw =
            unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS) }
                .map_err(|err| {
                    IpcError::with_detail(
                    IpcErrorCode::AuthRejected,
                    "OpenSCManagerW failed (administrator elevation required to install service)",
                    err.to_string(),
                )
                })?;
        let scm = ScHandleGuard(scm_raw);

        let svc_name_w = to_wide_null(SERVICE_NAME);
        let display_name_w = to_wide_null(SERVICE_DISPLAY_NAME);
        let cmd_line = format_scm_binary_command_line(svc_exe);
        let cmd_line_w = to_wide_null(&cmd_line);
        let start_type = if demand_start {
            SERVICE_DEMAND_START
        } else {
            SERVICE_AUTO_START
        };

        let (svc, existed) = match unsafe {
            CreateServiceW(
                scm.0,
                PCWSTR(svc_name_w.as_ptr()),
                PCWSTR(display_name_w.as_ptr()),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                start_type,
                SERVICE_ERROR_NORMAL,
                PCWSTR(cmd_line_w.as_ptr()),
                PCWSTR::null(),
                None,
                PCWSTR::null(),
                PCWSTR::null(),
                PCWSTR::null(),
            )
        } {
            Ok(h) => (ScHandleGuard(h), false),
            Err(err) => {
                let win_err = unsafe { GetLastError() };
                if win_err == ERROR_SERVICE_EXISTS {
                    let existing = unsafe {
                        OpenServiceW(scm.0, PCWSTR(svc_name_w.as_ptr()), SERVICE_ALL_ACCESS)
                    }
                    .map_err(|open_err| {
                        IpcError::with_detail(
                            IpcErrorCode::InternalError,
                            "OpenServiceW failed on existing DiskPulseService",
                            open_err.to_string(),
                        )
                    })?;
                    let guard = ScHandleGuard(existing);
                    unsafe {
                        ChangeServiceConfigW(
                            guard.0,
                            SERVICE_WIN32_OWN_PROCESS,
                            start_type,
                            SERVICE_ERROR_NORMAL,
                            PCWSTR(cmd_line_w.as_ptr()),
                            PCWSTR::null(),
                            None,
                            PCWSTR::null(),
                            PCWSTR::null(),
                            PCWSTR::null(),
                            PCWSTR(display_name_w.as_ptr()),
                        )
                    }
                    .map_err(|chg_err| {
                        IpcError::with_detail(
                            IpcErrorCode::InternalError,
                            "ChangeServiceConfigW failed for DiskPulseService",
                            chg_err.to_string(),
                        )
                    })?;
                    (guard, true)
                } else {
                    return Err(IpcError::with_detail(
                        IpcErrorCode::InternalError,
                        "CreateServiceW failed for DiskPulseService",
                        err.to_string(),
                    ));
                }
            }
        };

        // Configure human-readable service description.
        let mut desc_w = to_wide_null(
            "DiskPulse optional background sentinel service for zero-UAC disk scanning and NTFS USN Change Journal monitoring.",
        );
        let desc = SERVICE_DESCRIPTIONW {
            lpDescription: PWSTR(desc_w.as_mut_ptr()),
        };
        unsafe {
            let _ = ChangeServiceConfig2W(
                svc.0,
                SERVICE_CONFIG_DESCRIPTION,
                Some((&desc as *const SERVICE_DESCRIPTIONW).cast()),
            );
        }

        // Configure failure recovery: restart after 5s on 1st/2nd failure, none from 3rd; 24h reset.
        let mut actions = [
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: FAILURE_RESTART_DELAY_MS,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: FAILURE_RESTART_DELAY_MS,
            },
            SC_ACTION {
                Type: SC_ACTION_NONE,
                Delay: 0,
            },
        ];
        let failure_cfg = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: FAILURE_RESET_PERIOD_SECS,
            lpRebootMsg: PWSTR::null(),
            lpCommand: PWSTR::null(),
            cActions: actions.len() as u32,
            lpsaActions: actions.as_mut_ptr(),
        };
        unsafe {
            ChangeServiceConfig2W(
                svc.0,
                SERVICE_CONFIG_FAILURE_ACTIONS,
                Some((&failure_cfg as *const SERVICE_FAILURE_ACTIONSW).cast()),
            )
        }
        .map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InternalError,
                "ChangeServiceConfig2W(SERVICE_CONFIG_FAILURE_ACTIONS) failed",
                err.to_string(),
            )
        })?;

        // If updating an existing running service (e.g. moved portable folder or refreshed
        // allowed_sids / PinnedUiExe), stop it first so StartServiceW picks up the new binary
        // path, SDDL pipe ACL, and service-config.json cleanly.
        if existed {
            let _ = stop_service_if_running(svc.0)?;
        }

        start_service_and_wait(svc.0)?;
        Ok(())
    }

    fn stop_service_if_running(svc: SC_HANDLE) -> Result<bool, IpcError> {
        let status_info = query_service_process_info(svc)?;
        if status_info.dwCurrentState == SERVICE_STOPPED {
            return Ok(false);
        }
        if status_info.dwCurrentState != SERVICE_STOP_PENDING {
            let mut ctrl_status = SERVICE_STATUS::default();
            let _ = unsafe { ControlService(svc, SERVICE_CONTROL_STOP, &mut ctrl_status) };
        }
        let deadline = Instant::now() + SERVICE_STOP_WAIT_TIMEOUT;
        while Instant::now() < deadline {
            if let Ok(info) = query_service_process_info(svc) {
                if info.dwCurrentState == SERVICE_STOPPED {
                    return Ok(true);
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err(IpcError::new(
            IpcErrorCode::InternalError,
            "timed out waiting for DiskPulseService to stop",
        ))
    }

    fn start_service_and_wait(svc: SC_HANDLE) -> Result<(), IpcError> {
        if let Err(err) = unsafe { StartServiceW(svc, None) } {
            let last = unsafe { GetLastError() };
            if last != ERROR_SERVICE_ALREADY_RUNNING {
                return Err(IpcError::with_detail(
                    IpcErrorCode::InternalError,
                    "StartServiceW failed for DiskPulseService",
                    err.to_string(),
                ));
            }
        }
        let deadline = Instant::now() + SERVICE_STOP_WAIT_TIMEOUT;
        while Instant::now() < deadline {
            if let Ok(proc_info) = query_service_process_info(svc) {
                if proc_info.dwCurrentState == SERVICE_RUNNING {
                    return Ok(());
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    }

    pub fn restart_if_running() -> Result<bool, IpcError> {
        let scm_raw = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
            .map_err(|err| {
                IpcError::with_detail(
                    IpcErrorCode::AuthRejected,
                    "OpenSCManagerW failed during service restart",
                    err.to_string(),
                )
            })?;
        let scm = ScHandleGuard(scm_raw);
        let svc_name_w = to_wide_null(SERVICE_NAME);

        let svc = match unsafe {
            OpenServiceW(
                scm.0,
                PCWSTR(svc_name_w.as_ptr()),
                SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS,
            )
        } {
            Ok(h) => ScHandleGuard(h),
            Err(err) => {
                let code = unsafe { GetLastError() };
                if code == ERROR_SERVICE_DOES_NOT_EXIST {
                    return Ok(false);
                }
                return Err(IpcError::with_detail(
                    IpcErrorCode::AuthRejected,
                    "OpenServiceW failed during service restart",
                    err.to_string(),
                ));
            }
        };

        if !stop_service_if_running(svc.0)? {
            return Ok(false);
        }
        start_service_and_wait(svc.0)?;
        Ok(true)
    }

    pub fn stop_and_delete_service() -> Result<(), IpcError> {
        let scm_raw = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
            .map_err(|err| {
                IpcError::with_detail(
                    IpcErrorCode::AuthRejected,
                    "OpenSCManagerW failed during uninstall",
                    err.to_string(),
                )
            })?;
        let scm = ScHandleGuard(scm_raw);
        let svc_name_w = to_wide_null(SERVICE_NAME);

        let svc = match unsafe {
            OpenServiceW(
                scm.0,
                PCWSTR(svc_name_w.as_ptr()),
                SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE_ACCESS,
            )
        } {
            Ok(h) => ScHandleGuard(h),
            Err(err) => {
                let code = unsafe { GetLastError() };
                if code == ERROR_SERVICE_DOES_NOT_EXIST {
                    return Ok(());
                }
                return Err(IpcError::with_detail(
                    IpcErrorCode::AuthRejected,
                    "OpenServiceW failed during uninstall",
                    err.to_string(),
                ));
            }
        };

        let _ = stop_service_if_running(svc.0)?;

        unsafe { DeleteService(svc.0) }.map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InternalError,
                "DeleteService failed for DiskPulseService",
                err.to_string(),
            )
        })?;
        Ok(())
    }

    pub fn query_status_windows() -> Result<ServiceRuntimeStatus, IpcError> {
        let scm_raw = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
            .map_err(|err| {
                IpcError::with_detail(
                    IpcErrorCode::InternalError,
                    "OpenSCManagerW(SC_MANAGER_CONNECT) failed",
                    err.to_string(),
                )
            })?;
        let scm = ScHandleGuard(scm_raw);
        let svc_name_w = to_wide_null(SERVICE_NAME);

        let svc = match unsafe {
            OpenServiceW(
                scm.0,
                PCWSTR(svc_name_w.as_ptr()),
                SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
            )
        } {
            Ok(h) => ScHandleGuard(h),
            Err(err) => {
                let code = unsafe { GetLastError() };
                if code == ERROR_SERVICE_DOES_NOT_EXIST {
                    return Ok(ServiceRuntimeStatus::default());
                }
                return Err(IpcError::with_detail(
                    IpcErrorCode::InternalError,
                    "OpenServiceW failed querying DiskPulseService",
                    err.to_string(),
                ));
            }
        };

        let proc_info = query_service_process_info(svc.0)?;
        let (start_type, binary_path, service_account) = query_service_config_fields(svc.0)?;

        let running = proc_info.dwCurrentState == SERVICE_RUNNING;
        let state_label = match proc_info.dwCurrentState {
            s if s == SERVICE_RUNNING => "running",
            s if s == SERVICE_STOPPED => "stopped",
            s if s == SERVICE_START_PENDING => "start_pending",
            s if s == SERVICE_STOP_PENDING => "stop_pending",
            _ => "other",
        }
        .to_string();

        Ok(ServiceRuntimeStatus {
            service_name: SERVICE_NAME.to_string(),
            installed: true,
            running,
            pid: (proc_info.dwProcessId != 0).then_some(proc_info.dwProcessId),
            start_type: Some(start_type),
            binary_path: Some(binary_path),
            service_account: Some(service_account),
            state_label,
        })
    }

    fn query_service_process_info(svc: SC_HANDLE) -> Result<SERVICE_STATUS_PROCESS, IpcError> {
        let mut proc_info = SERVICE_STATUS_PROCESS::default();
        let mut needed: u32 = 0;
        let mut buf = vec![0u8; std::mem::size_of::<SERVICE_STATUS_PROCESS>()];
        unsafe { QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, Some(&mut buf), &mut needed) }
            .map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InternalError,
                "QueryServiceStatusEx failed",
                err.to_string(),
            )
        })?;
        unsafe {
            std::ptr::copy_nonoverlapping(
                buf.as_ptr(),
                (&mut proc_info as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
            );
        }
        Ok(proc_info)
    }

    fn query_service_config_fields(svc: SC_HANDLE) -> Result<(String, String, String), IpcError> {
        let mut needed: u32 = 0;
        let probe = unsafe { QueryServiceConfigW(svc, None, 0, &mut needed) };
        if let Err(err) = probe {
            if err.code() != ERROR_INSUFFICIENT_BUFFER.to_hresult() || needed == 0 {
                return Err(IpcError::with_detail(
                    IpcErrorCode::InternalError,
                    "QueryServiceConfigW size probe failed",
                    err.to_string(),
                ));
            }
        }
        let mut buf = vec![0u8; needed as usize];
        unsafe {
            QueryServiceConfigW(
                svc,
                Some(buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>()),
                needed,
                &mut needed,
            )
        }
        .map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InternalError,
                "QueryServiceConfigW failed",
                err.to_string(),
            )
        })?;
        let cfg = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>()) };
        let start_type = match cfg.dwStartType {
            s if s == SERVICE_AUTO_START => "auto_start",
            s if s == SERVICE_DEMAND_START => "demand_start",
            _ => "other",
        }
        .to_string();
        let binary_path = pwstr_to_string(cfg.lpBinaryPathName);
        let service_account = pwstr_to_string(cfg.lpServiceStartName);
        Ok((start_type, binary_path, service_account))
    }

    fn pwstr_to_string(ptr: PWSTR) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        unsafe {
            while *ptr.0.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr.0, len);
            OsString::from_wide(slice).to_string_lossy().into_owned()
        }
    }

    pub fn dispatch_service_main() -> Result<(), IpcError> {
        let mut svc_name_w = to_wide_null(SERVICE_NAME);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: PWSTR(svc_name_w.as_mut_ptr()),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW::default(),
        ];
        unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }.map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InternalError,
                "StartServiceCtrlDispatcherW failed (must be started by Windows SCM)",
                err.to_string(),
            )
        })
    }

    unsafe extern "system" fn service_ctrl_handler(
        dwcontrol: u32,
        _dweventtype: u32,
        _lpeventdata: *mut c_void,
        _lpcontext: *mut c_void,
    ) -> u32 {
        match dwcontrol {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                report_service_status(SERVICE_STOP_PENDING, NO_ERROR.0, 5_000);
                let stop_addr = SCM_STOP_EVENT.load(Ordering::Acquire);
                if stop_addr != 0 {
                    let _ = SetEvent(HANDLE(stop_addr as *mut c_void));
                }
                NO_ERROR.0
            }
            SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
            _ => NO_ERROR.0,
        }
    }

    unsafe extern "system" fn service_main(_dwargc: u32, _lpszargv: *mut PWSTR) {
        let svc_name_w = to_wide_null(SERVICE_NAME);
        let status_handle = match RegisterServiceCtrlHandlerExW(
            PCWSTR(svc_name_w.as_ptr()),
            Some(service_ctrl_handler),
            None,
        ) {
            Ok(h) => h,
            Err(_) => return,
        };
        SCM_STATUS_HANDLE.store(status_handle.0 as isize, Ordering::Release);
        report_service_status(SERVICE_START_PENDING, NO_ERROR.0, 10_000);

        let raw_stop = match CreateEventW(None, true, false, PCWSTR::null()) {
            Ok(h) => h,
            Err(_) => {
                report_service_status(SERVICE_STOPPED, 1, 0);
                return;
            }
        };
        let Some(stop_event) = OwnedHandle::from_raw(raw_stop) else {
            report_service_status(SERVICE_STOPPED, 1, 0);
            return;
        };
        SCM_STOP_EVENT.store(stop_event.raw().0 as usize, Ordering::Release);

        let exit_code = match build_scm_server_config() {
            Ok(cfg) => {
                report_service_status(SERVICE_RUNNING, NO_ERROR.0, 0);
                match run_pipe_server(cfg, stop_event.raw()) {
                    Ok(()) => NO_ERROR.0,
                    Err(err) => {
                        eprintln!("[DiskPulseService] fatal server error: {err}");
                        1
                    }
                }
            }
            Err(err) => {
                eprintln!("[DiskPulseService] startup config error: {err}");
                1
            }
        };

        SCM_STOP_EVENT.store(0, Ordering::Release);
        report_service_status(SERVICE_STOPPED, exit_code, 0);
    }

    fn build_scm_server_config() -> Result<ServiceServerConfig, IpcError> {
        let paths = resolve_service_data_dir();
        let cfg = load_or_default_service_config(&paths)?;
        let svc_exe = std::env::current_exe().map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InternalError,
                "failed to resolve current DiskPulseSvc.exe path",
                err.to_string(),
            )
        })?;
        let expected_ui_exe = cfg
            .ui_exe_path
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| resolve_default_ui_exe_beside(&svc_exe));

        ServiceServerConfig::from_persisted(
            paths,
            ClientImagePolicy::pinned_ui_and_sibling_cli(expected_ui_exe),
        )
    }

    fn report_service_status(
        state: SERVICE_STATUS_CURRENT_STATE,
        win32_exit_code: u32,
        wait_hint_ms: u32,
    ) {
        let raw_h = SCM_STATUS_HANDLE.load(Ordering::Acquire);
        if raw_h == 0 {
            return;
        }
        let controls_accepted = if state == SERVICE_START_PENDING {
            0
        } else {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        };
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: controls_accepted,
            dwWin32ExitCode: win32_exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: wait_hint_ms,
        };
        unsafe {
            let _ = SetServiceStatus(SERVICE_STATUS_HANDLE(raw_h as *mut c_void), &status);
        }
    }
}
