use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::ActionError;
use crate::guardrails::{is_metadata_reparse_point, is_reparse_entry_allowed, ReparseOperation};

/// Default maximum number of concrete files registered with Restart Manager when inspecting a directory.
pub const DEFAULT_LOCK_CHECK_MAX_FILES: usize = 4096;
/// Default maximum directory traversal depth when enumerating files for Restart Manager inspection.
pub const DEFAULT_LOCK_CHECK_MAX_DEPTH: usize = 16;
/// Default number of file paths passed per `RmRegisterResources` call.
pub const DEFAULT_LOCK_CHECK_BATCH_SIZE: usize = 256;

/// Normalized application category mapped from Win32 `RM_APP_TYPE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockingAppType {
    Unknown,
    MainWindow,
    OtherWindow,
    Service,
    Explorer,
    Console,
    Critical,
}

/// Process currently holding an open handle to one or more files under the inspected path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockingProcess {
    pub pid: u32,
    /// Process creation timestamp (`FILETIME` 100ns ticks since 1601-01-01 UTC) guarding against PID reuse.
    pub process_start_time_100ns: u64,
    /// Human-readable application name reported by Restart Manager (`RM_PROCESS_INFO.strAppName`).
    pub app_name: String,
    /// Windows service short name if the locking process hosts a service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_short_name: Option<String>,
    pub app_type: LockingAppType,
    pub session_id: u32,
    pub restartable: bool,
    /// Best-effort full Win32 executable path (`QueryFullProcessImageNameW` after start-time match).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_path: Option<String>,
}

/// Configuration options for Restart Manager file/directory lock inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockCheckOptions {
    pub max_files: usize,
    pub max_depth: usize,
    pub batch_size: usize,
    /// Whether to keep the calling process itself in the reported list if it holds a handle.
    pub include_self_process: bool,
    /// Whether to perform best-effort `QueryFullProcessImageNameW` enrichment on detected PIDs.
    pub enrich_executable_paths: bool,
    /// Whether to traverse into the root path itself if it is a verified Junction/reparse directory
    /// (nested reparse points inside the tree are STILL never traversed). Default: `false`.
    #[serde(default)]
    pub follow_root_reparse_point: bool,
}

impl Default for LockCheckOptions {
    fn default() -> Self {
        Self {
            max_files: DEFAULT_LOCK_CHECK_MAX_FILES,
            max_depth: DEFAULT_LOCK_CHECK_MAX_DEPTH,
            batch_size: DEFAULT_LOCK_CHECK_BATCH_SIZE,
            include_self_process: true,
            enrich_executable_paths: true,
            follow_root_reparse_point: false,
        }
    }
}

/// Result of running a Restart Manager occupancy check against a file or directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockCheckReport {
    pub target_path: PathBuf,
    pub scanned_file_count: usize,
    /// `true` if directory traversal reached `max_files` before visiting every file.
    pub truncated: bool,
    pub processes: Vec<LockingProcess>,
    /// Raw Win32 `RM_REBOOT_REASON` bitmask reported by `RmGetList`.
    pub reboot_reasons: u32,
}

impl LockCheckReport {
    /// Returns `true` if one or more processes currently lock the target.
    #[inline]
    pub fn is_locked(&self) -> bool {
        !self.processes.is_empty()
    }

    /// Converts a locked report into [`ActionError::LockedByProcesses`], or returns `Ok(())` if free.
    pub fn ensure_unlocked(&self) -> Result<(), ActionError> {
        if self.processes.is_empty() {
            Ok(())
        } else {
            Err(ActionError::LockedByProcesses {
                path: self.target_path.clone(),
                processes: self.processes.clone(),
            })
        }
    }
}

/// Abstraction over process file-lock inspection (real Windows Restart Manager vs deterministic mocks).
pub trait LockInspector: Send + Sync {
    /// Inspects a file or directory (without crossing reparse points) for active locking processes.
    fn inspect_path(
        &self,
        path: &Path,
        options: &LockCheckOptions,
    ) -> Result<LockCheckReport, ActionError>;

    /// Inspects an explicit list of concrete file paths for active locking processes.
    fn inspect_files(
        &self,
        target_path: &Path,
        files: &[PathBuf],
        options: &LockCheckOptions,
    ) -> Result<LockCheckReport, ActionError>;
}

/// Deterministic mock [`LockInspector`] for unit tests and offline dry-run simulation.
#[derive(Debug, Clone, Default)]
pub struct MockLockInspector {
    processes: Vec<LockingProcess>,
}

impl MockLockInspector {
    /// Creates a mock inspector that always reports zero locking processes.
    pub fn unlocked() -> Self {
        Self {
            processes: Vec::new(),
        }
    }

    /// Creates a mock inspector that always reports the supplied locking `processes`.
    pub fn locked_with(processes: Vec<LockingProcess>) -> Self {
        Self { processes }
    }
}

impl LockInspector for MockLockInspector {
    fn inspect_path(
        &self,
        path: &Path,
        options: &LockCheckOptions,
    ) -> Result<LockCheckReport, ActionError> {
        let (files, truncated) = collect_files_for_lock_check(path, options)?;
        let mut report = self.inspect_files(path, &files, options)?;
        report.truncated = truncated;
        Ok(report)
    }

    fn inspect_files(
        &self,
        target_path: &Path,
        files: &[PathBuf],
        options: &LockCheckOptions,
    ) -> Result<LockCheckReport, ActionError> {
        let self_pid = std::process::id();
        let processes = self
            .processes
            .iter()
            .filter(|p| options.include_self_process || p.pid != self_pid)
            .cloned()
            .collect();

        Ok(LockCheckReport {
            target_path: target_path.to_path_buf(),
            scanned_file_count: files.len(),
            truncated: false,
            processes,
            reboot_reasons: 0,
        })
    }
}

/// Enumerates concrete files under `path` for Restart Manager registration without traversing
/// reparse points (Junctions / symbolic links).
pub fn collect_files_for_lock_check(
    path: &Path,
    options: &LockCheckOptions,
) -> Result<(Vec<PathBuf>, bool), ActionError> {
    let root_meta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            ActionError::PathNotFound {
                path: path.to_path_buf(),
            }
        } else {
            ActionError::Io(err)
        }
    })?;

    if is_metadata_reparse_point(&root_meta) {
        if is_reparse_entry_allowed(path, &root_meta, ReparseOperation::RestartManagerRegister) {
            return Ok((vec![path.to_path_buf()], false));
        }
        if !options.follow_root_reparse_point {
            return Ok((Vec::new(), false));
        }
        // Explicitly allowed root Junction traversal (e.g. `JunctionManager::restore` checking
        // handles opened via `<source>`). Nested reparse points inside are still skipped below.
        let target_meta = fs::metadata(path).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                ActionError::PathNotFound {
                    path: path.to_path_buf(),
                }
            } else {
                ActionError::Io(err)
            }
        })?;
        if !target_meta.is_dir() {
            return Ok((Vec::new(), false));
        }
    } else if root_meta.is_file() {
        return Ok((vec![path.to_path_buf()], false));
    } else if !root_meta.is_dir() {
        return Ok((Vec::new(), false));
    }

    let max_files = options.max_files.max(1);
    let mut files = Vec::new();
    let mut truncated = false;
    let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::new();
    queue.push_back((path.to_path_buf(), 0));

    while let Some((dir, depth)) = queue.pop_front() {
        let read_dir = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(err) if depth == 0 => return Err(ActionError::Io(err)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => continue,
            Err(err) => return Err(ActionError::Io(err)),
        };

        for entry_res in read_dir {
            let entry = match entry_res {
                Ok(e) => e,
                Err(_) => continue,
            };
            let entry_path = entry.path();
            let meta = match fs::symlink_metadata(&entry_path) {
                Ok(m) => m,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => continue,
                Err(err) => return Err(ActionError::Io(err)),
            };

            // Never traverse symbolic links, Junctions, WIM-backed, or cloud reparse points;
            // allow `WOF_PROVIDER_FILE` compressed leaf files (E4.4a).
            if !is_reparse_entry_allowed(
                &entry_path,
                &meta,
                ReparseOperation::RestartManagerRegister,
            ) {
                continue;
            }

            if meta.is_file() {
                if files.len() >= max_files {
                    truncated = true;
                    return Ok((files, truncated));
                }
                files.push(entry_path);
            } else if meta.is_dir() {
                if depth < options.max_depth {
                    queue.push_back((entry_path, depth + 1));
                } else {
                    truncated = true;
                }
            }
        }
    }

    Ok((files, truncated))
}

/// Real Windows Restart Manager (`rstrtmgr.dll`) lock inspector.
///
/// Uses `RmStartSession` -> `RmRegisterResources` -> `RmGetList` -> `RmEndSession` (RAII-guarded)
/// to identify processes holding open handles to a file or files inside a directory.
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsRestartManager;

impl WindowsRestartManager {
    pub const fn new() -> Self {
        Self
    }
}

impl LockInspector for WindowsRestartManager {
    fn inspect_path(
        &self,
        path: &Path,
        options: &LockCheckOptions,
    ) -> Result<LockCheckReport, ActionError> {
        let (files, truncated) = collect_files_for_lock_check(path, options)?;
        let mut report = self.inspect_files(path, &files, options)?;
        report.truncated = truncated;
        Ok(report)
    }

    fn inspect_files(
        &self,
        target_path: &Path,
        files: &[PathBuf],
        options: &LockCheckOptions,
    ) -> Result<LockCheckReport, ActionError> {
        #[cfg(windows)]
        {
            win_imp::inspect_files_windows(target_path, files, options)
        }
        #[cfg(not(windows))]
        {
            let _ = options;
            Ok(LockCheckReport {
                target_path: target_path.to_path_buf(),
                scanned_file_count: files.len(),
                truncated: false,
                processes: Vec::new(),
                reboot_reasons: 0,
            })
        }
    }
}

#[cfg(windows)]
mod win_imp {
    use std::collections::BTreeMap;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_MORE_DATA, ERROR_SUCCESS, FILETIME, HANDLE, WIN32_ERROR,
    };
    use windows::Win32::System::RestartManager::{
        RmConsole, RmCritical, RmEndSession, RmExplorer, RmGetList, RmMainWindow, RmOtherWindow,
        RmRegisterResources, RmService, RmStartSession, RmUnknownApp, CCH_RM_SESSION_KEY,
        RM_APP_TYPE, RM_PROCESS_INFO,
    };
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    use super::{LockCheckOptions, LockCheckReport, LockingAppType, LockingProcess};
    use crate::error::ActionError;

    const MAX_RM_GET_LIST_RETRIES: usize = 6;

    struct RmSessionGuard {
        handle: u32,
    }

    impl RmSessionGuard {
        fn start() -> Result<Self, ActionError> {
            let mut handle: u32 = 0;
            let mut session_key = [0u16; (CCH_RM_SESSION_KEY as usize) + 1];
            // SAFETY: `handle` is valid writable storage and `session_key` is a zero-initialized
            // buffer of length `CCH_RM_SESSION_KEY + 1` as required by `RmStartSession`.
            let code =
                unsafe { RmStartSession(&mut handle, Some(0), PWSTR(session_key.as_mut_ptr())) };
            if code != ERROR_SUCCESS {
                return Err(rm_error("RmStartSession", code));
            }
            Ok(Self { handle })
        }
    }

    impl Drop for RmSessionGuard {
        fn drop(&mut self) {
            // SAFETY: `self.handle` was successfully created by `RmStartSession` and is closed once.
            let _ = unsafe { RmEndSession(self.handle) };
        }
    }

    struct ProcessHandleGuard(HANDLE);

    impl Drop for ProcessHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: owned process handle obtained from `OpenProcess`.
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
    }

    pub(super) fn inspect_files_windows(
        target_path: &Path,
        files: &[PathBuf],
        options: &LockCheckOptions,
    ) -> Result<LockCheckReport, ActionError> {
        if files.is_empty() {
            return Ok(LockCheckReport {
                target_path: target_path.to_path_buf(),
                scanned_file_count: 0,
                truncated: false,
                processes: Vec::new(),
                reboot_reasons: 0,
            });
        }

        let session = RmSessionGuard::start()?;
        let batch_size = options.batch_size.max(1);

        for chunk in files.chunks(batch_size) {
            let wide_storage: Vec<Vec<u16>> = chunk.iter().map(|p| to_rm_wide_path(p)).collect();
            let ptrs: Vec<PCWSTR> = wide_storage
                .iter()
                .map(|buf| PCWSTR(buf.as_ptr()))
                .collect();

            // SAFETY: every `PCWSTR` points into `wide_storage`, which remains alive for the
            // duration of `RmRegisterResources`.
            let code = unsafe { RmRegisterResources(session.handle, Some(&ptrs), None, None) };
            if code != ERROR_SUCCESS {
                return Err(rm_error("RmRegisterResources", code));
            }
        }

        let (raw_infos, reboot_reasons) = query_rm_list(session.handle)?;
        let self_pid = std::process::id();

        let mut dedup: BTreeMap<(u32, u64), LockingProcess> = BTreeMap::new();
        for info in raw_infos {
            let pid = info.Process.dwProcessId;
            if !options.include_self_process && pid == self_pid {
                continue;
            }
            let start_time = filetime_to_u64(info.Process.ProcessStartTime);
            let app_name = utf16_array_to_string(&info.strAppName);
            let service_raw = utf16_array_to_string(&info.strServiceShortName);
            let service_short_name = (!service_raw.is_empty()).then_some(service_raw);
            let executable_path = if options.enrich_executable_paths {
                query_process_image_path(pid, start_time)
            } else {
                None
            };

            let display_name = if !app_name.is_empty() {
                app_name
            } else if let Some(ref svc) = service_short_name {
                svc.clone()
            } else if let Some(ref exe) = executable_path {
                Path::new(exe)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("unknown")
                    .to_string()
            } else {
                format!("PID {pid}")
            };

            dedup.entry((pid, start_time)).or_insert(LockingProcess {
                pid,
                process_start_time_100ns: start_time,
                app_name: display_name,
                service_short_name,
                app_type: map_app_type(info.ApplicationType),
                session_id: info.TSSessionId,
                restartable: info.bRestartable.as_bool(),
                executable_path,
            });
        }

        let processes: Vec<LockingProcess> = dedup.into_values().collect();
        Ok(LockCheckReport {
            target_path: target_path.to_path_buf(),
            scanned_file_count: files.len(),
            truncated: false,
            processes,
            reboot_reasons,
        })
    }

    fn query_rm_list(session_handle: u32) -> Result<(Vec<RM_PROCESS_INFO>, u32), ActionError> {
        let mut needed: u32 = 0;
        let mut count: u32 = 0;
        let mut reboot_reasons: u32 = 0;

        // Initial sizing query with `None` buffer.
        // SAFETY: passing `count = 0` and `None` queries the required buffer size.
        let mut code = unsafe {
            RmGetList(
                session_handle,
                &mut needed,
                &mut count,
                None,
                &mut reboot_reasons,
            )
        };

        if code == ERROR_SUCCESS {
            return Ok((Vec::new(), reboot_reasons));
        }

        if code != ERROR_MORE_DATA {
            return Err(rm_error("RmGetList", code));
        }

        for _ in 0..MAX_RM_GET_LIST_RETRIES {
            let alloc_len = (needed as usize).max(1);
            let mut buffer = vec![RM_PROCESS_INFO::default(); alloc_len];
            count = alloc_len as u32;
            needed = 0;
            reboot_reasons = 0;

            // SAFETY: `buffer` has `count` initialized elements of `RM_PROCESS_INFO`.
            code = unsafe {
                RmGetList(
                    session_handle,
                    &mut needed,
                    &mut count,
                    Some(buffer.as_mut_ptr()),
                    &mut reboot_reasons,
                )
            };

            if code == ERROR_SUCCESS {
                buffer.truncate(count as usize);
                return Ok((buffer, reboot_reasons));
            }
            if code != ERROR_MORE_DATA {
                return Err(rm_error("RmGetList", code));
            }
        }

        Err(rm_error("RmGetList", ERROR_MORE_DATA))
    }

    fn query_process_image_path(pid: u32, expected_start_time: u64) -> Option<String> {
        // SAFETY: read-only limited process query handle closed by `ProcessHandleGuard`.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
        let guard = ProcessHandleGuard(handle);

        // Guard against PID reuse between `RmGetList` and `OpenProcess`.
        if expected_start_time != 0 {
            let mut creation = FILETIME::default();
            let mut exit = FILETIME::default();
            let mut kernel = FILETIME::default();
            let mut user = FILETIME::default();
            // SAFETY: valid process handle and writable `FILETIME` outputs.
            if unsafe { GetProcessTimes(guard.0, &mut creation, &mut exit, &mut kernel, &mut user) }
                .is_ok()
                && filetime_to_u64(creation) != expected_start_time
            {
                return None;
            }
        }

        for cap in [512usize, 4096usize] {
            let mut buf = vec![0u16; cap];
            let mut len = buf.len() as u32;
            // SAFETY: `buf` has capacity `len` UTF-16 code units.
            match unsafe {
                QueryFullProcessImageNameW(
                    guard.0,
                    PROCESS_NAME_WIN32,
                    PWSTR(buf.as_mut_ptr()),
                    &mut len,
                )
            } {
                Ok(()) => {
                    buf.truncate(len as usize);
                    return Some(String::from_utf16_lossy(&buf));
                }
                Err(err)
                    if err.code()
                        == windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER.to_hresult() =>
                {
                    continue;
                }
                Err(_) => return None,
            }
        }
        None
    }

    /// Converts a path to NUL-terminated UTF-16 for `RmRegisterResources`.
    ///
    /// Strips redundant `\\?\` prefix for standard-length (`< 248` char) drive paths because
    /// Windows Restart Manager can fail to match `\\?\C:\...` against kernel handle paths.
    fn to_rm_wide_path(path: &Path) -> Vec<u16> {
        if let Some(s) = path.to_str() {
            if let Some(stripped) = s.strip_prefix(r"\\?\") {
                if !stripped.starts_with("UNC\\") && stripped.len() < 248 {
                    return OsStr::new(stripped)
                        .encode_wide()
                        .chain(std::iter::once(0))
                        .collect();
                }
            }
        }
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    #[inline]
    fn filetime_to_u64(ft: FILETIME) -> u64 {
        ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
    }

    fn utf16_array_to_string(slice: &[u16]) -> String {
        let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        String::from_utf16_lossy(&slice[..len]).trim().to_string()
    }

    fn map_app_type(raw: RM_APP_TYPE) -> LockingAppType {
        match raw {
            x if x == RmMainWindow => LockingAppType::MainWindow,
            x if x == RmOtherWindow => LockingAppType::OtherWindow,
            x if x == RmService => LockingAppType::Service,
            x if x == RmExplorer => LockingAppType::Explorer,
            x if x == RmConsole => LockingAppType::Console,
            x if x == RmCritical => LockingAppType::Critical,
            x if x == RmUnknownApp => LockingAppType::Unknown,
            _ => LockingAppType::Unknown,
        }
    }

    fn rm_error(operation: &'static str, code: WIN32_ERROR) -> ActionError {
        let io_err = std::io::Error::from_raw_os_error(code.0 as i32);
        ActionError::RestartManagerFailed {
            operation,
            win32_code: code.0,
            message: io_err.to_string(),
        }
    }
}

// ===========================================================================
// E2.5 Graceful WM_CLOSE guard & helper for non-system user-mode processes
// ===========================================================================

/// Default wait timeout after posting `WM_CLOSE` to a non-system user-mode window (Spec 05 §6.2).
pub const DEFAULT_GRACEFUL_CLOSE_TIMEOUT_MS: u64 = 3_000;
/// Minimum clamped wait timeout after posting `WM_CLOSE`.
pub const MIN_GRACEFUL_CLOSE_TIMEOUT_MS: u64 = 500;
/// Maximum clamped wait timeout after posting `WM_CLOSE`.
pub const MAX_GRACEFUL_CLOSE_TIMEOUT_MS: u64 = 8_000;
/// Maximum number of unique locking processes accepted in a single batch graceful close (Spec 06 §2.5).
pub const MAX_GRACEFUL_CLOSE_BATCH_TARGETS: usize = 16;

/// Hardcoded lowercase denylist of Windows core/system/security process names (Spec 05 §6.1 #4).
///
/// Any process whose executable filename or Restart Manager application name matches this list is
/// unconditionally blocked from graceful close regardless of session or window visibility.
pub const PROTECTED_SYSTEM_PROCESS_NAMES: &[&str] = &[
    "system",
    "idle",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "winlogon.exe",
    "svchost.exe",
    "dwm.exe",
    "explorer.exe",
    "sihost.exe",
    "taskhostw.exe",
    "fontdrvhost.exe",
    "ctfmon.exe",
    "audiodg.exe",
    "spoolsv.exe",
    "searchindexer.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "securityhealthservice.exe",
    "tiworker.exe",
    "trustedinstaller.exe",
    "msiexec.exe",
    "vmmem",
    "vmmem.exe",
    "vmmemwsl",
    "vmmemwsl.exe",
    "conhost.exe",
    "runtimebroker.exe",
];

/// Clamps the caller-supplied `wait_timeout_ms` to `500..=8000` ms (default `3000` ms).
#[inline]
pub fn clamp_graceful_close_timeout_ms(wait_timeout_ms: Option<u64>) -> u64 {
    wait_timeout_ms
        .unwrap_or(DEFAULT_GRACEFUL_CLOSE_TIMEOUT_MS)
        .clamp(MIN_GRACEFUL_CLOSE_TIMEOUT_MS, MAX_GRACEFUL_CLOSE_TIMEOUT_MS)
}

/// Runtime caller context injected into [`ProcessCloseGuard`] so every decision checks against the
/// real normal-privilege UI PID, active session, user SID, optional Helper PID, and `%WINDIR%`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessCloseContext {
    pub current_pid: u32,
    pub current_session_id: u32,
    pub current_user_sid: String,
    pub helper_pid: Option<u32>,
    pub windir: String,
}

impl ProcessCloseContext {
    /// Captures the live normal-privilege UI process context (PID, Terminal Services session ID,
    /// `%WINDIR%`) paired with explicit `current_user_sid` and optional `helper_pid`.
    pub fn for_current_process(
        current_user_sid: impl Into<String>,
        helper_pid: Option<u32>,
    ) -> Self {
        let current_pid = std::process::id();
        let current_session_id = query_process_session_id(current_pid).unwrap_or(0);
        let windir = std::env::var("WINDIR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| r"C:\Windows".to_string());

        Self {
            current_pid,
            current_session_id,
            current_user_sid: current_user_sid.into(),
            helper_pid,
            windir,
        }
    }
}

/// Live OS security/identity snapshot of a target process inspected via limited process/token query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessTokenSnapshot {
    pub session_id: u32,
    pub user_sid: String,
    pub is_elevated: bool,
    pub creation_time_100ns: u64,
    pub executable_path: Option<String>,
}

/// Authoritative engine-level decision produced by [`ProcessCloseGuard`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessCloseDecision {
    Allowed,
    Blocked { reason: String },
}

impl ProcessCloseDecision {
    #[inline]
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed)
    }

    #[inline]
    pub fn block_reason(&self) -> Option<&str> {
        match self {
            Self::Allowed => None,
            Self::Blocked { reason } => Some(reason.as_str()),
        }
    }
}

/// Outcome returned by [`graceful_close_process`] (maps 1:1 to Spec 05 §6.2 DTO strings).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GracefulCloseOutcome {
    Exited,
    StillRunning,
    NoClosableWindow,
    Blocked,
}

impl GracefulCloseOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exited => "exited",
            Self::StillRunning => "still_running",
            Self::NoClosableWindow => "no_closable_window",
            Self::Blocked => "blocked",
        }
    }
}

/// Structured result returned by [`graceful_close_process`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GracefulCloseExecution {
    pub outcome: GracefulCloseOutcome,
    pub pid: u32,
    pub app_name: String,
    pub windows_notified: usize,
    pub message: String,
}

/// Engine-level safety guard enforcing all 7 hard redlines of Spec 05 §6.1 before any `WM_CLOSE`
/// message is ever posted to a locking process.
///
/// This guard NEVER authorizes `TerminateProcess`, `taskkill /F`, `RmShutdown`, or elevated
/// cross-privilege closing.
pub struct ProcessCloseGuard;

impl ProcessCloseGuard {
    /// Returns `true` if `candidate` matches the hardcoded protected Windows core process denylist.
    pub fn is_protected_process_name(candidate: &str) -> bool {
        let trimmed = candidate.trim();
        if trimmed.is_empty() {
            return false;
        }
        let lower = trimmed.to_ascii_lowercase();
        let file_name = lower
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(lower.as_str())
            .trim();
        if file_name.is_empty() {
            return false;
        }
        let with_exe = if file_name.ends_with(".exe") {
            None
        } else {
            Some(format!("{file_name}.exe"))
        };
        PROTECTED_SYSTEM_PROCESS_NAMES
            .iter()
            .any(|&blocked| blocked == file_name || with_exe.as_deref() == Some(blocked))
    }

    /// Returns `true` if `executable_path` resides in `%WINDIR%\System32`, `%WINDIR%\SysWOW64`,
    /// `%WINDIR%\SystemApps`, or equals `%WINDIR%\explorer.exe` (Spec 05 §6.1 #5).
    pub fn is_protected_system_image_path(executable_path: &str, windir: &str) -> bool {
        let norm_exe = normalize_windows_image_path(executable_path);
        let norm_win = normalize_windows_image_path(windir);
        if norm_exe.is_empty() || norm_win.is_empty() {
            return false;
        }
        let protected_dirs = [
            format!("{norm_win}\\system32"),
            format!("{norm_win}\\syswow64"),
            format!("{norm_win}\\systemapps"),
        ];
        for dir in &protected_dirs {
            if norm_exe == *dir
                || (norm_exe.starts_with(dir.as_str())
                    && norm_exe.as_bytes().get(dir.len()) == Some(&b'\\'))
            {
                return true;
            }
        }
        let explorer_exe = format!("{norm_win}\\explorer.exe");
        norm_exe == explorer_exe
    }

    /// Evaluates static metadata redlines (#3, #4, #5, and PID/Helper/Session checks of #6)
    /// without touching live OS handles.
    pub fn evaluate_static(
        process: &LockingProcess,
        ctx: &ProcessCloseContext,
    ) -> ProcessCloseDecision {
        // Redline #6a: Kernel / System reserved PIDs, self PID, or active Helper PID.
        if process.pid <= 4 {
            return ProcessCloseDecision::Blocked {
                reason: "Windows 内核/系统保留进程受保护，不可由工具关闭".to_string(),
            };
        }
        if process.pid == ctx.current_pid {
            return ProcessCloseDecision::Blocked {
                reason: "DiskPulse 自身进程不可关闭".to_string(),
            };
        }
        if ctx.helper_pid == Some(process.pid) {
            return ProcessCloseDecision::Blocked {
                reason: "DiskPulse 提权助手进程受保护，不可关闭".to_string(),
            };
        }

        // Redline #3: High-risk Restart Manager app types & hosted services.
        if process.service_short_name.is_some() || process.app_type == LockingAppType::Service {
            return ProcessCloseDecision::Blocked {
                reason: "系统服务进程不可由工具关闭".to_string(),
            };
        }
        if process.app_type == LockingAppType::Critical {
            return ProcessCloseDecision::Blocked {
                reason: "Windows 关键系统进程受保护，不可由工具关闭".to_string(),
            };
        }
        if process.app_type == LockingAppType::Explorer {
            return ProcessCloseDecision::Blocked {
                reason: "Windows 资源管理器受保护，请手动关闭已打开的文件夹窗口".to_string(),
            };
        }

        // Redline #4: Hardcoded system core process name denylist.
        if Self::is_protected_process_name(&process.app_name) {
            return ProcessCloseDecision::Blocked {
                reason: "Windows 核心系统进程受保护，不可由工具关闭".to_string(),
            };
        }
        if let Some(ref exe) = process.executable_path {
            if Self::is_protected_process_name(exe) {
                return ProcessCloseDecision::Blocked {
                    reason: "Windows 核心系统进程受保护，不可由工具关闭".to_string(),
                };
            }
            // Redline #5: Hardcoded system directory image path denylist.
            if Self::is_protected_system_image_path(exe, &ctx.windir) {
                return ProcessCloseDecision::Blocked {
                    reason: "Windows 系统目录程序受保护，不可由工具关闭".to_string(),
                };
            }
        }

        // Redline #6b: Session isolation check against RM session ID (Session 0 or other users).
        if process.session_id != ctx.current_session_id {
            return ProcessCloseDecision::Blocked {
                reason: "跨用户会话进程不可由工具关闭".to_string(),
            };
        }

        ProcessCloseDecision::Allowed
    }

    /// Evaluates ALL 7 redlines combining static RM metadata with a live (or mocked) process
    /// security/token snapshot and optional expected creation timestamp for PID reuse defense.
    pub fn evaluate_with_snapshot(
        process: &LockingProcess,
        snapshot: Option<&ProcessTokenSnapshot>,
        expected_start_time_100ns: Option<u64>,
        ctx: &ProcessCloseContext,
    ) -> ProcessCloseDecision {
        let static_decision = Self::evaluate_static(process, ctx);
        if !static_decision.is_allowed() {
            return static_decision;
        }

        // Fail-closed: if we cannot open the process or inspect its token (e.g. ERROR_ACCESS_DENIED
        // against a High-IL / SYSTEM / PPL process), refuse to authorize close.
        let Some(snap) = snapshot else {
            return ProcessCloseDecision::Blocked {
                reason: "无法核验进程权限令牌（可能为高权限或受保护进程），不可由工具关闭"
                    .to_string(),
            };
        };

        // Re-check image path obtained directly from the live handle (guards against RM omitting exe path).
        if let Some(ref exe) = snap.executable_path {
            if Self::is_protected_process_name(exe) {
                return ProcessCloseDecision::Blocked {
                    reason: "Windows 核心系统进程受保护，不可由工具关闭".to_string(),
                };
            }
            if Self::is_protected_system_image_path(exe, &ctx.windir) {
                return ProcessCloseDecision::Blocked {
                    reason: "Windows 系统目录程序受保护，不可由工具关闭".to_string(),
                };
            }
        }

        // Redline #6b: Live session ID must match current UI session.
        if snap.session_id != ctx.current_session_id {
            return ProcessCloseDecision::Blocked {
                reason: "跨用户会话进程不可由工具关闭".to_string(),
            };
        }

        // Redline #6c: Token user SID must match current interactive user SID.
        if ctx.current_user_sid.trim().is_empty()
            || !snap
                .user_sid
                .trim()
                .eq_ignore_ascii_case(ctx.current_user_sid.trim())
        {
            return ProcessCloseDecision::Blocked {
                reason: "非当前用户进程受保护，不可由工具关闭".to_string(),
            };
        }

        // Redline #6d: Elevated (High-IL / UAC admin) processes must NEVER be closed from normal UI.
        if snap.is_elevated {
            return ProcessCloseDecision::Blocked {
                reason: "管理员高权限进程不可由普通权限界面关闭，请手动退出".to_string(),
            };
        }

        // Redline #7: Strong PID reuse check via FILETIME 100ns creation timestamp.
        if let Some(expected_ft) = expected_start_time_100ns {
            if expected_ft == 0 || snap.creation_time_100ns != expected_ft {
                return ProcessCloseDecision::Blocked {
                    reason: "目标进程已退出或 PID 已被新进程复用，已中止关闭请求".to_string(),
                };
            }
        }

        ProcessCloseDecision::Allowed
    }

    /// Live evaluation used during Step 2 Dry-run enrichment (`can_graceful_close` / `close_block_reason`).
    pub fn evaluate_live(
        process: &LockingProcess,
        ctx: &ProcessCloseContext,
    ) -> ProcessCloseDecision {
        let static_decision = Self::evaluate_static(process, ctx);
        if !static_decision.is_allowed() {
            return static_decision;
        }
        let snap = query_live_process_token_snapshot(process.pid);
        let expected_ft =
            (process.process_start_time_100ns != 0).then_some(process.process_start_time_100ns);
        Self::evaluate_with_snapshot(process, snap.as_ref(), expected_ft, ctx)
    }
}

/// Sends a gentle `WM_CLOSE` to visible top-level windows belonging to a non-system user-mode
/// process after re-running every [`ProcessCloseGuard`] invariant and verifying exact PID start
/// time to prevent PID reuse (Spec 05 §6.1 & §6.2).
///
/// Strictly NEVER calls `TerminateProcess`, `taskkill /F`, or `RmShutdown`.
pub fn graceful_close_process(
    process: &LockingProcess,
    expected_start_time_100ns: u64,
    ctx: &ProcessCloseContext,
    wait_timeout_ms: Option<u64>,
) -> GracefulCloseExecution {
    let clamped_timeout_ms = clamp_graceful_close_timeout_ms(wait_timeout_ms);
    if expected_start_time_100ns == 0 {
        return GracefulCloseExecution {
            outcome: GracefulCloseOutcome::Blocked,
            pid: process.pid,
            app_name: process.app_name.clone(),
            windows_notified: 0,
            message: "缺少有效的进程启动时间戳（防 PID 复用校验失败），已拒绝发送关闭请求"
                .to_string(),
        };
    }

    let static_decision = ProcessCloseGuard::evaluate_static(process, ctx);
    if let ProcessCloseDecision::Blocked { reason } = static_decision {
        return GracefulCloseExecution {
            outcome: GracefulCloseOutcome::Blocked,
            pid: process.pid,
            app_name: process.app_name.clone(),
            windows_notified: 0,
            message: reason,
        };
    }

    #[cfg(windows)]
    {
        win_close::graceful_close_windows(
            process,
            expected_start_time_100ns,
            ctx,
            clamped_timeout_ms,
        )
    }
    #[cfg(not(windows))]
    {
        let _ = clamped_timeout_ms;
        GracefulCloseExecution {
            outcome: GracefulCloseOutcome::Blocked,
            pid: process.pid,
            app_name: process.app_name.clone(),
            windows_notified: 0,
            message: "温和关闭占用进程仅在 Windows 环境下可用".to_string(),
        }
    }
}

/// Sends a guarded normal-privilege `WM_CLOSE` to multiple non-system user-mode locking processes
/// and waits for all notified processes under ONE shared `wait_timeout_ms` deadline window
/// (`500..=8000` ms, default `3000` ms, polled every `100` ms) (E3.1, Spec 06 §2.5).
///
/// Every target is independently re-checked against all 7 [`ProcessCloseGuard`] redlines and
/// exact `GetProcessTimes` startup timestamp verification before posting `WM_CLOSE`.
/// Strictly NEVER calls `TerminateProcess`, `taskkill /F`, or `RmShutdown`.
pub fn graceful_close_processes_batch(
    targets: &[(LockingProcess, u64)],
    ctx: &ProcessCloseContext,
    wait_timeout_ms: Option<u64>,
) -> Vec<GracefulCloseExecution> {
    if targets.is_empty() {
        return Vec::new();
    }
    let clamped_timeout_ms = clamp_graceful_close_timeout_ms(wait_timeout_ms);

    #[cfg(windows)]
    {
        win_close::graceful_close_windows_batch(targets, ctx, clamped_timeout_ms)
    }
    #[cfg(not(windows))]
    {
        let _ = (ctx, clamped_timeout_ms);
        targets
            .iter()
            .map(|(process, _)| GracefulCloseExecution {
                outcome: GracefulCloseOutcome::Blocked,
                pid: process.pid,
                app_name: process.app_name.clone(),
                windows_notified: 0,
                message: "温和关闭占用进程仅在 Windows 环境下可用".to_string(),
            })
            .collect()
    }
}

fn normalize_windows_image_path(raw: &str) -> String {
    let mut s = raw.trim().replace('/', "\\");
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        s = stripped.to_string();
    } else if let Some(stripped) = s.strip_prefix(r"\??\") {
        s = stripped.to_string();
    }
    while s.ends_with('\\') && s.len() > 3 {
        s.pop();
    }
    s.to_ascii_lowercase()
}

fn query_process_session_id(pid: u32) -> Option<u32> {
    #[cfg(windows)]
    {
        win_close::query_session_id(pid)
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        None
    }
}

fn query_live_process_token_snapshot(pid: u32) -> Option<ProcessTokenSnapshot> {
    #[cfg(windows)]
    {
        win_close::query_process_token_snapshot_by_pid(pid)
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        None
    }
}

#[cfg(windows)]
mod win_close {
    use std::ptr;

    use windows::core::{BOOL, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, LocalFree, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, FILETIME,
        HANDLE, HLOCAL, HWND, LPARAM, WAIT_OBJECT_0, WPARAM,
    };
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TokenUser, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
    };
    use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
        WaitForSingleObject, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SYNCHRONIZE,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindow, GetWindowThreadProcessId, IsWindowVisible, PostMessageW, GW_OWNER,
        WM_CLOSE,
    };

    use super::{
        GracefulCloseExecution, GracefulCloseOutcome, LockingProcess, ProcessCloseContext,
        ProcessCloseDecision, ProcessCloseGuard, ProcessTokenSnapshot,
    };

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: handle exclusively owned by this guard.
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
    }

    #[inline]
    fn filetime_to_u64(ft: FILETIME) -> u64 {
        ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
    }

    pub(super) fn query_session_id(pid: u32) -> Option<u32> {
        let mut session_id: u32 = 0;
        // SAFETY: `session_id` is valid writable storage.
        unsafe { ProcessIdToSessionId(pid, &mut session_id) }
            .ok()
            .map(|_| session_id)
    }

    pub(super) fn query_process_token_snapshot_by_pid(pid: u32) -> Option<ProcessTokenSnapshot> {
        // SAFETY: limited read-only query handle closed via `OwnedHandle`.
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
        let guard = OwnedHandle(raw);
        inspect_open_process_handle(guard.0, pid)
    }

    fn inspect_open_process_handle(handle: HANDLE, pid: u32) -> Option<ProcessTokenSnapshot> {
        let creation_time_100ns = query_creation_time(handle)?;
        let session_id = query_session_id(pid)?;
        let executable_path = query_image_path(handle);

        let mut token_raw = HANDLE::default();
        // SAFETY: `handle` is a valid process handle and `token_raw` is valid writable storage.
        unsafe { OpenProcessToken(handle, TOKEN_QUERY, &mut token_raw) }.ok()?;
        let token = OwnedHandle(token_raw);

        let user_sid = query_token_user_sid(token.0)?;
        let is_elevated = query_token_is_elevated(token.0)?;

        Some(ProcessTokenSnapshot {
            session_id,
            user_sid,
            is_elevated,
            creation_time_100ns,
            executable_path,
        })
    }

    fn query_creation_time(handle: HANDLE) -> Option<u64> {
        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        // SAFETY: valid process handle and writable `FILETIME` outputs.
        unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) }
            .ok()?;
        Some(filetime_to_u64(creation))
    }

    fn query_image_path(handle: HANDLE) -> Option<String> {
        for cap in [512usize, 4096usize] {
            let mut buf = vec![0u16; cap];
            let mut len = buf.len() as u32;
            // SAFETY: `buf` has capacity `len` UTF-16 code units.
            match unsafe {
                QueryFullProcessImageNameW(
                    handle,
                    PROCESS_NAME_WIN32,
                    PWSTR(buf.as_mut_ptr()),
                    &mut len,
                )
            } {
                Ok(()) => {
                    buf.truncate(len as usize);
                    return Some(String::from_utf16_lossy(&buf));
                }
                Err(err) if err.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() => {
                    continue;
                }
                Err(_) => return None,
            }
        }
        None
    }

    fn query_token_user_sid(token: HANDLE) -> Option<String> {
        let mut needed: u32 = 0;
        let first = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
        if first.is_ok() {
            return None;
        }
        let err = windows::core::Error::from_thread();
        if err.code() != ERROR_INSUFFICIENT_BUFFER.to_hresult() || needed == 0 {
            return None;
        }

        let mut buf = vec![0u8; needed as usize];
        unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                Some(buf.as_mut_ptr().cast()),
                needed,
                &mut needed,
            )
        }
        .ok()?;

        if buf.len() < std::mem::size_of::<TOKEN_USER>() {
            return None;
        }
        // SAFETY: buffer successfully populated by `GetTokenInformation(TokenUser)`.
        let token_user = unsafe { ptr::read_unaligned(buf.as_ptr().cast::<TOKEN_USER>()) };
        let mut sid_pwstr = PWSTR::null();
        // SAFETY: `token_user.User.Sid` points into `buf` which outlives this call; `sid_pwstr`
        // is freed unconditionally via `LocalFree`.
        unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_pwstr) }.ok()?;
        if sid_pwstr.is_null() {
            None
        } else {
            let sid_str = unsafe { sid_pwstr.to_string() }.ok();
            let _ = unsafe { LocalFree(Some(HLOCAL(sid_pwstr.0.cast()))) };
            sid_str
        }
    }

    fn query_token_is_elevated(token: HANDLE) -> Option<bool> {
        let mut elevation = TOKEN_ELEVATION::default();
        let mut returned: u32 = 0;
        unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                Some((&mut elevation as *mut TOKEN_ELEVATION).cast()),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut returned,
            )
        }
        .ok()?;
        Some(elevation.TokenIsElevated != 0)
    }

    struct EnumWindowsCollector {
        target_pid: u32,
        unowned_visible: Vec<HWND>,
        owned_visible: Vec<HWND>,
    }

    unsafe extern "system" fn enum_visible_top_level_windows_proc(
        hwnd: HWND,
        lparam: LPARAM,
    ) -> BOOL {
        let collector = unsafe { &mut *(lparam.0 as *mut EnumWindowsCollector) };
        let mut win_pid: u32 = 0;
        let _ = unsafe { GetWindowThreadProcessId(hwnd, Some(&mut win_pid)) };
        if win_pid == collector.target_pid && unsafe { IsWindowVisible(hwnd) }.as_bool() {
            let has_owner = unsafe { GetWindow(hwnd, GW_OWNER) }
                .map(|owner| !owner.0.is_null())
                .unwrap_or(false);
            if has_owner {
                collector.owned_visible.push(hwnd);
            } else {
                collector.unowned_visible.push(hwnd);
            }
        }
        BOOL(1)
    }

    fn collect_visible_top_level_windows(pid: u32) -> Vec<HWND> {
        let mut collector = EnumWindowsCollector {
            target_pid: pid,
            unowned_visible: Vec::new(),
            owned_visible: Vec::new(),
        };
        let lparam = LPARAM((&mut collector as *mut EnumWindowsCollector) as isize);
        // SAFETY: `collector` lives on the stack for the entire synchronous `EnumWindows` call.
        let _ = unsafe { EnumWindows(Some(enum_visible_top_level_windows_proc), lparam) };
        if !collector.unowned_visible.is_empty() {
            collector.unowned_visible
        } else {
            collector.owned_visible
        }
    }

    pub(super) fn graceful_close_windows(
        process: &LockingProcess,
        expected_start_time_100ns: u64,
        ctx: &ProcessCloseContext,
        wait_timeout_ms: u64,
    ) -> GracefulCloseExecution {
        let open_res = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                false,
                process.pid,
            )
        };
        let handle = match open_res {
            Ok(h) => OwnedHandle(h),
            Err(err) => {
                if err.code() == ERROR_INVALID_PARAMETER.to_hresult() {
                    return GracefulCloseExecution {
                        outcome: GracefulCloseOutcome::Exited,
                        pid: process.pid,
                        app_name: process.app_name.clone(),
                        windows_notified: 0,
                        message: format!(
                            "{} (PID {}) 已退出，正在重新检测文件占用。",
                            process.app_name, process.pid
                        ),
                    };
                }
                return GracefulCloseExecution {
                    outcome: GracefulCloseOutcome::Blocked,
                    pid: process.pid,
                    app_name: process.app_name.clone(),
                    windows_notified: 0,
                    message: "无法打开进程权限句柄（可能为高权限或受保护进程），已拒绝关闭"
                        .to_string(),
                };
            }
        };

        // Fast check: if the process has already exited before we post anything, report Exited.
        if unsafe { WaitForSingleObject(handle.0, 0) } == WAIT_OBJECT_0 {
            return GracefulCloseExecution {
                outcome: GracefulCloseOutcome::Exited,
                pid: process.pid,
                app_name: process.app_name.clone(),
                windows_notified: 0,
                message: format!(
                    "{} (PID {}) 已退出，正在重新检测文件占用。",
                    process.app_name, process.pid
                ),
            };
        }

        let snap = inspect_open_process_handle(handle.0, process.pid);
        let decision = ProcessCloseGuard::evaluate_with_snapshot(
            process,
            snap.as_ref(),
            Some(expected_start_time_100ns),
            ctx,
        );
        if let ProcessCloseDecision::Blocked { reason } = decision {
            return GracefulCloseExecution {
                outcome: GracefulCloseOutcome::Blocked,
                pid: process.pid,
                app_name: process.app_name.clone(),
                windows_notified: 0,
                message: reason,
            };
        }

        let windows = collect_visible_top_level_windows(process.pid);
        if windows.is_empty() {
            // Re-check exit status in case the process exited between token inspection and
            // window enumeration, so we accurately report `Exited` instead of `NoClosableWindow`.
            if unsafe { WaitForSingleObject(handle.0, 0) } == WAIT_OBJECT_0 {
                return GracefulCloseExecution {
                    outcome: GracefulCloseOutcome::Exited,
                    pid: process.pid,
                    app_name: process.app_name.clone(),
                    windows_notified: 0,
                    message: format!(
                        "{} (PID {}) 已退出，正在重新检测文件占用。",
                        process.app_name, process.pid
                    ),
                };
            }
            return GracefulCloseExecution {
                outcome: GracefulCloseOutcome::NoClosableWindow,
                pid: process.pid,
                app_name: process.app_name.clone(),
                windows_notified: 0,
                message: format!(
                    "未检测到 {} (PID {}) 的可见主窗口（可能常驻系统托盘或后台运行），请手动从系统托盘右键退出，工具不会强制结束进程。",
                    process.app_name, process.pid
                ),
            };
        }

        // Re-verify process creation timestamp right before posting WM_CLOSE (zero PID reuse window).
        if query_creation_time(handle.0) != Some(expected_start_time_100ns) {
            return GracefulCloseExecution {
                outcome: GracefulCloseOutcome::Blocked,
                pid: process.pid,
                app_name: process.app_name.clone(),
                windows_notified: 0,
                message: "目标进程已退出或 PID 已被新进程复用，已中止发送关闭请求".to_string(),
            };
        }

        let mut posted = 0usize;
        for hwnd in windows {
            // Confirm the window still belongs to the exact target PID before posting WM_CLOSE.
            let mut win_pid: u32 = 0;
            let _ = unsafe { GetWindowThreadProcessId(hwnd, Some(&mut win_pid)) };
            if win_pid == process.pid
                && unsafe { PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0)) }.is_ok()
            {
                posted += 1;
            }
        }

        if posted == 0 {
            return GracefulCloseExecution {
                outcome: GracefulCloseOutcome::NoClosableWindow,
                pid: process.pid,
                app_name: process.app_name.clone(),
                windows_notified: 0,
                message: format!(
                    "未能向 {} (PID {}) 的可见窗口投递关闭请求（可能受 UIPI 隔离或窗口已关闭），请手动退出该程序。",
                    process.app_name, process.pid
                ),
            };
        }

        // Poll in 100ms increments up to `wait_timeout_ms` via WaitForSingleObject on the kernel handle.
        let mut remaining_ms = wait_timeout_ms;
        while remaining_ms > 0 {
            let step = remaining_ms.min(100) as u32;
            let wait_res = unsafe { WaitForSingleObject(handle.0, step) };
            if wait_res == WAIT_OBJECT_0 {
                return GracefulCloseExecution {
                    outcome: GracefulCloseOutcome::Exited,
                    pid: process.pid,
                    app_name: process.app_name.clone(),
                    windows_notified: posted,
                    message: format!(
                        "已向 {} (PID {}) 发送正常关闭请求，进程已安全退出。",
                        process.app_name, process.pid
                    ),
                };
            }
            remaining_ms = remaining_ms.saturating_sub(u64::from(step));
        }

        GracefulCloseExecution {
            outcome: GracefulCloseOutcome::StillRunning,
            pid: process.pid,
            app_name: process.app_name.clone(),
            windows_notified: posted,
            message: format!(
                "已向 {} (PID {}) 发送正常关闭请求，但程序仍在运行（可能正等待确认保存或缩回系统托盘）。请切换到对应窗口处理后再点击「重新检测占用」。",
                process.app_name, process.pid
            ),
        }
    }

    pub(super) fn graceful_close_windows_batch(
        targets: &[(LockingProcess, u64)],
        ctx: &ProcessCloseContext,
        wait_timeout_ms: u64,
    ) -> Vec<GracefulCloseExecution> {
        use std::time::{Duration, Instant};

        struct PendingProcessWait {
            slot_idx: usize,
            handle: OwnedHandle,
            pid: u32,
            app_name: String,
            windows_notified: usize,
        }

        let mut results: Vec<Option<GracefulCloseExecution>> = vec![None; targets.len()];
        let mut pending_waits: Vec<PendingProcessWait> = Vec::new();

        for (slot_idx, (process, expected_start_time_100ns)) in targets.iter().enumerate() {
            let expected_ft = *expected_start_time_100ns;
            if expected_ft == 0 {
                results[slot_idx] = Some(GracefulCloseExecution {
                    outcome: GracefulCloseOutcome::Blocked,
                    pid: process.pid,
                    app_name: process.app_name.clone(),
                    windows_notified: 0,
                    message: "缺少有效的进程启动时间戳（防 PID 复用校验失败），已拒绝发送关闭请求"
                        .to_string(),
                });
                continue;
            }

            if let ProcessCloseDecision::Blocked { reason } =
                ProcessCloseGuard::evaluate_static(process, ctx)
            {
                results[slot_idx] = Some(GracefulCloseExecution {
                    outcome: GracefulCloseOutcome::Blocked,
                    pid: process.pid,
                    app_name: process.app_name.clone(),
                    windows_notified: 0,
                    message: reason,
                });
                continue;
            }

            let open_res = unsafe {
                OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                    false,
                    process.pid,
                )
            };
            let handle = match open_res {
                Ok(h) => OwnedHandle(h),
                Err(err) => {
                    if err.code() == ERROR_INVALID_PARAMETER.to_hresult() {
                        results[slot_idx] = Some(GracefulCloseExecution {
                            outcome: GracefulCloseOutcome::Exited,
                            pid: process.pid,
                            app_name: process.app_name.clone(),
                            windows_notified: 0,
                            message: format!(
                                "{} (PID {}) 已退出，正在重新检测文件占用。",
                                process.app_name, process.pid
                            ),
                        });
                    } else {
                        results[slot_idx] = Some(GracefulCloseExecution {
                            outcome: GracefulCloseOutcome::Blocked,
                            pid: process.pid,
                            app_name: process.app_name.clone(),
                            windows_notified: 0,
                            message: "无法打开进程权限句柄（可能为高权限或受保护进程），已拒绝关闭"
                                .to_string(),
                        });
                    }
                    continue;
                }
            };

            if unsafe { WaitForSingleObject(handle.0, 0) } == WAIT_OBJECT_0 {
                results[slot_idx] = Some(GracefulCloseExecution {
                    outcome: GracefulCloseOutcome::Exited,
                    pid: process.pid,
                    app_name: process.app_name.clone(),
                    windows_notified: 0,
                    message: format!(
                        "{} (PID {}) 已退出，正在重新检测文件占用。",
                        process.app_name, process.pid
                    ),
                });
                continue;
            }

            let snap = inspect_open_process_handle(handle.0, process.pid);
            let decision = ProcessCloseGuard::evaluate_with_snapshot(
                process,
                snap.as_ref(),
                Some(expected_ft),
                ctx,
            );
            if let ProcessCloseDecision::Blocked { reason } = decision {
                results[slot_idx] = Some(GracefulCloseExecution {
                    outcome: GracefulCloseOutcome::Blocked,
                    pid: process.pid,
                    app_name: process.app_name.clone(),
                    windows_notified: 0,
                    message: reason,
                });
                continue;
            }

            let windows = collect_visible_top_level_windows(process.pid);
            if windows.is_empty() {
                if unsafe { WaitForSingleObject(handle.0, 0) } == WAIT_OBJECT_0 {
                    results[slot_idx] = Some(GracefulCloseExecution {
                        outcome: GracefulCloseOutcome::Exited,
                        pid: process.pid,
                        app_name: process.app_name.clone(),
                        windows_notified: 0,
                        message: format!(
                            "{} (PID {}) 已退出，正在重新检测文件占用。",
                            process.app_name, process.pid
                        ),
                    });
                } else {
                    results[slot_idx] = Some(GracefulCloseExecution {
                        outcome: GracefulCloseOutcome::NoClosableWindow,
                        pid: process.pid,
                        app_name: process.app_name.clone(),
                        windows_notified: 0,
                        message: format!(
                            "未检测到 {} (PID {}) 的可见主窗口（可能常驻系统托盘或后台运行），请手动从系统托盘右键退出，工具不会强制结束进程。",
                            process.app_name, process.pid
                        ),
                    });
                }
                continue;
            }

            if query_creation_time(handle.0) != Some(expected_ft) {
                results[slot_idx] = Some(GracefulCloseExecution {
                    outcome: GracefulCloseOutcome::Blocked,
                    pid: process.pid,
                    app_name: process.app_name.clone(),
                    windows_notified: 0,
                    message: "目标进程已退出或 PID 已被新进程复用，已中止发送关闭请求".to_string(),
                });
                continue;
            }

            let mut posted = 0usize;
            for hwnd in windows {
                let mut win_pid: u32 = 0;
                let _ = unsafe { GetWindowThreadProcessId(hwnd, Some(&mut win_pid)) };
                if win_pid == process.pid
                    && unsafe { PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0)) }.is_ok()
                {
                    posted += 1;
                }
            }

            if posted == 0 {
                results[slot_idx] = Some(GracefulCloseExecution {
                    outcome: GracefulCloseOutcome::NoClosableWindow,
                    pid: process.pid,
                    app_name: process.app_name.clone(),
                    windows_notified: 0,
                    message: format!(
                        "未能向 {} (PID {}) 的可见窗口投递关闭请求（可能受 UIPI 隔离或窗口已关闭），请手动退出该程序。",
                        process.app_name, process.pid
                    ),
                });
                continue;
            }

            pending_waits.push(PendingProcessWait {
                slot_idx,
                handle,
                pid: process.pid,
                app_name: process.app_name.clone(),
                windows_notified: posted,
            });
        }

        // Share ONE unified deadline window across all notified processes (100ms polling).
        if !pending_waits.is_empty() {
            let deadline = Instant::now() + Duration::from_millis(wait_timeout_ms);
            loop {
                let mut idx = 0;
                while idx < pending_waits.len() {
                    if unsafe { WaitForSingleObject(pending_waits[idx].handle.0, 0) }
                        == WAIT_OBJECT_0
                    {
                        let item = pending_waits.swap_remove(idx);
                        results[item.slot_idx] = Some(GracefulCloseExecution {
                            outcome: GracefulCloseOutcome::Exited,
                            pid: item.pid,
                            app_name: item.app_name.clone(),
                            windows_notified: item.windows_notified,
                            message: format!(
                                "已向 {} (PID {}) 发送正常关闭请求，进程已安全退出。",
                                item.app_name, item.pid
                            ),
                        });
                    } else {
                        idx += 1;
                    }
                }

                if pending_waits.is_empty() {
                    break;
                }

                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let sleep_ms = deadline
                    .saturating_duration_since(now)
                    .min(Duration::from_millis(100));
                std::thread::sleep(sleep_ms);
            }

            // Final non-blocking check after deadline before marking remaining as StillRunning.
            for item in pending_waits {
                let exited = unsafe { WaitForSingleObject(item.handle.0, 0) } == WAIT_OBJECT_0;
                if exited {
                    results[item.slot_idx] = Some(GracefulCloseExecution {
                        outcome: GracefulCloseOutcome::Exited,
                        pid: item.pid,
                        app_name: item.app_name.clone(),
                        windows_notified: item.windows_notified,
                        message: format!(
                            "已向 {} (PID {}) 发送正常关闭请求，进程已安全退出。",
                            item.app_name, item.pid
                        ),
                    });
                } else {
                    results[item.slot_idx] = Some(GracefulCloseExecution {
                        outcome: GracefulCloseOutcome::StillRunning,
                        pid: item.pid,
                        app_name: item.app_name.clone(),
                        windows_notified: item.windows_notified,
                        message: format!(
                            "已向 {} (PID {}) 发送正常关闭请求，但程序仍在运行（可能正等待确认保存或缩回系统托盘）。请切换到对应窗口处理后再点击「重新检测占用」。",
                            item.app_name, item.pid
                        ),
                    });
                }
            }
        }

        results
            .into_iter()
            .zip(targets.iter())
            .map(|(res, (proc, _))| {
                res.unwrap_or_else(|| GracefulCloseExecution {
                    outcome: GracefulCloseOutcome::Blocked,
                    pid: proc.pid,
                    app_name: proc.app_name.clone(),
                    windows_notified: 0,
                    message: "未能完成进程关闭状态核验".to_string(),
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod process_close_guard_tests {
    use super::*;

    fn test_ctx() -> ProcessCloseContext {
        ProcessCloseContext {
            current_pid: 4000,
            current_session_id: 1,
            current_user_sid: "S-1-5-21-1000-2000-3000-1001".to_string(),
            helper_pid: Some(4001),
            windir: r"C:\Windows".to_string(),
        }
    }

    fn normal_user_process() -> LockingProcess {
        LockingProcess {
            pid: 9120,
            process_start_time_100ns: 134_000_123_456_789_000,
            app_name: "WeChat".to_string(),
            service_short_name: None,
            app_type: LockingAppType::MainWindow,
            session_id: 1,
            restartable: true,
            executable_path: Some(r"C:\Program Files\Tencent\WeChat\WeChat.exe".to_string()),
        }
    }

    fn normal_user_snapshot() -> ProcessTokenSnapshot {
        ProcessTokenSnapshot {
            session_id: 1,
            user_sid: "S-1-5-21-1000-2000-3000-1001".to_string(),
            is_elevated: false,
            creation_time_100ns: 134_000_123_456_789_000,
            executable_path: Some(r"C:\Program Files\Tencent\WeChat\WeChat.exe".to_string()),
        }
    }

    #[test]
    fn allows_normal_same_user_non_elevated_desktop_process() {
        let ctx = test_ctx();
        let proc = normal_user_process();
        let snap = normal_user_snapshot();
        let decision = ProcessCloseGuard::evaluate_with_snapshot(
            &proc,
            Some(&snap),
            Some(proc.process_start_time_100ns),
            &ctx,
        );
        assert_eq!(decision, ProcessCloseDecision::Allowed);
    }

    #[test]
    fn blocks_kernel_self_and_helper_pids() {
        let ctx = test_ctx();
        let snap = normal_user_snapshot();

        for pid in [0, 4, ctx.current_pid, ctx.helper_pid.unwrap()] {
            let mut proc = normal_user_process();
            proc.pid = pid;
            let decision = ProcessCloseGuard::evaluate_with_snapshot(
                &proc,
                Some(&snap),
                Some(proc.process_start_time_100ns),
                &ctx,
            );
            assert!(
                !decision.is_allowed(),
                "PID {pid} must be blocked by ProcessCloseGuard"
            );
        }
    }

    #[test]
    fn blocks_high_risk_restart_manager_app_types_and_services() {
        let ctx = test_ctx();
        let snap = normal_user_snapshot();

        for app_type in [
            LockingAppType::Critical,
            LockingAppType::Service,
            LockingAppType::Explorer,
        ] {
            let mut proc = normal_user_process();
            proc.app_type = app_type;
            let decision = ProcessCloseGuard::evaluate_with_snapshot(
                &proc,
                Some(&snap),
                Some(proc.process_start_time_100ns),
                &ctx,
            );
            assert!(
                !decision.is_allowed(),
                "app_type {app_type:?} must be blocked"
            );
        }

        let mut proc_with_svc = normal_user_process();
        proc_with_svc.service_short_name = Some("WSearch".to_string());
        assert!(!ProcessCloseGuard::evaluate_with_snapshot(
            &proc_with_svc,
            Some(&snap),
            Some(proc_with_svc.process_start_time_100ns),
            &ctx,
        )
        .is_allowed());
    }

    #[test]
    fn blocks_all_hardcoded_system_core_process_names_case_insensitively() {
        let ctx = test_ctx();
        let snap = normal_user_snapshot();

        for &name in PROTECTED_SYSTEM_PROCESS_NAMES {
            let mut proc = normal_user_process();
            proc.app_name = name.to_uppercase();
            proc.executable_path = Some(format!(r"D:\Custom\{}", name.to_uppercase()));
            let decision = ProcessCloseGuard::evaluate_with_snapshot(
                &proc,
                Some(&snap),
                Some(proc.process_start_time_100ns),
                &ctx,
            );
            assert!(
                !decision.is_allowed(),
                "system core process '{name}' must be blocked"
            );
        }
    }

    #[test]
    fn blocks_system_directory_images_even_if_name_is_unknown() {
        let ctx = test_ctx();
        let protected_paths = [
            r"C:\Windows\System32\custom_helper.exe",
            r"\\?\C:\Windows\SysWOW64\some_tool.exe",
            r"C:\Windows\SystemApps\Microsoft.Windows.Search_cw5n1h2txyewy\SearchApp.exe",
            r"C:\Windows\explorer.exe",
        ];

        for path in protected_paths {
            let mut proc = normal_user_process();
            proc.app_name = "UnknownUtility".to_string();
            proc.executable_path = None; // simulate RM omitting exe path; live snapshot fills it
            let mut snap = normal_user_snapshot();
            snap.executable_path = Some(path.to_string());
            let decision = ProcessCloseGuard::evaluate_with_snapshot(
                &proc,
                Some(&snap),
                Some(proc.process_start_time_100ns),
                &ctx,
            );
            assert!(
                !decision.is_allowed(),
                "system image path '{path}' must be blocked"
            );
        }
    }

    #[test]
    fn blocks_cross_session_different_sid_elevated_and_inaccessible_tokens() {
        let ctx = test_ctx();
        let proc = normal_user_process();

        // Fail-closed when token cannot be queried (e.g. ERROR_ACCESS_DENIED)
        assert!(!ProcessCloseGuard::evaluate_with_snapshot(
            &proc,
            None,
            Some(proc.process_start_time_100ns),
            &ctx,
        )
        .is_allowed());

        // Cross-session
        let mut cross_sess = normal_user_snapshot();
        cross_sess.session_id = 2;
        assert!(!ProcessCloseGuard::evaluate_with_snapshot(
            &proc,
            Some(&cross_sess),
            Some(proc.process_start_time_100ns),
            &ctx,
        )
        .is_allowed());

        // Different user SID
        let mut other_user = normal_user_snapshot();
        other_user.user_sid = "S-1-5-21-1000-2000-3000-1002".to_string();
        assert!(!ProcessCloseGuard::evaluate_with_snapshot(
            &proc,
            Some(&other_user),
            Some(proc.process_start_time_100ns),
            &ctx,
        )
        .is_allowed());

        // Elevated (High-IL) process
        let mut elevated = normal_user_snapshot();
        elevated.is_elevated = true;
        assert!(!ProcessCloseGuard::evaluate_with_snapshot(
            &proc,
            Some(&elevated),
            Some(proc.process_start_time_100ns),
            &ctx,
        )
        .is_allowed());
    }

    #[test]
    fn blocks_pid_reuse_when_start_time_mismatches_or_zero() {
        let ctx = test_ctx();
        let proc = normal_user_process();
        let snap = normal_user_snapshot();

        assert!(!ProcessCloseGuard::evaluate_with_snapshot(
            &proc,
            Some(&snap),
            Some(proc.process_start_time_100ns + 1),
            &ctx,
        )
        .is_allowed());

        assert!(
            !ProcessCloseGuard::evaluate_with_snapshot(&proc, Some(&snap), Some(0), &ctx)
                .is_allowed()
        );

        let exec = graceful_close_process(&proc, 0, &ctx, Some(1000));
        assert_eq!(exec.outcome, GracefulCloseOutcome::Blocked);
    }

    #[test]
    fn clamps_graceful_close_timeout_within_spec_bounds() {
        assert_eq!(
            clamp_graceful_close_timeout_ms(None),
            DEFAULT_GRACEFUL_CLOSE_TIMEOUT_MS
        );
        assert_eq!(
            clamp_graceful_close_timeout_ms(Some(50)),
            MIN_GRACEFUL_CLOSE_TIMEOUT_MS
        );
        assert_eq!(
            clamp_graceful_close_timeout_ms(Some(60_000)),
            MAX_GRACEFUL_CLOSE_TIMEOUT_MS
        );
        assert_eq!(clamp_graceful_close_timeout_ms(Some(2500)), 2500);
    }

    #[test]
    fn batch_graceful_close_handles_empty_and_preserves_order_for_blocked_targets() {
        let ctx = test_ctx();
        assert!(graceful_close_processes_batch(&[], &ctx, None).is_empty());

        let mut system_svc = normal_user_process();
        system_svc.pid = 777;
        system_svc.app_name = "svchost.exe".to_string();
        system_svc.app_type = LockingAppType::Service;
        system_svc.service_short_name = Some("WSearch".to_string());

        let mut self_proc = normal_user_process();
        self_proc.pid = ctx.current_pid;
        self_proc.app_name = "diskpulse.exe".to_string();

        let zero_ts_proc = normal_user_process();

        let results = graceful_close_processes_batch(
            &[
                (system_svc.clone(), system_svc.process_start_time_100ns),
                (self_proc.clone(), self_proc.process_start_time_100ns),
                (zero_ts_proc.clone(), 0),
            ],
            &ctx,
            Some(500),
        );

        assert_eq!(results.len(), 3);
        assert_eq!(results[0].pid, 777);
        assert_eq!(results[0].outcome, GracefulCloseOutcome::Blocked);
        assert_eq!(results[1].pid, ctx.current_pid);
        assert_eq!(results[1].outcome, GracefulCloseOutcome::Blocked);
        assert_eq!(results[2].pid, zero_ts_proc.pid);
        assert_eq!(results[2].outcome, GracefulCloseOutcome::Blocked);
    }
}
