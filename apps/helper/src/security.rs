//! Windows security primitives for Named Pipe IPC authentication, CSPRNG pipe naming,
//! SDDL DACL + Medium Mandatory Integrity Label (MIC) construction, process identity binding,
//! and explicit interactive user context capture.

use std::collections::BTreeMap;
use std::path::PathBuf;

use core_protocol::{format_helper_pipe_name, IpcError, IpcErrorCode, UserContext};

/// User-scoped environment variables captured by the normal-privilege UI process and forwarded
/// inside [`UserContext::user_env_overrides`] so an elevated Helper never falls back to the
/// Administrator account's environment.
const FORWARDED_USER_ENV_VARS: &[&str] = &[
    "APPDATA",
    "LOCALAPPDATA",
    "TEMP",
    "TMP",
    "ONEDRIVE",
    "ONEDRIVECONSUMER",
    "ONEDRIVECOMMERCIAL",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "HF_HOME",
    "HUGGINGFACE_HUB_CACHE",
    "MODELSCOPE_CACHE",
    "OLLAMA_MODELS",
    "NPM_CONFIG_CACHE",
    "PNPM_HOME",
    "PIP_CACHE_DIR",
    "UV_CACHE_DIR",
    "GOPATH",
    "GOCACHE",
    "GOMODCACHE",
    "GRADLE_USER_HOME",
    "M2_HOME",
    "NUGET_PACKAGES",
    "CONDA_PKGS_DIRS",
    "TORCH_HOME",
    "XDG_CACHE_HOME",
    "PLAYWRIGHT_BROWSERS_PATH",
    "ANDROID_AVD_HOME",
    "ANDROID_HOME",
    "VCPKG_ROOT",
    "VCPKG_DEFAULT_BINARY_CACHE",
];

/// Builds the Spec 03 §3.3 minimal-privilege SDDL string for the Helper's Named Pipe.
///
/// Explicitly attaches `S:(ML;;NW;;;ME)` (Medium Mandatory Integrity Label, `NO_WRITE_UP`) so a
/// Medium-IL normal-privilege UI process can open a pipe created by a High-IL elevated Helper
/// without hitting `ERROR_ACCESS_DENIED` during MIC evaluation.
///
/// Never grants permissions to `Everyone (WD)`, `Users (BU)`, or `Authenticated Users (AU)`, and
/// restricts `<client_sid>` strictly to `GRGW` (no `GA`, `WRITE_DAC`, or `FILE_CREATE_PIPE_INSTANCE`).
pub fn build_helper_pipe_sddl(helper_sid: &str, client_sid: &str) -> Result<String, IpcError> {
    validate_windows_sid(helper_sid)?;
    validate_windows_sid(client_sid)?;

    if helper_sid.eq_ignore_ascii_case(client_sid) {
        Ok(format!(
            "D:P(A;;GA;;;SY)(A;;GRGW;;;{client_sid})S:(ML;;NW;;;ME)"
        ))
    } else {
        Ok(format!(
            "D:P(A;;GA;;;SY)(A;;GA;;;{helper_sid})(A;;GRGW;;;{client_sid})S:(ML;;NW;;;ME)"
        ))
    }
}

/// Generates a cryptographically random Helper Named Pipe name:
/// `\\.\pipe\DiskPulse.Helper.<client_pid>.<128bit_lowercase_hex>`.
pub fn generate_helper_pipe_name(client_pid: u32) -> Result<String, IpcError> {
    if client_pid == 0 {
        return Err(IpcError::new(
            IpcErrorCode::InvalidRequest,
            "client_pid must be non-zero",
        ));
    }
    let nonce = generate_csprng_bytes::<16>()?;
    Ok(format_helper_pipe_name(client_pid, nonce))
}

/// Collects the current (normal-privilege UI) process's explicit [`UserContext`] for forwarding
/// across the privileged IPC boundary.
pub fn collect_current_user_context() -> Result<UserContext, IpcError> {
    let user_sid = query_current_process_sid()?;
    let user_profile = std::env::var("USERPROFILE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            IpcError::new(
                IpcErrorCode::InternalError,
                "failed to resolve current user's %USERPROFILE%",
            )
        })?;
    let local_app_data = std::env::var("LOCALAPPDATA")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!(r"{user_profile}\AppData\Local"));
    let username = std::env::var("USERNAME")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut user_env_overrides = BTreeMap::new();
    for &var_name in FORWARDED_USER_ENV_VARS {
        if let Ok(val) = std::env::var(var_name) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                user_env_overrides.insert(var_name.to_string(), trimmed.to_string());
            }
        }
    }

    let ctx = UserContext {
        user_sid,
        user_profile,
        local_app_data,
        username,
        user_env_overrides,
    };
    ctx.validate()?;
    Ok(ctx)
}

#[cfg(windows)]
mod imp {
    use std::ffi::OsStr;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::PathBuf;
    use std::ptr;

    use core_protocol::{is_valid_sid_syntax, IpcError, IpcErrorCode};
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, LocalFree, ERROR_INSUFFICIENT_BUFFER, FILETIME, HANDLE, HLOCAL,
        INVALID_HANDLE_VALUE, STILL_ACTIVE,
    };
    use windows::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
    use windows::Win32::Security::Cryptography::{
        BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
    };
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TokenUser, PSID, TOKEN_ELEVATION, TOKEN_QUERY,
        TOKEN_USER,
    };
    use windows::Win32::System::Threading::{
        GetCurrentProcess, GetExitCodeProcess, GetProcessTimes, OpenProcess, OpenProcessToken,
        QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };

    /// RAII wrapper for a Win32 `HANDLE` that closes cleanly on drop.
    #[derive(Debug)]
    pub struct OwnedHandle(HANDLE);

    // SAFETY: Win32 kernel handles (process, pipe, event, token) are process-wide kernel object
    // references safe to move across threads when exclusively owned.
    unsafe impl Send for OwnedHandle {}

    impl OwnedHandle {
        /// Takes ownership of a raw valid Win32 `HANDLE`.
        ///
        /// # Safety
        /// Caller must transfer exclusive ownership of an open Win32 handle.
        pub unsafe fn from_raw(handle: HANDLE) -> Option<Self> {
            if handle.is_invalid() || handle.0.is_null() {
                None
            } else {
                Some(Self(handle))
            }
        }

        #[inline]
        pub fn raw(&self) -> HANDLE {
            self.0
        }

        /// Waits up to `timeout_ms` for the kernel object to become signaled (`WAIT_OBJECT_0 == 0`).
        pub fn wait_signaled(&self, timeout_ms: u32) -> bool {
            // SAFETY: `self.0` is an owned valid handle.
            let status = unsafe { WaitForSingleObject(self.0, timeout_ms) };
            status.0 == 0
        }

        /// Returns `Some(exit_code)` if this process handle has exited, or `None` if still running.
        pub fn try_process_exit_code(&self) -> Option<u32> {
            let mut code: u32 = 0;
            // SAFETY: `self.0` is a valid process handle with query rights.
            if unsafe { GetExitCodeProcess(self.0, &mut code) }.is_err() {
                return None;
            }
            if code == STILL_ACTIVE.0 as u32 {
                None
            } else {
                Some(code)
            }
        }

        /// Attempts to terminate a process handle (requires `PROCESS_TERMINATE` or equivalent).
        pub fn terminate_process(&self, exit_code: u32) -> bool {
            // SAFETY: `self.0` is a valid process handle.
            unsafe { TerminateProcess(self.0, exit_code) }.is_ok()
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() && !self.0 .0.is_null() {
                // SAFETY: `self.0` is exclusively owned by `OwnedHandle`.
                let _ = unsafe { CloseHandle(self.0) };
                self.0 = INVALID_HANDLE_VALUE;
            }
        }
    }

    /// Encodes a NUL-terminated UTF-16 string for Win32 `*W` APIs.
    pub fn to_wide_null(s: impl AsRef<OsStr>) -> Vec<u16> {
        s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
    }

    /// Generates `N` cryptographically secure random bytes using Windows `BCryptGenRandom`.
    pub fn generate_csprng_bytes<const N: usize>() -> Result<[u8; N], IpcError> {
        let mut buf = [0u8; N];
        // SAFETY: `buf` is a valid mutable byte slice; `BCRYPT_USE_SYSTEM_PREFERRED_RNG` requires
        // `None` as algorithm handle.
        let status = unsafe { BCryptGenRandom(None, &mut buf, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
        if status.is_err() {
            return Err(IpcError::with_detail(
                IpcErrorCode::InternalError,
                "BCryptGenRandom failed",
                format!("NTSTATUS=0x{:08X}", status.0 as u32),
            ));
        }
        Ok(buf)
    }

    /// Validates a Windows SID string both syntactically and via `ConvertStringSidToSidW`.
    pub fn validate_windows_sid(sid: &str) -> Result<(), IpcError> {
        if !is_valid_sid_syntax(sid) {
            return Err(IpcError::new(
                IpcErrorCode::InvalidRequest,
                format!("invalid Windows SID syntax: '{sid}'"),
            ));
        }
        let wide = to_wide_null(sid);
        let mut psid = PSID::default();
        // SAFETY: `wide` is NUL-terminated; on success we immediately free the `LocalAlloc` SID.
        unsafe { ConvertStringSidToSidW(PCWSTR(wide.as_ptr()), &mut psid) }.map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InvalidRequest,
                format!("ConvertStringSidToSidW rejected SID '{sid}'"),
                err.to_string(),
            )
        })?;
        if !psid.0.is_null() {
            // SAFETY: `psid.0` was allocated by `ConvertStringSidToSidW`.
            let _ = unsafe { LocalFree(Some(HLOCAL(psid.0))) };
        }
        Ok(())
    }

    /// Opens a process with `SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION` for lifetime
    /// binding and `CreationTime` verification.
    pub fn open_process_for_watch(pid: u32) -> Result<OwnedHandle, IpcError> {
        let access = PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION;
        // SAFETY: `OpenProcess` returns a new handle owned by the caller.
        let handle = unsafe { OpenProcess(access, false, pid) }.map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::AuthRejected,
                format!("failed to open process {pid} for watch/verification"),
                err.to_string(),
            )
        })?;
        // SAFETY: `handle` was just returned by `OpenProcess`.
        unsafe { OwnedHandle::from_raw(handle) }.ok_or_else(|| {
            IpcError::new(
                IpcErrorCode::AuthRejected,
                format!("OpenProcess({pid}) returned invalid handle"),
            )
        })
    }

    /// Opens a process with `PROCESS_TERMINATE | SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION`
    /// when available (used by tests or cleanup paths).
    pub fn open_process_for_wait(pid: u32) -> Result<OwnedHandle, IpcError> {
        let access = PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE;
        // SAFETY: `OpenProcess` returns a new handle owned by the caller.
        let handle = unsafe { OpenProcess(access, false, pid) }.map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InternalError,
                format!("failed to open process {pid}"),
                err.to_string(),
            )
        })?;
        // SAFETY: `handle` was just returned by `OpenProcess`.
        unsafe { OwnedHandle::from_raw(handle) }.ok_or_else(|| {
            IpcError::new(
                IpcErrorCode::InternalError,
                format!("OpenProcess({pid}) returned invalid handle"),
            )
        })
    }

    /// Queries the 64-bit `CreationTime` FILETIME for an already-open process handle.
    pub fn query_handle_creation_time(handle: HANDLE) -> Result<u64, IpcError> {
        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        // SAFETY: `handle` is valid and all four FILETIME pointers are valid writable locals.
        unsafe {
            GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user).map_err(
                |err| {
                    IpcError::with_detail(
                        IpcErrorCode::AuthRejected,
                        "GetProcessTimes failed",
                        err.to_string(),
                    )
                },
            )?;
        }
        Ok(((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64))
    }

    /// Queries the 64-bit `CreationTime` FILETIME of the current process.
    pub fn query_current_process_creation_time() -> Result<u64, IpcError> {
        // SAFETY: `GetCurrentProcess` returns a pseudo-handle that must not be closed.
        let handle = unsafe { GetCurrentProcess() };
        query_handle_creation_time(handle)
    }

    /// Queries the 64-bit `CreationTime` FILETIME of process `pid`.
    pub fn query_process_creation_time(pid: u32) -> Result<u64, IpcError> {
        let handle = open_process_for_watch(pid)?;
        query_handle_creation_time(handle.raw())
    }

    /// Queries the primary token user SID of an already-open process handle.
    pub fn query_handle_token_sid(process_handle: HANDLE) -> Result<String, IpcError> {
        let mut raw_token = HANDLE::default();
        // SAFETY: `process_handle` is valid and `raw_token` receives a new token handle.
        unsafe { OpenProcessToken(process_handle, TOKEN_QUERY, &mut raw_token) }.map_err(
            |err| {
                IpcError::with_detail(
                    IpcErrorCode::AuthRejected,
                    "OpenProcessToken failed",
                    err.to_string(),
                )
            },
        )?;
        // SAFETY: `raw_token` was just opened by `OpenProcessToken`.
        let token = unsafe { OwnedHandle::from_raw(raw_token) }.ok_or_else(|| {
            IpcError::new(
                IpcErrorCode::AuthRejected,
                "OpenProcessToken returned invalid handle",
            )
        })?;

        let mut needed_len: u32 = 0;
        // SAFETY: probing required buffer size with `None` buffer.
        let probe =
            unsafe { GetTokenInformation(token.raw(), TokenUser, None, 0, &mut needed_len) };
        if let Err(err) = probe {
            if err.code() != ERROR_INSUFFICIENT_BUFFER.to_hresult() || needed_len == 0 {
                return Err(IpcError::with_detail(
                    IpcErrorCode::AuthRejected,
                    "GetTokenInformation(TokenUser) size probe failed",
                    err.to_string(),
                ));
            }
        }
        // REV-R1-038: Guard against under-sized buffer before `ptr::read_unaligned::<TOKEN_USER>()`.
        if (needed_len as usize) < std::mem::size_of::<TOKEN_USER>() {
            return Err(IpcError::new(
                IpcErrorCode::AuthRejected,
                format!(
                    "GetTokenInformation(TokenUser) returned undersized length {needed_len} (min {})",
                    std::mem::size_of::<TOKEN_USER>()
                ),
            ));
        }

        let mut buf = vec![0u8; needed_len as usize];
        // SAFETY: `buf` is at least `needed_len` bytes long (>= size_of::<TOKEN_USER>()).
        unsafe {
            GetTokenInformation(
                token.raw(),
                TokenUser,
                Some(buf.as_mut_ptr().cast()),
                needed_len,
                &mut needed_len,
            )
        }
        .map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::AuthRejected,
                "GetTokenInformation(TokenUser) failed",
                err.to_string(),
            )
        })?;
        if (needed_len as usize) < std::mem::size_of::<TOKEN_USER>() {
            return Err(IpcError::new(
                IpcErrorCode::AuthRejected,
                format!(
                    "GetTokenInformation(TokenUser) populated undersized length {needed_len} (min {})",
                    std::mem::size_of::<TOKEN_USER>()
                ),
            ));
        }

        // SAFETY: `buf` starts with a properly populated `TOKEN_USER` structure.
        let token_user = unsafe { ptr::read_unaligned(buf.as_ptr().cast::<TOKEN_USER>()) };
        let mut sid_pwstr = PWSTR::null();
        // SAFETY: `token_user.User.Sid` points inside `buf`, alive during this call.
        unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_pwstr) }.map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::AuthRejected,
                "ConvertSidToStringSidW failed",
                err.to_string(),
            )
        })?;

        // SAFETY: `sid_pwstr` is a valid NUL-terminated UTF-16 string allocated via `LocalAlloc`.
        let sid_string = unsafe { sid_pwstr.to_string() }.map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::AuthRejected,
                "ConvertSidToStringSidW produced invalid UTF-16",
                err.to_string(),
            )
        });

        if !sid_pwstr.is_null() {
            // SAFETY: `sid_pwstr` was allocated by `ConvertSidToStringSidW`.
            let _ = unsafe { LocalFree(Some(HLOCAL(sid_pwstr.0.cast()))) };
        }

        sid_string
    }

    /// Queries the current process's user SID string (e.g. `"S-1-5-21-..."`).
    pub fn query_current_process_sid() -> Result<String, IpcError> {
        // SAFETY: `GetCurrentProcess` returns a pseudo-handle.
        let handle = unsafe { GetCurrentProcess() };
        query_handle_token_sid(handle)
    }

    /// Queries both `CreationTime` and primary token user SID from a single `OpenProcess` handle
    /// to eliminate PID-reuse TOCTOU races between checks.
    pub fn query_process_creation_and_sid(pid: u32) -> Result<(u64, String), IpcError> {
        let handle = open_process_for_watch(pid)?;
        let creation_ft = query_handle_creation_time(handle.raw())?;
        let sid = query_handle_token_sid(handle.raw())?;
        Ok((creation_ft, sid))
    }

    /// Returns `true` if the current process runs with an elevated (Administrator) token.
    pub fn is_current_process_elevated() -> bool {
        // SAFETY: `GetCurrentProcess` returns a pseudo-handle.
        let proc_handle = unsafe { GetCurrentProcess() };
        let mut raw_token = HANDLE::default();
        if unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &mut raw_token) }.is_err() {
            return false;
        }
        // SAFETY: `raw_token` was opened by `OpenProcessToken`.
        let Some(token) = (unsafe { OwnedHandle::from_raw(raw_token) }) else {
            return false;
        };

        let mut elevation = TOKEN_ELEVATION::default();
        let mut out_len: u32 = 0;
        let ok = unsafe {
            GetTokenInformation(
                token.raw(),
                TokenElevation,
                Some((&mut elevation as *mut TOKEN_ELEVATION).cast()),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut out_len,
            )
        }
        .is_ok();

        ok && elevation.TokenIsElevated != 0
    }

    /// Attempts to query the full Win32 executable path of `pid`.
    ///
    /// Returns `Ok(Some(path))` when accessible, `Ok(None)` when cross-privilege access is denied
    /// (expected when a Medium-IL UI inspects a High-IL elevated Helper), or `Err` on other errors.
    pub fn try_query_process_image_path(pid: u32) -> Result<Option<PathBuf>, IpcError> {
        // SAFETY: `OpenProcess` returns a new handle owned by the caller.
        let raw_handle = match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        {
            Ok(h) => h,
            Err(err) => {
                // ERROR_ACCESS_DENIED (5) is expected across Medium -> High elevation boundaries.
                if (err.code().0 as u32 & 0xFFFF) == 5 {
                    return Ok(None);
                }
                return Err(IpcError::with_detail(
                    IpcErrorCode::AuthRejected,
                    format!("OpenProcess({pid}) for image path check failed"),
                    err.to_string(),
                ));
            }
        };
        // SAFETY: `raw_handle` was opened by `OpenProcess`.
        let Some(handle) = (unsafe { OwnedHandle::from_raw(raw_handle) }) else {
            return Ok(None);
        };

        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        // SAFETY: `buf` has length `len` UTF-16 code units.
        unsafe {
            QueryFullProcessImageNameW(
                handle.raw(),
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
        }
        .map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::AuthRejected,
                format!("QueryFullProcessImageNameW({pid}) failed"),
                err.to_string(),
            )
        })?;

        let os = std::ffi::OsString::from_wide(&buf[..len as usize]);
        Ok(Some(PathBuf::from(os)))
    }
}

#[cfg(not(windows))]
mod imp {
    use std::path::PathBuf;

    use core_protocol::{is_valid_sid_syntax, IpcError, IpcErrorCode};

    #[derive(Debug)]
    pub struct OwnedHandle;

    pub fn generate_csprng_bytes<const N: usize>() -> Result<[u8; N], IpcError> {
        Err(IpcError::new(
            IpcErrorCode::InternalError,
            "Windows CSPRNG is only supported on Windows",
        ))
    }

    pub fn validate_windows_sid(sid: &str) -> Result<(), IpcError> {
        if is_valid_sid_syntax(sid) {
            Ok(())
        } else {
            Err(IpcError::new(
                IpcErrorCode::InvalidRequest,
                format!("invalid Windows SID syntax: '{sid}'"),
            ))
        }
    }

    pub fn query_current_process_creation_time() -> Result<u64, IpcError> {
        Err(IpcError::new(
            IpcErrorCode::InternalError,
            "Windows process timing is only supported on Windows",
        ))
    }

    pub fn query_process_creation_time(_pid: u32) -> Result<u64, IpcError> {
        Err(IpcError::new(
            IpcErrorCode::InternalError,
            "Windows process timing is only supported on Windows",
        ))
    }

    pub fn query_current_process_sid() -> Result<String, IpcError> {
        Err(IpcError::new(
            IpcErrorCode::InternalError,
            "Windows SID lookup is only supported on Windows",
        ))
    }

    pub fn query_process_creation_and_sid(_pid: u32) -> Result<(u64, String), IpcError> {
        Err(IpcError::new(
            IpcErrorCode::InternalError,
            "Windows process inspection is only supported on Windows",
        ))
    }

    pub fn is_current_process_elevated() -> bool {
        false
    }

    pub fn try_query_process_image_path(_pid: u32) -> Result<Option<PathBuf>, IpcError> {
        Ok(None)
    }
}

pub use imp::*;

/// Compares two Windows filesystem paths canonically (case-insensitive, stripping `\\?\` prefix).
pub fn paths_refer_to_same_exe(a: &PathBuf, b: &PathBuf) -> bool {
    let norm = |p: &PathBuf| {
        let resolved = std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
        let s = resolved.to_string_lossy().replace('/', "\\");
        let trimmed = s.strip_prefix(r"\\?\").unwrap_or(&s);
        trimmed.to_ascii_lowercase()
    };
    norm(a) == norm(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sddl_matches_same_and_cross_account_spec_with_medium_mic() {
        let user_sid = "S-1-5-21-3623811015-3361044348-30300820-1013";
        let admin_sid = "S-1-5-21-3623811015-3361044348-30300820-500";

        let same = build_helper_pipe_sddl(user_sid, user_sid).unwrap();
        assert_eq!(
            same,
            format!("D:P(A;;GA;;;SY)(A;;GRGW;;;{user_sid})S:(ML;;NW;;;ME)")
        );
        assert!(!same.contains("WD"));
        assert!(!same.contains("BU"));
        assert!(!same.contains("AU"));

        let cross = build_helper_pipe_sddl(admin_sid, user_sid).unwrap();
        assert_eq!(
            cross,
            format!("D:P(A;;GA;;;SY)(A;;GA;;;{admin_sid})(A;;GRGW;;;{user_sid})S:(ML;;NW;;;ME)")
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_csprng_pipe_name_and_current_process_identity_work() {
        let pid = std::process::id();
        let pipe_a = generate_helper_pipe_name(pid).unwrap();
        let pipe_b = generate_helper_pipe_name(pid).unwrap();
        assert_ne!(pipe_a, pipe_b);
        let (parsed_pid, _) = core_protocol::parse_helper_pipe_name(&pipe_a).unwrap();
        assert_eq!(parsed_pid, pid);

        let sid = query_current_process_sid().unwrap();
        assert!(core_protocol::is_valid_sid_syntax(&sid));
        let ft = query_current_process_creation_time().unwrap();
        assert!(ft > 0);

        let (ft2, sid2) = query_process_creation_and_sid(pid).unwrap();
        assert_eq!(ft, ft2);
        assert_eq!(sid, sid2);

        let ctx = collect_current_user_context().unwrap();
        assert_eq!(ctx.user_sid, sid);
        assert!(!ctx.user_profile.is_empty());
    }
}
