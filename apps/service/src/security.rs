//! Windows security primitives for `DiskPulseService`:
//! - Strict SDDL DACL + Medium Mandatory Integrity Label (`S:(ML;;NW;;;ME)`) construction
//! - Pre-I/O 4-layer kernel client inspection (SID/Admin + Integrity >= Medium + Session 0
//!   isolation + `ClientImagePolicy` executable binding), paired with Layer 5 envelope validation
//! - Process Working Set measurement (`GetProcessMemoryInfo`) and trimming (`SetProcessWorkingSetSizeEx`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use core_protocol::{IpcError, IpcErrorCode, UserContext};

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

/// Expected filename of the co-located headless CLI executable granted read-only IPC access
/// when residing in the exact same canonical directory as `diskpulse.exe` (Spec 10 §7.1).
pub const CLI_EXE_NAME: &str = "diskpulse-cli.exe";

/// Authenticated pipe client role assigned by Pre-I/O Layer 4 image binding (Spec 10 §7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PipeClientRole {
    /// Interactive desktop UI (`diskpulse.exe`).
    DesktopUi,
    /// Headless CLI (`diskpulse-cli.exe` strictly co-located with `ui_exe`); server enforces a
    /// strict read-only IPC command subset and rejects all mutating/privileged RPCs.
    HeadlessCliReadOnly,
}

/// Executable image verification policy for Pre-I/O Layer 4 client verification (Spec 07 §2.2 & Spec 10 §7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientImagePolicy {
    /// Production policy: client executable path MUST canonically match either `ui_exe`
    /// (`PipeClientRole::DesktopUi`) or, when enabled, the strictly co-located sibling
    /// `diskpulse-cli.exe` (`PipeClientRole::HeadlessCliReadOnly`).
    PinnedAuthorizedExes {
        ui_exe: PathBuf,
        /// Only honored when canonically residing in the exact same directory as `ui_exe`,
        /// named `diskpulse-cli.exe`, and not a symlink/reparse point.
        cli_exe: Option<PathBuf>,
    },
    /// Integration-test-only policy allowing the current `cargo test` host executable to connect
    /// as `PipeClientRole::DesktopUi`. Production SCM `--service` mode NEVER uses this variant.
    AllowCurrentProcessForTest,
    /// Integration-test-only policy allowing the current `cargo test` host executable to connect
    /// as `PipeClientRole::HeadlessCliReadOnly` so end-to-end Named Pipe tests can verify
    /// server-side denial of all mutating/privileged RPCs. Production SCM mode NEVER uses this.
    AllowCurrentProcessAsCliForTest,
}

impl ClientImagePolicy {
    /// Production helper binding `ui_exe` and its strictly co-located sibling `diskpulse-cli.exe`.
    pub fn pinned_ui_and_sibling_cli(ui_exe: PathBuf) -> Self {
        let cli_exe = ui_exe.parent().map(|dir| dir.join(CLI_EXE_NAME));
        Self::PinnedAuthorizedExes { ui_exe, cli_exe }
    }

    /// Policy binding only `ui_exe` with headless CLI connections disabled (`cli_exe: None`).
    pub fn pinned_ui_only(ui_exe: PathBuf) -> Self {
        Self::PinnedAuthorizedExes {
            ui_exe,
            cli_exe: None,
        }
    }

    /// Returns the pinned UI executable path if this policy is `PinnedAuthorizedExes`.
    pub fn ui_exe_path(&self) -> Option<&Path> {
        match self {
            Self::PinnedAuthorizedExes { ui_exe, .. } => Some(ui_exe.as_path()),
            Self::AllowCurrentProcessForTest | Self::AllowCurrentProcessAsCliForTest => None,
        }
    }
}

/// Verified client identity returned by [`verify_pipe_client_pre_io`] before reading/writing a byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPipeClient {
    pub pid: u32,
    pub sid: String,
    pub is_admin_token: bool,
    pub integrity_rid: u32,
    pub session_id: u32,
    pub image_path: PathBuf,
    pub client_role: PipeClientRole,
}

/// Builds the Spec 07 §2.2 strict SDDL string for `\\.\pipe\DiskPulse.Service.v1`:
/// `D:P(A;;GA;;;SY)(A;;GRGW;;;BA)(A;;GRGW;;;<allowed_sid_1>)...S:(ML;;NW;;;ME)`.
///
/// Hard constraints:
/// - Grants `GA` only to `LocalSystem (SY)` and `GRGW` to `BUILTIN\Administrators (BA)` and
///   explicitly authorized user SIDs.
/// - Never includes `Everyone (WD)`, `Users (BU)`, `Authenticated Users (AU)`, `NETWORK (NU)`,
///   or `ANONYMOUS (AN)`.
/// - Attaches `S:(ML;;NW;;;ME)` (Medium MIC `NO_WRITE_UP`) to block Low-IL / AppContainer probes.
pub fn build_service_pipe_sddl(allowed_sids: &[String]) -> Result<String, IpcError> {
    if allowed_sids.is_empty() {
        return Err(IpcError::new(
            IpcErrorCode::InvalidRequest,
            "service allowed_sids must contain at least one authorized user SID",
        ));
    }

    let mut deduped: Vec<String> = Vec::with_capacity(allowed_sids.len());
    for raw in allowed_sids {
        let trimmed = raw.trim();
        validate_windows_sid(trimmed)?;
        if trimmed.eq_ignore_ascii_case("S-1-5-18") || trimmed.eq_ignore_ascii_case("S-1-5-32-544")
        {
            continue;
        }
        if !deduped.iter().any(|s| s.eq_ignore_ascii_case(trimmed)) {
            deduped.push(trimmed.to_string());
        }
    }

    let mut sddl = String::from("D:P(A;;GA;;;SY)(A;;GRGW;;;BA)");
    for sid in &deduped {
        use std::fmt::Write as _;
        let _ = write!(&mut sddl, "(A;;GRGW;;;{sid})");
    }
    sddl.push_str("S:(ML;;NW;;;ME)");
    Ok(sddl)
}

/// Collects the current interactive user's explicit [`UserContext`] (used by tests and client calls).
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

/// Compares two Windows filesystem paths canonically (case-insensitive, stripping `\\?\` prefix).
pub fn paths_refer_to_same_exe(a: &Path, b: &Path) -> bool {
    normalize_path_for_compare(a) == normalize_path_for_compare(b)
}

fn format_normalized_path(p: &Path) -> String {
    let s = p.to_string_lossy().replace('/', "\\");
    let trimmed = s.strip_prefix(r"\\?\").unwrap_or(&s);
    trimmed.to_ascii_lowercase()
}

fn normalize_path_for_compare(p: &Path) -> String {
    let resolved = std::fs::canonicalize(p).unwrap_or_else(|_| {
        if let (Some(parent), Some(name)) = (p.parent(), p.file_name()) {
            if let Ok(canon_parent) = std::fs::canonicalize(parent) {
                return canon_parent.join(name);
            }
        }
        p.to_path_buf()
    });
    format_normalized_path(&resolved)
}

fn has_parent_dir_component(p: &Path) -> bool {
    p.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
}

fn is_metadata_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Fail-closed check for symlinks/reparse points on an executable and all of its ancestor
/// directories up to the volume root, returning the canonical normalized path on success.
fn verify_exe_and_ancestors_on_disk(p: &Path, label: &str) -> Result<String, IpcError> {
    if has_parent_dir_component(p) {
        return Err(IpcError::new(
            IpcErrorCode::AuthRejected,
            format!("{label} path contains forbidden parent directory traversal"),
        ));
    }

    let meta = std::fs::symlink_metadata(p).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::AuthRejected,
            format!("failed to inspect {label} metadata on disk (fail-closed)"),
            err.to_string(),
        )
    })?;
    if is_metadata_symlink_or_reparse(&meta) {
        return Err(IpcError::new(
            IpcErrorCode::AuthRejected,
            format!("{label} must not be a symlink or reparse point"),
        ));
    }
    if !meta.is_file() {
        return Err(IpcError::new(
            IpcErrorCode::AuthRejected,
            format!("{label} must be a regular executable file"),
        ));
    }

    // Walk every ancestor directory (including the immediate shared parent directory) up to the
    // drive root; fail closed on any metadata error or directory Junction / symlink.
    let mut cursor = p.parent();
    while let Some(dir) = cursor {
        if dir.parent().is_none() {
            break;
        }
        let dir_meta = std::fs::symlink_metadata(dir).map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::AuthRejected,
                format!(
                    "failed to inspect ancestor directory '{}' for {label} (fail-closed)",
                    dir.display()
                ),
                err.to_string(),
            )
        })?;
        if is_metadata_symlink_or_reparse(&dir_meta) {
            return Err(IpcError::new(
                IpcErrorCode::AuthRejected,
                format!(
                    "ancestor directory '{}' of {label} must not be a symlink or reparse point",
                    dir.display()
                ),
            ));
        }
        cursor = dir.parent();
    }

    let canon = std::fs::canonicalize(p).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::AuthRejected,
            format!("failed to canonicalize {label} on disk (fail-closed)"),
            err.to_string(),
        )
    })?;
    Ok(format_normalized_path(&canon))
}

fn normalized_parent_of_str(norm: &str) -> Option<String> {
    let idx = norm.rfind('\\')?;
    if idx == 0 {
        return None;
    }
    Some(norm[..idx].to_string())
}

fn is_path_symlink_or_reparse_if_exists(p: &Path) -> Result<bool, IpcError> {
    match std::fs::symlink_metadata(p) {
        Ok(meta) => Ok(is_metadata_symlink_or_reparse(&meta)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(IpcError::with_detail(
            IpcErrorCode::AuthRejected,
            format!("failed to inspect '{}' metadata (fail-closed)", p.display()),
            err.to_string(),
        )),
    }
}

fn normalized_parent_dir(p: &Path) -> Option<String> {
    let norm = normalize_path_for_compare(p);
    normalized_parent_of_str(&norm)
}

fn verify_strict_sibling_cli_exe(
    ui_exe: &Path,
    expected_cli: &Path,
    actual_image: &Path,
    verify_on_disk: bool,
) -> Result<(), IpcError> {
    if has_parent_dir_component(ui_exe)
        || has_parent_dir_component(expected_cli)
        || has_parent_dir_component(actual_image)
    {
        return Err(IpcError::new(
            IpcErrorCode::AuthRejected,
            "CLI image path contains forbidden parent directory traversal",
        ));
    }

    let expected_name_ok = expected_cli
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case(CLI_EXE_NAME));
    let actual_name_ok = actual_image
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case(CLI_EXE_NAME));
    if !expected_name_ok || !actual_name_ok {
        return Err(IpcError::new(
            IpcErrorCode::AuthRejected,
            format!(
                "CLI client image filename must be '{CLI_EXE_NAME}'; observed '{}'",
                actual_image.display()
            ),
        ));
    }

    if verify_on_disk {
        let ui_canon = verify_exe_and_ancestors_on_disk(ui_exe, "ui_exe")?;
        let expected_cli_canon =
            verify_exe_and_ancestors_on_disk(expected_cli, "expected_cli_exe")?;
        let actual_canon = verify_exe_and_ancestors_on_disk(actual_image, "client_image")?;

        let Some(ui_parent) = normalized_parent_of_str(&ui_canon) else {
            return Err(IpcError::new(
                IpcErrorCode::AuthRejected,
                "cannot resolve parent directory of pinned ui_exe",
            ));
        };
        let Some(expected_cli_parent) = normalized_parent_of_str(&expected_cli_canon) else {
            return Err(IpcError::new(
                IpcErrorCode::AuthRejected,
                "cannot resolve parent directory of expected cli_exe",
            ));
        };
        let Some(actual_parent) = normalized_parent_of_str(&actual_canon) else {
            return Err(IpcError::new(
                IpcErrorCode::AuthRejected,
                "cannot resolve parent directory of connecting CLI image",
            ));
        };

        if expected_cli_parent != ui_parent || actual_parent != ui_parent {
            return Err(IpcError::new(
                IpcErrorCode::AuthRejected,
                format!(
                    "CLI client image '{}' must reside strictly in the same directory as '{}'",
                    actual_image.display(),
                    ui_exe.display()
                ),
            ));
        }

        if actual_canon != expected_cli_canon {
            return Err(IpcError::new(
                IpcErrorCode::AuthRejected,
                format!(
                    "CLI client image mismatch: expected '{}', observed '{}'",
                    expected_cli.display(),
                    actual_image.display()
                ),
            ));
        }

        return Ok(());
    }

    if is_path_symlink_or_reparse_if_exists(ui_exe)?
        || is_path_symlink_or_reparse_if_exists(expected_cli)?
        || is_path_symlink_or_reparse_if_exists(actual_image)?
    {
        return Err(IpcError::new(
            IpcErrorCode::AuthRejected,
            "CLI client image must not be a symlink or reparse point",
        ));
    }

    let Some(ui_parent) = normalized_parent_dir(ui_exe) else {
        return Err(IpcError::new(
            IpcErrorCode::AuthRejected,
            "cannot resolve parent directory of pinned ui_exe",
        ));
    };
    let Some(expected_cli_parent) = normalized_parent_dir(expected_cli) else {
        return Err(IpcError::new(
            IpcErrorCode::AuthRejected,
            "cannot resolve parent directory of expected cli_exe",
        ));
    };
    let Some(actual_parent) = normalized_parent_dir(actual_image) else {
        return Err(IpcError::new(
            IpcErrorCode::AuthRejected,
            "cannot resolve parent directory of connecting CLI image",
        ));
    };

    if expected_cli_parent != ui_parent || actual_parent != ui_parent {
        return Err(IpcError::new(
            IpcErrorCode::AuthRejected,
            format!(
                "CLI client image '{}' must reside strictly in the same directory as '{}'",
                actual_image.display(),
                ui_exe.display()
            ),
        ));
    }

    if !paths_refer_to_same_exe(actual_image, expected_cli) {
        return Err(IpcError::new(
            IpcErrorCode::AuthRejected,
            format!(
                "CLI client image mismatch: expected '{}', observed '{}'",
                expected_cli.display(),
                actual_image.display()
            ),
        ));
    }

    Ok(())
}

/// Evaluates Pre-I/O Layer 4 image binding (lexical mode for unit tests without live files).
/// Production pipe authentication MUST call [`classify_client_image_role_on_disk`].
pub fn classify_client_image_role(
    image_path: &Path,
    image_policy: &ClientImagePolicy,
) -> Result<PipeClientRole, IpcError> {
    classify_client_image_role_with_mode(image_path, image_policy, false)
}

/// Evaluates Pre-I/O Layer 4 image binding with strict fail-closed on-disk verification
/// (`symlink_metadata` + ancestor Junction traversal + `canonicalize` on `ui_exe`,
/// `expected_cli`, `image_path`, and their shared parent directory).
pub fn classify_client_image_role_on_disk(
    image_path: &Path,
    image_policy: &ClientImagePolicy,
) -> Result<PipeClientRole, IpcError> {
    classify_client_image_role_with_mode(image_path, image_policy, true)
}

/// Internal dispatcher for [`classify_client_image_role`] and [`classify_client_image_role_on_disk`].
///
/// Hard invariants (Spec 10 §7.1):
/// - `ui_exe` receives `PipeClientRole::DesktopUi`.
/// - `cli_exe` is ONLY accepted as `PipeClientRole::HeadlessCliReadOnly` when it is named
///   `diskpulse-cli.exe`, is NOT a symlink/reparse point, and canonically resides in the exact
///   same directory as `ui_exe`.
/// - In production (`verify_on_disk == true`), `ui_exe`, `expected_cli`, `image_path`, and all of
///   their ancestor directories MUST exist as non-reparse paths and canonicalize cleanly.
/// - Any other executable or metadata/canonicalization failure is rejected with
///   `IpcErrorCode::AuthRejected`.
pub fn classify_client_image_role_with_mode(
    image_path: &Path,
    image_policy: &ClientImagePolicy,
    verify_on_disk: bool,
) -> Result<PipeClientRole, IpcError> {
    match image_policy {
        ClientImagePolicy::PinnedAuthorizedExes { ui_exe, cli_exe } => {
            if verify_on_disk {
                let actual_canon = verify_exe_and_ancestors_on_disk(image_path, "client_image")?;
                let ui_canon = verify_exe_and_ancestors_on_disk(ui_exe, "ui_exe")?;
                if actual_canon == ui_canon {
                    return Ok(PipeClientRole::DesktopUi);
                }
                if let Some(expected_cli) = cli_exe {
                    verify_strict_sibling_cli_exe(ui_exe, expected_cli, image_path, true)?;
                    return Ok(PipeClientRole::HeadlessCliReadOnly);
                }
                return Err(IpcError::new(
                    IpcErrorCode::AuthRejected,
                    format!(
                        "client image mismatch: expected '{}', observed '{}'",
                        ui_exe.display(),
                        image_path.display()
                    ),
                ));
            }

            if has_parent_dir_component(image_path) || has_parent_dir_component(ui_exe) {
                return Err(IpcError::new(
                    IpcErrorCode::AuthRejected,
                    "client image path contains forbidden parent directory traversal",
                ));
            }
            if is_path_symlink_or_reparse_if_exists(ui_exe)?
                || is_path_symlink_or_reparse_if_exists(image_path)?
            {
                return Err(IpcError::new(
                    IpcErrorCode::AuthRejected,
                    "client image must not be a symlink or reparse point",
                ));
            }
            if paths_refer_to_same_exe(image_path, ui_exe) {
                return Ok(PipeClientRole::DesktopUi);
            }
            if let Some(expected_cli) = cli_exe {
                verify_strict_sibling_cli_exe(ui_exe, expected_cli, image_path, false)?;
                return Ok(PipeClientRole::HeadlessCliReadOnly);
            }
            Err(IpcError::new(
                IpcErrorCode::AuthRejected,
                format!(
                    "client image mismatch: expected '{}', observed '{}'",
                    ui_exe.display(),
                    image_path.display()
                ),
            ))
        }
        ClientImagePolicy::AllowCurrentProcessForTest => {
            let current_exe = std::env::current_exe().map_err(|err| {
                IpcError::with_detail(
                    IpcErrorCode::AuthRejected,
                    "failed to resolve current test process executable",
                    err.to_string(),
                )
            })?;
            let matched = if verify_on_disk {
                let actual_canon = verify_exe_and_ancestors_on_disk(image_path, "client_image")?;
                let cur_canon = verify_exe_and_ancestors_on_disk(&current_exe, "current_exe")?;
                actual_canon == cur_canon
            } else {
                paths_refer_to_same_exe(image_path, &current_exe)
            };
            if !matched {
                return Err(IpcError::new(
                    IpcErrorCode::AuthRejected,
                    format!(
                        "test-mode client image mismatch: expected '{}', observed '{}'",
                        current_exe.display(),
                        image_path.display()
                    ),
                ));
            }
            Ok(PipeClientRole::DesktopUi)
        }
        ClientImagePolicy::AllowCurrentProcessAsCliForTest => {
            let current_exe = std::env::current_exe().map_err(|err| {
                IpcError::with_detail(
                    IpcErrorCode::AuthRejected,
                    "failed to resolve current test process executable",
                    err.to_string(),
                )
            })?;
            let matched = if verify_on_disk {
                let actual_canon = verify_exe_and_ancestors_on_disk(image_path, "client_image")?;
                let cur_canon = verify_exe_and_ancestors_on_disk(&current_exe, "current_exe")?;
                actual_canon == cur_canon
            } else {
                paths_refer_to_same_exe(image_path, &current_exe)
            };
            if !matched {
                return Err(IpcError::new(
                    IpcErrorCode::AuthRejected,
                    format!(
                        "test-mode CLI client image mismatch: expected '{}', observed '{}'",
                        current_exe.display(),
                        image_path.display()
                    ),
                ));
            }
            Ok(PipeClientRole::HeadlessCliReadOnly)
        }
    }
}

/// Extracts the executable path portion from an SCM `lpBinaryPathName` command line
/// (e.g. `"\"C:\\Program Files\\DiskPulse\\DiskPulseSvc.exe\" --service"` -> `C:\...\DiskPulseSvc.exe`).
pub fn extract_exe_path_from_scm_command_line(cmd_line: &str) -> PathBuf {
    let trimmed = cmd_line.trim();
    if let Some(after_quote) = trimmed.strip_prefix('"') {
        if let Some(end_quote) = after_quote.find('"') {
            return PathBuf::from(&after_quote[..end_quote]);
        }
    }
    if let Some(idx) = trimmed.to_ascii_lowercase().find(".exe") {
        let end = idx + 4;
        return PathBuf::from(trimmed[..end].trim());
    }
    PathBuf::from(trimmed.split_whitespace().next().unwrap_or(trimmed))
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
    use windows::Win32::Security::{
        GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TokenElevation,
        TokenGroups, TokenIntegrityLevel, TokenSessionId, TokenUser, PSID, TOKEN_ELEVATION,
        TOKEN_GROUPS, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER,
    };
    use windows::Win32::System::Memory::{
        SetProcessWorkingSetSizeEx, SETPROCESSWORKINGSETSIZEEX_FLAGS,
    };
    use windows::Win32::System::Pipes::GetNamedPipeClientProcessId;
    use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
    use windows::Win32::System::Threading::{
        GetCurrentProcess, GetExitCodeProcess, GetProcessTimes, OpenProcess, OpenProcessToken,
        QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };

    use super::{classify_client_image_role_on_disk, ClientImagePolicy, VerifiedPipeClient};

    /// Minimum required integrity level RID (`SECURITY_MANDATORY_MEDIUM_RID = 0x2000`).
    pub const SECURITY_MANDATORY_MEDIUM_RID_VALUE: u32 = 0x0000_2000;
    const SE_GROUP_ENABLED_FLAG: u32 = 0x0000_0004;
    const SE_GROUP_USE_FOR_DENY_ONLY_FLAG: u32 = 0x0000_0010;

    /// RAII wrapper for a Win32 `HANDLE` that closes cleanly on drop.
    #[derive(Debug)]
    pub struct OwnedHandle(HANDLE);

    // SAFETY: Win32 kernel handles (process, pipe, event, token) are process-wide kernel object
    // references safe to move across threads when exclusively owned.
    unsafe impl Send for OwnedHandle {}
    unsafe impl Sync for OwnedHandle {}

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

        /// Attempts to terminate a process handle (requires `PROCESS_TERMINATE`).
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

    /// Opens a process with `SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION`.
    pub fn open_process_for_watch(pid: u32) -> Result<OwnedHandle, IpcError> {
        let access = PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION;
        let handle = unsafe { OpenProcess(access, false, pid) }.map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::AuthRejected,
                format!("failed to open process {pid} for verification"),
                err.to_string(),
            )
        })?;
        unsafe { OwnedHandle::from_raw(handle) }.ok_or_else(|| {
            IpcError::new(
                IpcErrorCode::AuthRejected,
                format!("OpenProcess({pid}) returned invalid handle"),
            )
        })
    }

    /// Opens a process with `PROCESS_TERMINATE | SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION`.
    pub fn open_process_for_wait(pid: u32) -> Result<OwnedHandle, IpcError> {
        let access = PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE;
        let handle = unsafe { OpenProcess(access, false, pid) }.map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InternalError,
                format!("failed to open process {pid}"),
                err.to_string(),
            )
        })?;
        unsafe { OwnedHandle::from_raw(handle) }.ok_or_else(|| {
            IpcError::new(
                IpcErrorCode::InternalError,
                format!("OpenProcess({pid}) returned invalid handle"),
            )
        })
    }

    /// Queries the 64-bit `CreationTime` FILETIME for an open process handle.
    pub fn query_handle_creation_time(handle: HANDLE) -> Result<u64, IpcError> {
        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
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
        let handle = unsafe { GetCurrentProcess() };
        query_handle_creation_time(handle)
    }

    fn sid_ptr_to_string(psid: PSID) -> Result<String, IpcError> {
        let mut sid_pwstr = PWSTR::null();
        // SAFETY: `psid` is a valid Win32 SID pointer alive during this call.
        unsafe { ConvertSidToStringSidW(psid, &mut sid_pwstr) }.map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::AuthRejected,
                "ConvertSidToStringSidW failed",
                err.to_string(),
            )
        })?;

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

    fn open_process_token_query(process_handle: HANDLE) -> Result<OwnedHandle, IpcError> {
        let mut raw_token = HANDLE::default();
        unsafe { OpenProcessToken(process_handle, TOKEN_QUERY, &mut raw_token) }.map_err(
            |err| {
                IpcError::with_detail(
                    IpcErrorCode::AuthRejected,
                    "OpenProcessToken failed",
                    err.to_string(),
                )
            },
        )?;
        unsafe { OwnedHandle::from_raw(raw_token) }.ok_or_else(|| {
            IpcError::new(
                IpcErrorCode::AuthRejected,
                "OpenProcessToken returned invalid handle",
            )
        })
    }

    fn query_token_variable_info(
        token: HANDLE,
        class: windows::Win32::Security::TOKEN_INFORMATION_CLASS,
        min_bytes: usize,
        label: &str,
    ) -> Result<Vec<u8>, IpcError> {
        let mut needed_len: u32 = 0;
        let probe = unsafe { GetTokenInformation(token, class, None, 0, &mut needed_len) };
        if let Err(err) = probe {
            if err.code() != ERROR_INSUFFICIENT_BUFFER.to_hresult() || needed_len == 0 {
                return Err(IpcError::with_detail(
                    IpcErrorCode::AuthRejected,
                    format!("GetTokenInformation({label}) size probe failed"),
                    err.to_string(),
                ));
            }
        }
        if (needed_len as usize) < min_bytes {
            return Err(IpcError::new(
                IpcErrorCode::AuthRejected,
                format!("GetTokenInformation({label}) returned undersized length {needed_len}"),
            ));
        }

        let mut buf = vec![0u8; needed_len as usize];
        unsafe {
            GetTokenInformation(
                token,
                class,
                Some(buf.as_mut_ptr().cast()),
                needed_len,
                &mut needed_len,
            )
        }
        .map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::AuthRejected,
                format!("GetTokenInformation({label}) failed"),
                err.to_string(),
            )
        })?;
        if (needed_len as usize) < min_bytes {
            return Err(IpcError::new(
                IpcErrorCode::AuthRejected,
                format!("GetTokenInformation({label}) populated undersized length {needed_len}"),
            ));
        }
        Ok(buf)
    }

    /// Queries the primary token user SID of an open process handle.
    pub fn query_handle_token_sid(process_handle: HANDLE) -> Result<String, IpcError> {
        let token = open_process_token_query(process_handle)?;
        query_token_user_sid(token.raw())
    }

    fn query_token_user_sid(token: HANDLE) -> Result<String, IpcError> {
        let buf = query_token_variable_info(
            token,
            TokenUser,
            std::mem::size_of::<TOKEN_USER>(),
            "TokenUser",
        )?;
        // SAFETY: `buf` starts with a populated `TOKEN_USER`.
        let token_user = unsafe { ptr::read_unaligned(buf.as_ptr().cast::<TOKEN_USER>()) };
        sid_ptr_to_string(token_user.User.Sid)
    }

    fn query_token_is_active_admin(token: HANDLE) -> Result<bool, IpcError> {
        let buf = query_token_variable_info(
            token,
            TokenGroups,
            std::mem::size_of::<u32>(),
            "TokenGroups",
        )?;
        // SAFETY: `buf` begins with `TOKEN_GROUPS` header (`GroupCount: u32`, followed by array).
        let groups_hdr = unsafe { ptr::read_unaligned(buf.as_ptr().cast::<TOKEN_GROUPS>()) };
        let count = groups_hdr.GroupCount as usize;
        let first_ptr = std::ptr::addr_of!(groups_hdr.Groups);
        let groups_offset = (first_ptr as usize) - (&groups_hdr as *const TOKEN_GROUPS as usize);
        let entry_size = std::mem::size_of::<windows::Win32::Security::SID_AND_ATTRIBUTES>();
        let required = groups_offset.saturating_add(count.saturating_mul(entry_size));
        if buf.len() < required {
            return Err(IpcError::new(
                IpcErrorCode::AuthRejected,
                "TokenGroups buffer shorter than declared GroupCount",
            ));
        }

        let base = unsafe { buf.as_ptr().add(groups_offset) }
            .cast::<windows::Win32::Security::SID_AND_ATTRIBUTES>();
        for idx in 0..count {
            // SAFETY: `idx < count` and `buf.len() >= required`.
            let attr = unsafe { ptr::read_unaligned(base.add(idx)) };
            let enabled = (attr.Attributes & SE_GROUP_ENABLED_FLAG) != 0;
            let deny_only = (attr.Attributes & SE_GROUP_USE_FOR_DENY_ONLY_FLAG) != 0;
            if !enabled || deny_only {
                continue;
            }
            if let Ok(sid_str) = sid_ptr_to_string(attr.Sid) {
                if sid_str.eq_ignore_ascii_case("S-1-5-32-544") {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn query_token_integrity_rid(token: HANDLE) -> Result<u32, IpcError> {
        let buf = query_token_variable_info(
            token,
            TokenIntegrityLevel,
            std::mem::size_of::<TOKEN_MANDATORY_LABEL>(),
            "TokenIntegrityLevel",
        )?;
        let label = unsafe { ptr::read_unaligned(buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()) };
        let psid = label.Label.Sid;
        if psid.0.is_null() {
            return Err(IpcError::new(
                IpcErrorCode::AuthRejected,
                "TokenIntegrityLevel returned null SID",
            ));
        }
        // SAFETY: `psid` points inside `buf` and is a valid SID.
        let sub_count = unsafe { *GetSidSubAuthorityCount(psid) };
        if sub_count == 0 {
            return Err(IpcError::new(
                IpcErrorCode::AuthRejected,
                "TokenIntegrityLevel SID has 0 sub-authorities",
            ));
        }
        // SAFETY: `sub_count - 1` is within valid sub-authority bounds.
        let rid = unsafe { *GetSidSubAuthority(psid, u32::from(sub_count - 1)) };
        Ok(rid)
    }

    fn query_token_session_id(token: HANDLE) -> Result<u32, IpcError> {
        let mut session_id: u32 = 0;
        let mut out_len: u32 = 0;
        unsafe {
            GetTokenInformation(
                token,
                TokenSessionId,
                Some((&mut session_id as *mut u32).cast()),
                std::mem::size_of::<u32>() as u32,
                &mut out_len,
            )
        }
        .map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::AuthRejected,
                "GetTokenInformation(TokenSessionId) failed",
                err.to_string(),
            )
        })?;
        Ok(session_id)
    }

    fn query_handle_image_path(handle: HANDLE, pid: u32) -> Result<PathBuf, IpcError> {
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        unsafe {
            QueryFullProcessImageNameW(
                handle,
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
        Ok(PathBuf::from(os))
    }

    /// Queries the current process's user SID string.
    pub fn query_current_process_sid() -> Result<String, IpcError> {
        let handle = unsafe { GetCurrentProcess() };
        query_handle_token_sid(handle)
    }

    /// Queries both `CreationTime` and primary token user SID from a single `OpenProcess` handle.
    pub fn query_process_creation_and_sid(pid: u32) -> Result<(u64, String), IpcError> {
        let handle = open_process_for_watch(pid)?;
        let creation_ft = query_handle_creation_time(handle.raw())?;
        let sid = query_handle_token_sid(handle.raw())?;
        Ok((creation_ft, sid))
    }

    /// Returns `true` if the current process runs with an elevated token.
    pub fn is_current_process_elevated() -> bool {
        let proc_handle = unsafe { GetCurrentProcess() };
        let Ok(token) = open_process_token_query(proc_handle) else {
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
    pub fn try_query_process_image_path(pid: u32) -> Result<Option<PathBuf>, IpcError> {
        let raw_handle = match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        {
            Ok(h) => h,
            Err(err) => {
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
        let Some(handle) = (unsafe { OwnedHandle::from_raw(raw_handle) }) else {
            return Ok(None);
        };
        Ok(Some(query_handle_image_path(handle.raw(), pid)?))
    }

    /// Enforces Spec 07 §2.2 Pre-I/O Layers 1–4 on a newly connected server Named Pipe handle
    /// BEFORE reading or writing a single byte:
    /// 1. Client PID + TokenUser SID in `allowed_sids` OR active non-restricted `BUILTIN\Administrators`
    /// 2. Integrity level RID >= `SECURITY_MANDATORY_MEDIUM_RID (0x2000)`
    /// 3. Session isolation: Session 0 only allowed for `LocalSystem (S-1-5-18)`
    /// 4. Client executable image verification via `ClientImagePolicy`.
    pub fn verify_pipe_client_pre_io(
        pipe_handle: HANDLE,
        allowed_sids: &[String],
        image_policy: &ClientImagePolicy,
        pinned_client_pid: Option<(u32, u64)>,
    ) -> Result<VerifiedPipeClient, IpcError> {
        let mut actual_pid: u32 = 0;
        unsafe { GetNamedPipeClientProcessId(pipe_handle, &mut actual_pid) }.map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::AuthRejected,
                "GetNamedPipeClientProcessId failed",
                err.to_string(),
            )
        })?;
        if actual_pid == 0 {
            return Err(IpcError::new(
                IpcErrorCode::AuthRejected,
                "GetNamedPipeClientProcessId returned 0",
            ));
        }

        let proc_handle = open_process_for_watch(actual_pid)?;

        if let Some((expected_pid, expected_ft)) = pinned_client_pid {
            if actual_pid != expected_pid {
                return Err(IpcError::new(
                    IpcErrorCode::AuthRejected,
                    format!("client PID mismatch: expected {expected_pid}, actual {actual_pid}"),
                ));
            }
            let actual_ft = query_handle_creation_time(proc_handle.raw())?;
            if actual_ft != expected_ft {
                return Err(IpcError::new(
                    IpcErrorCode::AuthRejected,
                    format!(
                        "client CreationTime mismatch for PID {actual_pid}: expected {expected_ft}, actual {actual_ft}"
                    ),
                ));
            }
        }

        let token = open_process_token_query(proc_handle.raw())?;

        // Layer 1: SID in allowed_sids OR active non-filtered Administrator token.
        let actual_sid = query_token_user_sid(token.raw())?;
        let is_admin_token = query_token_is_active_admin(token.raw())?;
        let sid_allowed = allowed_sids
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&actual_sid));
        if !sid_allowed && !is_admin_token {
            return Err(IpcError::new(
                IpcErrorCode::AuthRejected,
                format!("client SID '{actual_sid}' (PID {actual_pid}) is not authorized"),
            ));
        }

        // Layer 2: Mandatory Integrity Level >= Medium (0x2000).
        let integrity_rid = query_token_integrity_rid(token.raw())?;
        if integrity_rid < SECURITY_MANDATORY_MEDIUM_RID_VALUE {
            return Err(IpcError::new(
                IpcErrorCode::AuthRejected,
                format!("client integrity level RID 0x{integrity_rid:X} is below Medium (0x2000)"),
            ));
        }

        // Layer 3: Session 0 isolation (reject non-SYSTEM accounts in Session 0).
        let session_id = query_token_session_id(token.raw())?;
        if session_id == 0 && !actual_sid.eq_ignore_ascii_case("S-1-5-18") {
            return Err(IpcError::new(
                IpcErrorCode::AuthRejected,
                format!("Session 0 non-SYSTEM client '{actual_sid}' (PID {actual_pid}) rejected"),
            ));
        }

        // Layer 4: Client executable image path binding & role assignment (fail-closed on-disk).
        let image_path = query_handle_image_path(proc_handle.raw(), actual_pid)?;
        let client_role = classify_client_image_role_on_disk(&image_path, image_policy)?;

        Ok(VerifiedPipeClient {
            pid: actual_pid,
            sid: actual_sid,
            is_admin_token,
            integrity_rid,
            session_id,
            image_path,
            client_role,
        })
    }

    /// Queries the current process Working Set size in bytes via Win32 `GetProcessMemoryInfo`.
    pub fn query_current_process_working_set_bytes() -> Result<u64, IpcError> {
        let mut pmc = PROCESS_MEMORY_COUNTERS {
            cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            ..Default::default()
        };
        // SAFETY: `GetCurrentProcess` returns a valid pseudo-handle and `pmc` is properly sized.
        unsafe {
            GetProcessMemoryInfo(
                GetCurrentProcess(),
                &mut pmc,
                std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            )
        }
        .map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InternalError,
                "GetProcessMemoryInfo failed",
                err.to_string(),
            )
        })?;
        Ok(pmc.WorkingSetSize as u64)
    }

    /// Trims unused committed pages from the current process Working Set back to Windows OS
    /// via `SetProcessWorkingSetSizeEx(GetCurrentProcess(), usize::MAX, usize::MAX, 0)`.
    pub fn trim_current_process_working_set() -> bool {
        // SAFETY: Passing `usize::MAX` (`(SIZE_T)-1`) for min & max instructs Windows to trim
        // the working set without changing hard limits.
        unsafe {
            SetProcessWorkingSetSizeEx(
                GetCurrentProcess(),
                usize::MAX,
                usize::MAX,
                SETPROCESSWORKINGSETSIZEEX_FLAGS(0),
            )
        }
        .is_ok()
    }
}

#[cfg(not(windows))]
mod imp {
    use std::path::PathBuf;

    use core_protocol::{is_valid_sid_syntax, IpcError, IpcErrorCode};

    #[derive(Debug)]
    pub struct OwnedHandle;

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

    pub fn query_current_process_working_set_bytes() -> Result<u64, IpcError> {
        Ok(0)
    }

    pub fn trim_current_process_working_set() -> bool {
        false
    }
}

pub use imp::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_sddl_enforces_sy_ba_allowed_sids_and_medium_mic() {
        let user_sid = "S-1-5-21-3623811015-3361044348-30300820-1013";
        let user_sid_2 = "S-1-5-21-3623811015-3361044348-30300820-1014";
        let sddl = build_service_pipe_sddl(&[
            user_sid.to_string(),
            user_sid.to_string(),
            user_sid_2.to_string(),
        ])
        .unwrap();

        assert_eq!(
            sddl,
            format!(
                "D:P(A;;GA;;;SY)(A;;GRGW;;;BA)(A;;GRGW;;;{user_sid})(A;;GRGW;;;{user_sid_2})S:(ML;;NW;;;ME)"
            )
        );
        for forbidden in ["WD", "BU", "AU", "NU", "AN"] {
            assert!(
                !sddl.contains(&format!(";;;{forbidden})")),
                "SDDL must not contain forbidden trustee {forbidden}: {sddl}"
            );
        }
        assert!(build_service_pipe_sddl(&[]).is_err());
    }

    #[test]
    fn extracts_exe_path_from_scm_command_lines() {
        assert_eq!(
            extract_exe_path_from_scm_command_line(
                r#""C:\Program Files\DiskPulse\DiskPulseSvc.exe" --service"#
            ),
            PathBuf::from(r"C:\Program Files\DiskPulse\DiskPulseSvc.exe")
        );
        assert_eq!(
            extract_exe_path_from_scm_command_line(r"D:\Portable\DiskPulseSvc.exe --service"),
            PathBuf::from(r"D:\Portable\DiskPulseSvc.exe")
        );
    }

    #[cfg(windows)]
    #[test]
    fn process_working_set_query_and_trim_succeed() {
        let ws = query_current_process_working_set_bytes().unwrap();
        assert!(ws > 0);
        let _ = trim_current_process_working_set();
    }

    #[test]
    fn e65a_classify_client_image_role_enforces_strict_sibling_cli_binding() {
        let ui_exe = PathBuf::from(r"C:\Portable\DiskPulse\diskpulse.exe");
        let sibling_cli = PathBuf::from(r"C:\Portable\DiskPulse\diskpulse-cli.exe");
        let policy = ClientImagePolicy::pinned_ui_and_sibling_cli(ui_exe.clone());

        // 1. Exact UI exe gets DesktopUi role (case-insensitive on Windows).
        assert_eq!(
            classify_client_image_role(Path::new(r"c:\portable\diskpulse\DISKPULSE.EXE"), &policy)
                .unwrap(),
            PipeClientRole::DesktopUi
        );

        // 2. Strictly co-located sibling diskpulse-cli.exe gets HeadlessCliReadOnly role.
        assert_eq!(
            classify_client_image_role(&sibling_cli, &policy).unwrap(),
            PipeClientRole::HeadlessCliReadOnly
        );

        // 3. CLI exe in a different directory MUST be rejected even if named diskpulse-cli.exe.
        let other_dir_cli = PathBuf::from(r"D:\Untrusted\diskpulse-cli.exe");
        let err_other_dir = classify_client_image_role(&other_dir_cli, &policy).unwrap_err();
        assert_eq!(err_other_dir.code, IpcErrorCode::AuthRejected);

        // 4. Misconfigured policy pointing cli_exe outside ui_exe's directory MUST fail closed!
        let forged_policy = ClientImagePolicy::PinnedAuthorizedExes {
            ui_exe: ui_exe.clone(),
            cli_exe: Some(other_dir_cli.clone()),
        };
        let err_forged_dir =
            classify_client_image_role(&other_dir_cli, &forged_policy).unwrap_err();
        assert_eq!(err_forged_dir.code, IpcErrorCode::AuthRejected);

        // 5. Same directory but wrong filename MUST fail closed even if configured as cli_exe!
        let wrong_name_same_dir = PathBuf::from(r"C:\Portable\DiskPulse\rogue.exe");
        let forged_name_policy = ClientImagePolicy::PinnedAuthorizedExes {
            ui_exe: ui_exe.clone(),
            cli_exe: Some(wrong_name_same_dir.clone()),
        };
        let err_wrong_name =
            classify_client_image_role(&wrong_name_same_dir, &forged_name_policy).unwrap_err();
        assert_eq!(err_wrong_name.code, IpcErrorCode::AuthRejected);

        // 6. Parent directory traversal in CLI path MUST fail closed!
        let traversal_cli = PathBuf::from(r"C:\Portable\DiskPulse\..\Evil\diskpulse-cli.exe");
        let err_traversal = classify_client_image_role(&traversal_cli, &policy).unwrap_err();
        assert_eq!(err_traversal.code, IpcErrorCode::AuthRejected);

        // 7. When cli_exe is None (ui_only), sibling diskpulse-cli.exe MUST be rejected!
        let ui_only = ClientImagePolicy::pinned_ui_only(ui_exe);
        let err_disabled = classify_client_image_role(&sibling_cli, &ui_only).unwrap_err();
        assert_eq!(err_disabled.code, IpcErrorCode::AuthRejected);
    }

    #[test]
    fn p1_4_classify_client_image_role_on_disk_is_fail_closed_and_blocks_reparse_ancestors() {
        let unique = format!(
            "diskpulse-p1-4-svc-sec-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let root = std::env::temp_dir().join(unique);
        let real_bin = root.join("real_bin");
        std::fs::create_dir_all(&real_bin).unwrap();
        let ui_exe = real_bin.join("diskpulse.exe");
        let cli_exe = real_bin.join("diskpulse-cli.exe");
        std::fs::write(&ui_exe, b"MZ-ui").unwrap();
        std::fs::write(&cli_exe, b"MZ-cli").unwrap();

        let policy = ClientImagePolicy::pinned_ui_and_sibling_cli(ui_exe.clone());

        // 1. Real on-disk ui_exe and sibling cli_exe pass on-disk verification.
        assert_eq!(
            classify_client_image_role_on_disk(&ui_exe, &policy).unwrap(),
            PipeClientRole::DesktopUi
        );
        assert_eq!(
            classify_client_image_role_on_disk(&cli_exe, &policy).unwrap(),
            PipeClientRole::HeadlessCliReadOnly
        );

        // 2. Non-existent paths MUST fail closed (NOT silently succeed via lexical fallback).
        let missing_ui = root.join("missing").join("diskpulse.exe");
        let missing_policy = ClientImagePolicy::pinned_ui_and_sibling_cli(missing_ui.clone());
        let err_missing =
            classify_client_image_role_on_disk(&missing_ui, &missing_policy).unwrap_err();
        assert_eq!(err_missing.code, IpcErrorCode::AuthRejected);

        // 3. Shared parent directory that is a Junction MUST fail closed for BOTH ui_exe and cli_exe!
        #[cfg(windows)]
        {
            let linked_bin = root.join("linked_bin");
            core_actions::create_junction(&linked_bin, &real_bin).unwrap();
            let linked_ui = linked_bin.join("diskpulse.exe");
            let linked_cli = linked_bin.join("diskpulse-cli.exe");
            let linked_policy = ClientImagePolicy::pinned_ui_and_sibling_cli(linked_ui.clone());

            let err_ui_junc =
                classify_client_image_role_on_disk(&linked_ui, &linked_policy).unwrap_err();
            assert_eq!(err_ui_junc.code, IpcErrorCode::AuthRejected);

            let err_cli_junc =
                classify_client_image_role_on_disk(&linked_cli, &linked_policy).unwrap_err();
            assert_eq!(err_cli_junc.code, IpcErrorCode::AuthRejected);

            let _ = std::fs::remove_dir(&linked_bin);
        }

        let _ = std::fs::remove_dir_all(&root);
    }
}
