//! MSIX / Store package native relocation feasibility probe & dual-gate execution (`E5.5b`,
//! Spec 09 §9).
//!
//! Core engineering honesty invariants:
//! - `diskpulse.exe` and `diskpulse-helper.exe` are **unpackaged Win32 portable** binaries without
//!   an MSIX `<rescap:Capability Name="packageManagement" />` package identity. Windows may allow
//!   or restrict `PackageManager.MovePackageToVolumeAsync` depending on OS build, token elevation,
//!   same-user vs cross-account UAC, or `LocalSystem` service context.
//! - **Never assume success** prior to runtime probing, and **NEVER weaken** `PathGuard` hard
//!   blacklists on `C:\Program Files\WindowsApps` or `%LOCALAPPDATA%\Packages` for `Delete`,
//!   `Junction`, or `Compress`.
//! - **Gate A (`ReadyElevatedSameUser`)**: same-user elevated Helper (`helper_sid == user_sid`)
//!   with passing WinRT `PackageManager` probe may initialize missing NTFS `PackageVolume` (only
//!   after explicit `confirm_add_msix_package_volume`) and move non-system third-party packages
//!   via `MovePackageToVolumeAsync(package_full_name, DeploymentOptions::None, target_volume)`
//!   forwarding `DeploymentProgress`, with full `relocation_records` rollback support.
//! - **Gate B (`BlockedByUnpackagedIdentity` / `BlockedCrossAccountOrService` /
//!   `RequiresSameUserElevation`)**: honestly explains the runtime block, preserves enumerated
//!   movable MSIX packages & target volume free space, and guides the user to Windows Settings
//!   (`ms-settings:appsfeatures`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::Mutex;

use core_protocol::CancelToken;
use serde::{Deserialize, Serialize};

use crate::error::ActionError;
use crate::guardrails::verify_local_fixed_ntfs_volume;
use crate::quarantine::VolumeProbe;
use crate::ActionProgress;

/// Hardcoded Windows Settings URI for Gate B honest fallback (Spec 09 §9.2).
pub const MSIX_FALLBACK_SETTINGS_URI: &str = "ms-settings:appsfeatures";
/// Explicit confirmation key required before calling `PackageManager::AddPackageVolumeAsync`
/// on an uninitialized local fixed NTFS drive (Spec 09 §9.2).
pub const CONFIRM_ADD_MSIX_PACKAGE_VOLUME: &str = "confirm_add_msix_package_volume";
/// Explicit confirmation key required before calling `PackageManager::MovePackageToVolumeAsync`
/// (Spec 09 §9.2).
pub const CONFIRM_MSIX_VOLUME_MOVE: &str = "confirm_msix_volume_move";
/// Free-space safety headroom (10% above estimated package size) on target NTFS volume.
pub const MSIX_MOVE_FREE_SPACE_MARGIN_PERCENT: u64 = 10;

/// Win32 / WinRT `E_ACCESSDENIED` (`0x80070005`).
pub const HRESULT_E_ACCESSDENIED: i32 = 0x8007_0005_u32 as i32;
/// Win32 `APPMODEL_ERROR_NO_PACKAGE` mapped to HRESULT (`HRESULT_FROM_WIN32(15700) = 0x80073D54`).
pub const HRESULT_APPMODEL_ERROR_NO_PACKAGE: i32 = 0x8007_3D54_u32 as i32;
/// WinRT `E_ILLEGAL_METHOD_CALL` (`0x8000000E`).
pub const HRESULT_E_ILLEGAL_METHOD_CALL: i32 = 0x8000_000E_u32 as i32;

/// Honest user-facing Gate B message when Windows blocks unpackaged Win32 portable binaries.
pub const MSIX_UNPACKAGED_FALLBACK_GUIDANCE: &str =
    "Windows 限制无包身份便携程序直接移动应用商店包；已保留可移动应用列表与目标盘余量，请点击打开系统「应用和功能」(ms-settings:appsfeatures) 执行原生「移动」。";
/// Honest message when active backend is `LocalSystem` (`DiskPulseSvc.exe`) or cross-account UAC.
pub const MSIX_CROSS_ACCOUNT_FALLBACK_GUIDANCE: &str =
    "当前特权后端运行于 LocalSystem 哨兵服务或跨账号管理员上下文（令牌 SID 与当前登录用户不一致），已拒绝执行以防操作错误用户包；请改用同账号提权助手，或前往系统「应用和功能」(ms-settings:appsfeatures) 执行原生「移动」。";
/// Honest message when UI is running unprivileged and has not yet launched same-user Helper.
pub const MSIX_ELEVATION_REQUIRED_GUIDANCE: &str =
    "移动应用商店包需要拉起与当前登录账号一致的管理员提权助手（运行时二次校验同账号 SID）；若系统限制无包身份便携程序调用 WinRT 部署接口，将自动降级至系统「应用和功能」(ms-settings:appsfeatures) 指引。";
/// Honest message when Gate A is ready in same-user elevated context.
pub const MSIX_READY_GUIDANCE: &str =
    "当前同账号提权助手已通过 WinRT PackageManager 运行时可行性验证，支持受控试点迁移并在迁移台账中一键迁回系统卷。";

/// Maximum legal length of a Windows `PackageFullName`.
pub const MAX_MSIX_PACKAGE_FULL_NAME_LEN: usize = 255;

/// Runtime portable feasibility status returned by `probe_msix_relocation` (Spec 09 §9.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MsixCapabilityStatus {
    /// Same-user elevated Helper (or same-user elevated process) passed WinRT deployment probe.
    ReadyElevatedSameUser,
    /// Normal-privilege UI; requires launching a same-user elevated Helper (`helper_sid == user_sid`).
    RequiresSameUserElevation,
    /// Active privileged backend is `LocalSystem` (`DiskPulseSvc.exe`) or cross-account admin UAC
    /// (`helper_sid != user_sid`); execution is unconditionally rejected.
    BlockedCrossAccountOrService,
    /// OS rejected unpackaged portable identity (`E_ACCESSDENIED` / `APPMODEL_ERROR_NO_PACKAGE` /
    /// `E_ILLEGAL_METHOD_CALL`); locked to read-only probe + `ms-settings:appsfeatures` guidance.
    BlockedByUnpackagedIdentity,
}

/// Execution context of the current / connected backend used to evaluate MSIX feasibility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MsixRuntimeBackendContext {
    /// Normal-privilege UI without an active elevated same-user Helper.
    NormalUnprivilegedUi,
    /// Elevated process or Helper whose token SID matches the interactive user's SID.
    ElevatedSameUser { user_sid: String },
    /// Elevated Helper running under a different administrator account (`helper_sid != client_sid`).
    CrossAccountElevated {
        client_sid: String,
        helper_sid: String,
    },
    /// Resident `DiskPulseSvc.exe` running under `LocalSystem` (`S-1-5-18`).
    WindowsServiceLocalSystem,
}

impl MsixRuntimeBackendContext {
    /// Returns `true` strictly when executing in an elevated same-user token context.
    #[inline]
    pub fn is_elevated_same_user(&self) -> bool {
        matches!(self, Self::ElevatedSameUser { .. })
    }
}

/// Mirror of `Windows.ApplicationModel.PackageSignatureKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MsixSignatureKind {
    #[default]
    None,
    Developer,
    Enterprise,
    Store,
    System,
    Unknown,
}

/// Reason why a package was excluded from user-movable MSIX candidates (Spec 09 §9.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MsixPackageFilterReason {
    InboxStore,
    SystemSignature,
    Framework,
    ResourcePackage,
    OptionalPackage,
    NonRemovable,
    SystemPackageNamePrefix,
    SystemWindowsAppsPath,
}

/// Single Windows `PackageVolume` or uninitialized local fixed NTFS candidate drive (Spec 09 §9.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MsixPackageVolumeInfo {
    /// WinRT `PackageVolume.Name` (empty for uninitialized NTFS fixed drive candidates).
    pub name: String,
    /// Mount point path (e.g. `"C:\\"` or `"D:\\"`).
    pub mount_point: String,
    /// Canonical uppercase volume letter (e.g. `"C:"`, `"D:"`).
    pub volume_letter: String,
    /// Package store root path (e.g. `"D:\\WindowsApps"` or empty if uninitialized).
    pub package_store_path: String,
    pub is_system_volume: bool,
    pub is_offline: bool,
    pub supports_hard_links: bool,
    /// `true` when already registered in Windows `PackageManager::FindPackageVolumes()`.
    /// `false` when surfaced as an uninitialized local fixed NTFS candidate requiring
    /// `AddPackageVolumeAsync` + `confirm_add_msix_package_volume`.
    pub is_registered_package_volume: bool,
    pub is_ntfs_local_fixed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub free_bytes: Option<u64>,
}

/// Lightweight hint bridged from `core_rules::InstalledSoftwareInventory.appx_packages` and the
/// scanned `DirectoryTree` (keeps `core-actions` independent of `core-rules`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MsixInventoryHint {
    pub package_full_name: String,
    pub package_name: String,
    pub package_family_name: String,
    pub is_inbox_store: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_location: Option<String>,
    #[serde(default)]
    pub estimated_bytes: u64,
}

/// Raw package metadata obtained from WinRT `PackageManager` or merged inventory hints prior to
/// system/framework/non-removable filtering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MsixRawPackageInfo {
    pub package_full_name: String,
    pub package_name: String,
    pub package_family_name: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher_display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_letter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_name: Option<String>,
    #[serde(default)]
    pub signature_kind: MsixSignatureKind,
    #[serde(default)]
    pub is_framework: bool,
    #[serde(default)]
    pub is_resource_package: bool,
    #[serde(default)]
    pub is_optional: bool,
    #[serde(default)]
    pub is_non_removable: bool,
    #[serde(default)]
    pub is_inbox_store: bool,
    #[serde(default)]
    pub is_stub: bool,
    #[serde(default)]
    pub estimated_bytes: u64,
}

/// Filtered user-movable third-party Store / MSIX package surfaced by `probe_msix_relocation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MsixMovablePackageInfo {
    pub package_full_name: String,
    pub package_name: String,
    pub package_family_name: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher_display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_volume: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_volume_name: Option<String>,
    pub signature_kind: MsixSignatureKind,
    pub estimated_bytes: u64,
    pub is_on_system_volume: bool,
}

/// Complete read-only probe report returned by `probe_msix_relocation` (Spec 09 §9.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MsixRelocationProbeReport {
    pub capability_status: MsixCapabilityStatus,
    pub capability_reason: String,
    pub can_execute_native_move: bool,
    pub fallback_settings_uri: String,
    pub fallback_guidance: String,
    pub volumes: Vec<MsixPackageVolumeInfo>,
    pub movable_packages: Vec<MsixMovablePackageInfo>,
    pub filtered_out_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hresult_code: Option<i32>,
    pub warnings: Vec<String>,
}

/// Structured request payload for `CommandTemplate::MsixMovePackage` and `execute_msix_move_with`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MsixMoveRequest {
    pub package_full_name: String,
    /// Canonical target drive letter (e.g. `"D:"`) or mount point (e.g. `"D:\\"`).
    pub target_volume: String,
    /// When `true`, allows initializing an uninitialized local fixed NTFS drive via
    /// `PackageManager::AddPackageVolumeAsync` (must only be set after explicit
    /// `confirm_add_msix_package_volume`).
    #[serde(default)]
    pub add_package_volume_if_missing: bool,
    /// When `true` (only valid with `dry_run = true`), verifies same-user elevation + WinRT
    /// `PackageManager` availability inside Helper without mutating any package or volume.
    #[serde(default)]
    pub probe_only: bool,
}

/// Result returned after moving an MSIX package to a target `PackageVolume`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MsixMoveOutcome {
    pub package_full_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_volume: Option<String>,
    pub target_volume: String,
    pub target_volume_name: String,
    pub added_package_volume: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_install_location: Option<String>,
    pub progress_events: u32,
}

/// Persisted `relocation_records.before_state_json` snapshot for `RelocationKind::MsixMove`
/// enabling one-click rollback to the original package volume (Spec 09 §9.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MsixBeforeState {
    pub package_full_name: String,
    pub package_family_name: String,
    pub display_name: String,
    pub source_volume: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_volume_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_install_location: Option<String>,
    pub estimated_bytes: u64,
}

/// Persisted `relocation_records.after_state_json` snapshot for `RelocationKind::MsixMove`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MsixAfterState {
    pub target_volume: String,
    pub target_volume_name: String,
    pub added_package_volume: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_install_location: Option<String>,
    pub moved_at_ms: i64,
}

/// Structured error returned by [`MsixRuntime`] implementations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MsixRuntimeError {
    pub operation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hresult: Option<i32>,
    pub message: String,
}

impl MsixRuntimeError {
    pub fn new(
        operation: impl Into<String>,
        hresult: Option<i32>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            operation: operation.into(),
            hresult,
            message: message.into(),
        }
    }

    /// Returns `true` when this error reflects an OS restriction on unpackaged portable processes
    /// (`E_ACCESSDENIED` / `APPMODEL_ERROR_NO_PACKAGE` / `E_ILLEGAL_METHOD_CALL`).
    #[inline]
    pub fn is_unpackaged_identity_blocked(&self) -> bool {
        self.hresult.is_some_and(is_unpackaged_identity_hresult)
    }
}

/// Returns `true` when `hr` matches one of the OS unpackaged-identity / access-denied HRESULTs
/// listed in Spec 09 §9.1 (`E_ACCESSDENIED`, `APPMODEL_ERROR_NO_PACKAGE`, `E_ILLEGAL_METHOD_CALL`).
#[inline]
pub const fn is_unpackaged_identity_hresult(hr: i32) -> bool {
    hr == HRESULT_E_ACCESSDENIED
        || hr == HRESULT_APPMODEL_ERROR_NO_PACKAGE
        || hr == HRESULT_E_ILLEGAL_METHOD_CALL
        // Raw Win32 ERROR_ACCESS_DENIED (5) or APPMODEL_ERROR_NO_PACKAGE (15700)
        || hr == 5
        || hr == 15_700
}

/// Authoritative system Appx/MSIX package name prefix list matching
/// `crates/core-rules/src/orphan.rs::is_system_appx_package_name` (Spec 09 §9.1).
pub fn is_system_msix_package_name(pkg_name: &str) -> bool {
    let lower = pkg_name.trim().to_ascii_lowercase();
    lower.starts_with("microsoft.windows.")
        || lower.starts_with("microsoft.aad.")
        || lower.starts_with("microsoft.accounts")
        || lower.starts_with("microsoft.creddialog")
        || lower.starts_with("microsoft.lockapp")
        || lower.starts_with("microsoft.sechealthui")
        || lower.starts_with("microsoft.win32webviewhost")
        || lower.starts_with("microsoft.ui.")
        || lower.starts_with("microsoft.vclibs")
        || lower.starts_with("microsoft.net.")
        || lower.starts_with("microsoft.services.store")
        || lower.starts_with("microsoft.desktopappinstaller")
        || lower.starts_with("microsoft.storepurchaseapp")
        || lower.starts_with("microsoft.windowsstore")
        || lower.starts_with("windows.")
        || lower.starts_with("inputapp")
        || lower.starts_with("1527c705-839a-4832-9118-54d4bd6a0c89")
        || lower.starts_with("c5e2524a-ea46-4f67-841f-6a9465d9d515")
        || lower.starts_with("e2a4f912-2574-4a75-9bb0-0d023378592b")
        || lower.starts_with("f46d4000-fd22-4db4-ac8e-4e1ddde828fe")
}

/// Extracts `package_name` (segment before the first `_`) from a `PackageFullName`.
pub fn extract_package_name_from_full_name(full_name: &str) -> &str {
    full_name
        .trim()
        .split_once('_')
        .map_or(full_name.trim(), |(name, _)| name)
}

/// Normalizes a Windows drive / mount point string (e.g. `"d:\\"`, `"D:"`, `"D:/"`) to canonical
/// uppercase `"D:"`.
pub fn normalize_msix_drive_letter(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches(r"\\?\");
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let rest = &trimmed[2..];
        if rest.is_empty() || rest == "\\" || rest == "/" {
            return Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()));
        }
    }
    None
}

/// Extracts the canonical uppercase drive letter (`"C:"`, `"D:"`) from any full Windows path.
pub fn extract_drive_letter_from_path(path: &str) -> Option<String> {
    let trimmed = path.trim().trim_start_matches(r"\\?\");
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

/// Strictly validates an MSIX `PackageFullName` and rejects system prefixes and unsafe characters.
pub fn validate_msix_package_full_name(full_name: &str) -> Result<String, ActionError> {
    let trimmed = full_name.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_MSIX_PACKAGE_FULL_NAME_LEN {
        return Err(ActionError::InvalidCommandParameter {
            template_id: "msix_move_package",
            parameter: "package_full_name",
            reason: format!(
                "package_full_name must be 1..={MAX_MSIX_PACKAGE_FULL_NAME_LEN} characters"
            ),
        });
    }
    if trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'~'))
    {
        return Err(ActionError::InvalidCommandParameter {
            template_id: "msix_move_package",
            parameter: "package_full_name",
            reason: format!(
                "package_full_name '{trimmed}' contains disallowed characters (expected ASCII PackageFullName)"
            ),
        });
    }
    // Standard PackageFullName has at least 4 underscore-separated parts: Name_Version_Arch_ResourceId_PublisherId
    if trimmed.split('_').count() < 4 {
        return Err(ActionError::InvalidCommandParameter {
            template_id: "msix_move_package",
            parameter: "package_full_name",
            reason: format!(
                "package_full_name '{trimmed}' is missing version/architecture/publisher segments"
            ),
        });
    }
    let pkg_name = extract_package_name_from_full_name(trimmed);
    if is_system_msix_package_name(pkg_name) {
        return Err(ActionError::MsixSystemPackageBlocked {
            package_full_name: trimmed.to_string(),
            reason: format!("package '{pkg_name}' matches hardcoded Windows system package prefix"),
        });
    }
    Ok(trimmed.to_string())
}

/// Validates and normalizes `target_volume` for MSIX relocation (`"D:"`).
pub fn validate_msix_target_volume(raw: &str) -> Result<String, ActionError> {
    normalize_msix_drive_letter(raw).ok_or_else(|| ActionError::InvalidCommandParameter {
        template_id: "msix_move_package",
        parameter: "target_volume",
        reason: format!(
            "target_volume '{raw}' must be a local drive letter such as 'D:' or 'D:\\'"
        ),
    })
}

/// Evaluates all Spec 09 §9.1 filtering rules for a raw MSIX package.
/// Returns `Some(reason)` when the package MUST be excluded, or `None` when user-movable.
pub fn classify_msix_package_filter(pkg: &MsixRawPackageInfo) -> Option<MsixPackageFilterReason> {
    if pkg.is_inbox_store {
        return Some(MsixPackageFilterReason::InboxStore);
    }
    if pkg.signature_kind == MsixSignatureKind::System {
        return Some(MsixPackageFilterReason::SystemSignature);
    }
    if pkg.is_framework {
        return Some(MsixPackageFilterReason::Framework);
    }
    if pkg.is_resource_package {
        return Some(MsixPackageFilterReason::ResourcePackage);
    }
    if pkg.is_optional {
        return Some(MsixPackageFilterReason::OptionalPackage);
    }
    if pkg.is_non_removable {
        return Some(MsixPackageFilterReason::NonRemovable);
    }
    let pkg_name = if pkg.package_name.trim().is_empty() {
        extract_package_name_from_full_name(&pkg.package_full_name)
    } else {
        pkg.package_name.trim()
    };
    if is_system_msix_package_name(pkg_name) {
        return Some(MsixPackageFilterReason::SystemPackageNamePrefix);
    }
    if let Some(loc) = pkg.install_location.as_deref() {
        let lower = loc.trim().replace('/', "\\").to_ascii_lowercase();
        if lower.contains(r"\windows\systemapps\")
            || lower.contains(r"\windows\immersivecontrolpanel")
            || lower.contains(r"\windows\printdialog")
            || lower.contains(r"\windows\systemresources\")
        {
            return Some(MsixPackageFilterReason::SystemWindowsAppsPath);
        }
    }
    None
}

/// Computes the authoritative [`MsixCapabilityStatus`], human reason, honest fallback guidance, and
/// optional HRESULT from the active backend execution context and WinRT runtime probe outcome
/// (Spec 09 §9.1).
pub fn evaluate_msix_capability_status(
    backend_ctx: &MsixRuntimeBackendContext,
    winrt_probe: Result<(), &MsixRuntimeError>,
) -> (MsixCapabilityStatus, String, String, Option<i32>) {
    match backend_ctx {
        MsixRuntimeBackendContext::WindowsServiceLocalSystem => (
            MsixCapabilityStatus::BlockedCrossAccountOrService,
            "当前特权后端为 LocalSystem 哨兵服务（DiskPulseSvc.exe），禁止直接移动交互用户 MSIX 包"
                .to_string(),
            MSIX_CROSS_ACCOUNT_FALLBACK_GUIDANCE.to_string(),
            None,
        ),
        MsixRuntimeBackendContext::CrossAccountElevated {
            client_sid,
            helper_sid,
        } => (
            MsixCapabilityStatus::BlockedCrossAccountOrService,
            format!(
                "当前提权助手令牌 SID ({helper_sid}) 与登录用户 SID ({client_sid}) 不一致（跨账号 UAC），已拒绝移动 MSIX 包"
            ),
            MSIX_CROSS_ACCOUNT_FALLBACK_GUIDANCE.to_string(),
            None,
        ),
        MsixRuntimeBackendContext::ElevatedSameUser { .. } => match winrt_probe {
            Ok(()) => (
                MsixCapabilityStatus::ReadyElevatedSameUser,
                "同账号管理员提权助手已就绪且通过 WinRT PackageManager 预检".to_string(),
                MSIX_READY_GUIDANCE.to_string(),
                None,
            ),
            Err(err) if err.is_unpackaged_identity_blocked() => (
                MsixCapabilityStatus::BlockedByUnpackagedIdentity,
                format!(
                    "Windows 拒绝无包身份便携进程调用 {} ({}): {}",
                    err.operation,
                    format_hresult_opt(err.hresult),
                    err.message
                ),
                MSIX_UNPACKAGED_FALLBACK_GUIDANCE.to_string(),
                err.hresult,
            ),
            Err(err) => (
                MsixCapabilityStatus::BlockedByUnpackagedIdentity,
                format!(
                    "WinRT PackageManager {} 不可用 ({}): {}",
                    err.operation,
                    format_hresult_opt(err.hresult),
                    err.message
                ),
                MSIX_UNPACKAGED_FALLBACK_GUIDANCE.to_string(),
                err.hresult,
            ),
        },
        MsixRuntimeBackendContext::NormalUnprivilegedUi => match winrt_probe {
            Err(err) if err.is_unpackaged_identity_blocked() => (
                MsixCapabilityStatus::BlockedByUnpackagedIdentity,
                format!(
                    "Windows 限制无包身份便携进程访问 {} ({}): {}",
                    err.operation,
                    format_hresult_opt(err.hresult),
                    err.message
                ),
                MSIX_UNPACKAGED_FALLBACK_GUIDANCE.to_string(),
                err.hresult,
            ),
            Ok(()) | Err(_) => (
                MsixCapabilityStatus::RequiresSameUserElevation,
                "当前主界面以普通用户权限运行；需拉起同账号管理员提权助手并完成运行时 WinRT 可行性校验"
                    .to_string(),
                MSIX_ELEVATION_REQUIRED_GUIDANCE.to_string(),
                winrt_probe.err().and_then(|e| e.hresult),
            ),
        },
    }
}

fn format_hresult_opt(hr: Option<i32>) -> String {
    match hr {
        Some(code) => format!("HRESULT 0x{:08X}", code as u32),
        None => "no HRESULT".to_string(),
    }
}

/// Filesystem eligibility probe for MSIX target volumes (abstracted for offline unit tests).
pub trait MsixVolumeFsProbe: Send + Sync {
    /// Returns `true` when `drive_letter` (e.g. `"D:"`) is a local fixed NTFS volume.
    fn is_local_fixed_ntfs(&self, drive_letter: &str) -> bool;
}

/// Real Windows [`MsixVolumeFsProbe`] backed by [`verify_local_fixed_ntfs_volume`].
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsMsixVolumeFsProbe;

impl MsixVolumeFsProbe for WindowsMsixVolumeFsProbe {
    fn is_local_fixed_ntfs(&self, drive_letter: &str) -> bool {
        let Some(norm) = normalize_msix_drive_letter(drive_letter) else {
            return false;
        };
        let root = format!(r"{norm}\");
        verify_local_fixed_ntfs_volume(Path::new(&root)).is_ok()
    }
}

/// Deterministic mock [`MsixVolumeFsProbe`] for unit tests.
#[derive(Debug, Clone, Default)]
pub struct MockMsixVolumeFsProbe {
    ntfs_drives: HashSet<String>,
}

impl MockMsixVolumeFsProbe {
    pub fn with_ntfs_drives<I, S>(drives: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let ntfs_drives = drives
            .into_iter()
            .filter_map(|d| normalize_msix_drive_letter(d.as_ref()))
            .collect();
        Self { ntfs_drives }
    }
}

impl MsixVolumeFsProbe for MockMsixVolumeFsProbe {
    fn is_local_fixed_ntfs(&self, drive_letter: &str) -> bool {
        normalize_msix_drive_letter(drive_letter).is_some_and(|d| self.ntfs_drives.contains(&d))
    }
}

/// Abstraction over Windows WinRT `Windows.Management.Deployment.PackageManager` so all dual-gate
/// transitions, filtering rules, progress forwarding, and error downgrades can be unit-tested
/// deterministically without mutating real Store apps.
pub trait MsixRuntime: Send + Sync {
    /// Calls `PackageManager::FindPackageVolumes()`.
    fn enumerate_package_volumes(&self) -> Result<Vec<MsixPackageVolumeInfo>, MsixRuntimeError>;

    /// Calls `PackageManager::FindPackagesByUserSecurityId("")` (or `FindPackages()`).
    fn enumerate_user_packages(&self) -> Result<Vec<MsixRawPackageInfo>, MsixRuntimeError>;

    /// Lightweight read-only runtime probe verifying whether WinRT `PackageManager` deployment
    /// interfaces are callable under the current process identity.
    fn probe_move_capability(&self) -> Result<(), MsixRuntimeError>;

    /// Calls `PackageManager::AddPackageVolumeAsync(mount_point)` to register an uninitialized
    /// local fixed NTFS drive as a Windows `PackageVolume`.
    fn add_package_volume(
        &self,
        mount_point: &str,
    ) -> Result<MsixPackageVolumeInfo, MsixRuntimeError>;

    /// Calls `PackageManager::MovePackageToVolumeAsync(package_full_name, DeploymentOptions::None, target_volume)`
    /// and forwards `DeploymentProgress.percentage` (`0..=100`) to `on_progress`.
    fn move_package_to_volume(
        &self,
        package_full_name: &str,
        target_volume_name_or_mount: &str,
        cancel: Option<&CancelToken>,
        on_progress: &mut dyn FnMut(u32),
    ) -> Result<Option<String>, MsixRuntimeError>;
}

/// Read-only MSIX relocation feasibility probe combining WinRT `PackageManager`, local fixed NTFS
/// volume probing, and `InstalledSoftwareInventory.appx_packages` hints (Spec 09 §9.1).
pub fn probe_msix_relocation_with<R, V, F>(
    runtime: &R,
    vol_probe: &V,
    fs_probe: &F,
    backend_ctx: &MsixRuntimeBackendContext,
    inventory_hints: &[MsixInventoryHint],
    system_drive: Option<&str>,
) -> MsixRelocationProbeReport
where
    R: MsixRuntime,
    V: VolumeProbe,
    F: MsixVolumeFsProbe,
{
    let mut warnings = Vec::new();
    let sys_drive_upper = system_drive
        .and_then(normalize_msix_drive_letter)
        .unwrap_or_else(|| "C:".to_string());

    // 1. Collect local fixed drive free-space map from VolumeProbe.
    let mut fixed_free_map: BTreeMap<String, u64> = BTreeMap::new();
    match vol_probe.list_fixed_volumes() {
        Ok(cands) => {
            for c in cands {
                if c.is_fixed {
                    if let Some(d) = normalize_msix_drive_letter(&c.drive) {
                        fixed_free_map.insert(d, c.available_bytes);
                    }
                }
            }
        }
        Err(err) => {
            warnings.push(format!("枚举本地固定盘可用空间失败: {err}"));
        }
    }

    // 2. Enumerate registered WinRT PackageVolumes.
    let mut volumes_by_letter: BTreeMap<String, MsixPackageVolumeInfo> = BTreeMap::new();
    let mut probe_err: Option<MsixRuntimeError> = None;

    match runtime.enumerate_package_volumes() {
        Ok(reg_vols) => {
            for mut vol in reg_vols {
                let letter = normalize_msix_drive_letter(&vol.volume_letter)
                    .or_else(|| normalize_msix_drive_letter(&vol.mount_point))
                    .or_else(|| extract_drive_letter_from_path(&vol.package_store_path))
                    .unwrap_or_else(|| vol.volume_letter.to_ascii_uppercase());
                if letter.is_empty() {
                    continue;
                }
                vol.volume_letter = letter.clone();
                if vol.mount_point.trim().is_empty() {
                    vol.mount_point = format!(r"{letter}\");
                }
                vol.is_registered_package_volume = true;
                vol.is_ntfs_local_fixed = fs_probe.is_local_fixed_ntfs(&letter);
                if vol.free_bytes.is_none() {
                    vol.free_bytes = fixed_free_map.get(&letter).copied();
                }
                volumes_by_letter.insert(letter, vol);
            }
        }
        Err(err) => {
            warnings.push(format!(
                "WinRT FindPackageVolumes 返回异常 ({}): {}",
                format_hresult_opt(err.hresult),
                err.message
            ));
            probe_err = Some(err);
        }
    }

    // Add uninitialized local fixed NTFS drives so users can see eligible targets even before
    // `AddPackageVolumeAsync` has been run on D:/E: (Spec 09 §9.1 item 1).
    for (drive, free_bytes) in &fixed_free_map {
        if volumes_by_letter.contains_key(drive) {
            continue;
        }
        if !fs_probe.is_local_fixed_ntfs(drive) {
            continue;
        }
        volumes_by_letter.insert(
            drive.clone(),
            MsixPackageVolumeInfo {
                name: String::new(),
                mount_point: format!(r"{drive}\"),
                volume_letter: drive.clone(),
                package_store_path: String::new(),
                is_system_volume: drive.eq_ignore_ascii_case(&sys_drive_upper),
                is_offline: false,
                supports_hard_links: true,
                is_registered_package_volume: false,
                is_ntfs_local_fixed: true,
                total_bytes: None,
                free_bytes: Some(*free_bytes),
            },
        );
    }

    let system_volume_letters: HashSet<String> = volumes_by_letter
        .values()
        .filter(|v| v.is_system_volume)
        .map(|v| v.volume_letter.to_ascii_uppercase())
        .collect();

    // 3. Build inventory hint lookup for InboxStore flags + estimated tree sizes + fallback display.
    let mut hints_by_full: HashMap<String, &MsixInventoryHint> = HashMap::new();
    let mut inbox_full_names: HashSet<String> = HashSet::new();
    for hint in inventory_hints {
        let key = hint.package_full_name.trim().to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        if hint.is_inbox_store {
            inbox_full_names.insert(key.clone());
        }
        hints_by_full.insert(key, hint);
    }

    // 4. Enumerate packages from WinRT, merging with inventory hints (and falling back to
    //    inventory hints in Gate B if WinRT enumeration is blocked by OS identity checks).
    let mut raw_packages: Vec<MsixRawPackageInfo> = Vec::new();
    let mut seen_full_names: HashSet<String> = HashSet::new();

    match runtime.enumerate_user_packages() {
        Ok(winrt_pkgs) => {
            for mut pkg in winrt_pkgs {
                let key = pkg.package_full_name.trim().to_ascii_lowercase();
                if key.is_empty() || !seen_full_names.insert(key.clone()) {
                    continue;
                }
                if inbox_full_names.contains(&key) {
                    pkg.is_inbox_store = true;
                }
                if let Some(hint) = hints_by_full.get(&key) {
                    if pkg.estimated_bytes == 0 {
                        pkg.estimated_bytes = hint.estimated_bytes;
                    }
                    if pkg.display_name.trim().is_empty() {
                        if let Some(ref dn) = hint.display_name {
                            pkg.display_name = dn.clone();
                        }
                    }
                    if pkg.install_location.is_none() {
                        pkg.install_location = hint.install_location.clone();
                    }
                }
                if pkg.volume_letter.is_none() {
                    pkg.volume_letter = pkg
                        .install_location
                        .as_deref()
                        .and_then(extract_drive_letter_from_path);
                }
                raw_packages.push(pkg);
            }
        }
        Err(err) => {
            warnings.push(format!(
                "WinRT 枚举当前用户 MSIX 包失败 ({}): {}；已回退至已安装软件清单展示体积参考",
                format_hresult_opt(err.hresult),
                err.message
            ));
            if probe_err.is_none() || err.is_unpackaged_identity_blocked() {
                probe_err = Some(err);
            }
            for hint in inventory_hints {
                let key = hint.package_full_name.trim().to_ascii_lowercase();
                if key.is_empty() || !seen_full_names.insert(key) {
                    continue;
                }
                let volume_letter = hint
                    .install_location
                    .as_deref()
                    .and_then(extract_drive_letter_from_path);
                raw_packages.push(MsixRawPackageInfo {
                    package_full_name: hint.package_full_name.clone(),
                    package_name: hint.package_name.clone(),
                    package_family_name: hint.package_family_name.clone(),
                    display_name: hint
                        .display_name
                        .clone()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| hint.package_name.clone()),
                    publisher_display_name: None,
                    install_location: hint.install_location.clone(),
                    volume_letter,
                    volume_name: None,
                    signature_kind: MsixSignatureKind::Unknown,
                    is_framework: false,
                    is_resource_package: false,
                    is_optional: false,
                    is_non_removable: false,
                    is_inbox_store: hint.is_inbox_store,
                    is_stub: false,
                    estimated_bytes: hint.estimated_bytes,
                });
            }
        }
    }

    // 5. Apply strict system/framework/resource/optional/non-removable/inbox filter (Spec 09 §9.1).
    let mut movable_packages: Vec<MsixMovablePackageInfo> = Vec::new();
    let mut filtered_out_count = 0usize;

    for pkg in raw_packages {
        if classify_msix_package_filter(&pkg).is_some() {
            filtered_out_count += 1;
            continue;
        }
        let current_volume = pkg
            .volume_letter
            .as_deref()
            .and_then(normalize_msix_drive_letter)
            .or_else(|| {
                pkg.install_location
                    .as_deref()
                    .and_then(extract_drive_letter_from_path)
            });
        let current_volume_name = pkg.volume_name.clone().or_else(|| {
            current_volume
                .as_ref()
                .and_then(|v| volumes_by_letter.get(v))
                .map(|vi| vi.name.clone())
                .filter(|n| !n.is_empty())
        });
        let is_on_system_volume = current_volume.as_deref().is_some_and(|v| {
            system_volume_letters.contains(&v.to_ascii_uppercase())
                || v.eq_ignore_ascii_case(&sys_drive_upper)
        });
        let display_name = if pkg.display_name.trim().is_empty() {
            pkg.package_name.clone()
        } else {
            pkg.display_name.clone()
        };
        movable_packages.push(MsixMovablePackageInfo {
            package_full_name: pkg.package_full_name,
            package_name: pkg.package_name,
            package_family_name: pkg.package_family_name,
            display_name,
            publisher_display_name: pkg.publisher_display_name,
            install_location: pkg.install_location,
            current_volume,
            current_volume_name,
            signature_kind: pkg.signature_kind,
            estimated_bytes: pkg.estimated_bytes,
            is_on_system_volume,
        });
    }

    movable_packages.sort_by(|a, b| {
        b.estimated_bytes
            .cmp(&a.estimated_bytes)
            .then_with(|| {
                a.display_name
                    .to_ascii_lowercase()
                    .cmp(&b.display_name.to_ascii_lowercase())
            })
            .then_with(|| a.package_full_name.cmp(&b.package_full_name))
    });

    // 6. Run capability probe (only if not already blocked by cross-account/service).
    let capability_probe = match backend_ctx {
        MsixRuntimeBackendContext::WindowsServiceLocalSystem
        | MsixRuntimeBackendContext::CrossAccountElevated { .. } => Ok(()),
        MsixRuntimeBackendContext::ElevatedSameUser { .. }
        | MsixRuntimeBackendContext::NormalUnprivilegedUi => {
            if let Some(ref prev_err) = probe_err {
                if prev_err.is_unpackaged_identity_blocked() {
                    Err(prev_err.clone())
                } else {
                    runtime.probe_move_capability()
                }
            } else {
                runtime.probe_move_capability()
            }
        }
    };

    let (capability_status, capability_reason, fallback_guidance, hresult_code) =
        evaluate_msix_capability_status(backend_ctx, capability_probe.as_ref().copied());

    let volumes: Vec<MsixPackageVolumeInfo> = volumes_by_letter.into_values().collect();
    let can_execute_native_move = capability_status == MsixCapabilityStatus::ReadyElevatedSameUser;

    MsixRelocationProbeReport {
        capability_status,
        capability_reason,
        can_execute_native_move,
        fallback_settings_uri: MSIX_FALLBACK_SETTINGS_URI.to_string(),
        fallback_guidance,
        volumes,
        movable_packages,
        filtered_out_count,
        hresult_code,
        warnings,
    }
}

/// Bundled runtime dependencies for [`execute_msix_move_with`].
pub struct MsixMoveDeps<'a, R, V, F> {
    pub runtime: &'a R,
    pub vol_probe: &'a V,
    pub fs_probe: &'a F,
}

/// Validates and executes a Gate A MSIX native volume move via [`MsixRuntime`] (`AddPackageVolumeAsync`
/// if requested & confirmed + `MovePackageToVolumeAsync`), enforcing same-user elevation, non-system
/// package filtering, local fixed NTFS checks, and honest unpackaged-identity downgrade errors.
pub fn execute_msix_move_with<R, V, F, P>(
    deps: &MsixMoveDeps<'_, R, V, F>,
    request: &MsixMoveRequest,
    backend_ctx: &MsixRuntimeBackendContext,
    inventory_hints: &[MsixInventoryHint],
    cancel: Option<&CancelToken>,
    on_progress: &mut P,
) -> Result<MsixMoveOutcome, ActionError>
where
    R: MsixRuntime,
    V: VolumeProbe,
    F: MsixVolumeFsProbe,
    P: FnMut(ActionProgress) + ?Sized,
{
    let runtime = deps.runtime;
    let vol_probe = deps.vol_probe;
    let fs_probe = deps.fs_probe;
    // 1. Hard gate: ONLY ElevatedSameUser may execute MSIX moves (Spec 09 §9.1 & §9.2).
    match backend_ctx {
        MsixRuntimeBackendContext::WindowsServiceLocalSystem => {
            return Err(ActionError::MsixBlockedCrossAccountOrService {
                reason: MSIX_CROSS_ACCOUNT_FALLBACK_GUIDANCE.to_string(),
            });
        }
        MsixRuntimeBackendContext::CrossAccountElevated {
            client_sid,
            helper_sid,
        } => {
            return Err(ActionError::MsixBlockedCrossAccountOrService {
                reason: format!(
                    "helper token SID '{helper_sid}' does not match interactive user SID '{client_sid}'"
                ),
            });
        }
        MsixRuntimeBackendContext::NormalUnprivilegedUi => {
            return Err(ActionError::MsixRequiresSameUserElevation {
                reason: MSIX_ELEVATION_REQUIRED_GUIDANCE.to_string(),
            });
        }
        MsixRuntimeBackendContext::ElevatedSameUser { .. } => {}
    }

    if request.probe_only {
        return Err(ActionError::InvalidCommandParameter {
            template_id: "msix_move_package",
            parameter: "probe_only",
            reason: "probe_only=true is only valid during dry-run feasibility probing".to_string(),
        });
    }

    if cancel.is_some_and(CancelToken::is_cancelled) {
        return Err(ActionError::Cancelled {
            phase: "preflight".to_string(),
            message: "MSIX 迁移在启动前已取消".to_string(),
        });
    }

    // 2. Validate package full name & target drive syntax.
    let package_full_name = validate_msix_package_full_name(&request.package_full_name)?;
    let target_drive = validate_msix_target_volume(&request.target_volume)?;

    if !fs_probe.is_local_fixed_ntfs(&target_drive) {
        return Err(ActionError::UnsupportedFilesystem {
            path: std::path::PathBuf::from(format!(r"{target_drive}\")),
            filesystem: "non-ntfs-or-removable".to_string(),
            reason: format!("MSIX 目标卷 {target_drive} 必须是本地固定 NTFS 卷"),
        });
    }

    // 3. Re-check package metadata via WinRT & inventory hints so forged system/framework/inbox
    //    requests are unconditionally blocked even in the privileged Helper.
    let inbox_set: HashSet<String> = inventory_hints
        .iter()
        .filter(|h| h.is_inbox_store)
        .map(|h| h.package_full_name.trim().to_ascii_lowercase())
        .collect();
    if inbox_set.contains(&package_full_name.to_ascii_lowercase()) {
        return Err(ActionError::MsixSystemPackageBlocked {
            package_full_name,
            reason: "package is registered as a Windows InboxStore application".to_string(),
        });
    }

    let mut estimated_bytes: u64 = inventory_hints
        .iter()
        .find(|h| h.package_full_name.eq_ignore_ascii_case(&package_full_name))
        .map_or(0, |h| h.estimated_bytes);

    let mut matched = match runtime.enumerate_user_packages() {
        Ok(pkgs) => pkgs
            .into_iter()
            .find(|p| p.package_full_name.eq_ignore_ascii_case(&package_full_name))
            .ok_or_else(|| ActionError::InvalidCommandParameter {
                template_id: "msix_move_package",
                parameter: "package_full_name",
                reason: format!(
                    "未在当前用户已安装 MSIX 包列表中找到 '{package_full_name}'，已按 Fail-Closed 策略拒绝未核验包迁移"
                ),
            })?,
        Err(err) => {
            return Err(map_msix_runtime_error("enumerate_user_packages", err));
        }
    };

    if inbox_set.contains(&matched.package_full_name.to_ascii_lowercase()) {
        matched.is_inbox_store = true;
    }
    if let Some(reason) = classify_msix_package_filter(&matched) {
        return Err(ActionError::MsixSystemPackageBlocked {
            package_full_name,
            reason: format!("blocked by MSIX system/framework filter ({reason:?})"),
        });
    }
    let source_volume = matched
        .volume_letter
        .as_deref()
        .and_then(normalize_msix_drive_letter)
        .or_else(|| {
            matched
                .install_location
                .as_deref()
                .and_then(extract_drive_letter_from_path)
        });
    if estimated_bytes == 0 {
        estimated_bytes = matched.estimated_bytes;
    }
    if estimated_bytes == 0 {
        if let Some(loc) = matched.install_location.as_deref() {
            estimated_bytes = measure_msix_install_location_bytes(std::path::Path::new(loc));
        }
    }

    if source_volume
        .as_deref()
        .is_some_and(|src| src.eq_ignore_ascii_case(&target_drive))
    {
        return Err(ActionError::InvalidCommandParameter {
            template_id: "msix_move_package",
            parameter: "target_volume",
            reason: format!("应用包 '{package_full_name}' 已经位于目标卷 {target_drive}"),
        });
    }

    // 4. Verify target volume free space if size is known.
    if estimated_bytes > 0 {
        let required = estimated_bytes.saturating_add(
            estimated_bytes.saturating_mul(MSIX_MOVE_FREE_SPACE_MARGIN_PERCENT) / 100,
        );
        let target_root = std::path::PathBuf::from(format!(r"{target_drive}\"));
        if let Ok(avail) = vol_probe.available_space(&target_root) {
            if avail < required {
                return Err(ActionError::InsufficientSpace {
                    path: target_root,
                    required_bytes: required,
                    available_bytes: avail,
                });
            }
        }
    }

    // 5. Resolve or initialize PackageVolume.
    let existing_volumes = runtime
        .enumerate_package_volumes()
        .map_err(|err| map_msix_runtime_error("find_package_volumes", err))?;

    let mut added_package_volume = false;
    let target_vol_info = if let Some(found) = existing_volumes.into_iter().find(|v| {
        normalize_msix_drive_letter(&v.volume_letter)
            .or_else(|| normalize_msix_drive_letter(&v.mount_point))
            .is_some_and(|d| d.eq_ignore_ascii_case(&target_drive))
    }) {
        if found.is_offline {
            return Err(ActionError::MsixOperationFailed {
                operation: "find_package_volumes",
                hresult: None,
                reason: format!("目标 PackageVolume {target_drive} 当前处于脱机（Offline）状态"),
            });
        }
        found
    } else {
        if !request.add_package_volume_if_missing {
            return Err(ActionError::MsixConfirmationRequired {
                confirmation_key: CONFIRM_ADD_MSIX_PACKAGE_VOLUME,
                reason: format!(
                    "目标卷 {target_drive} 尚未注册为 Windows MSIX PackageVolume，需要用户显式确认 '{CONFIRM_ADD_MSIX_PACKAGE_VOLUME}' 后才能调用 AddPackageVolumeAsync"
                ),
            });
        }
        on_progress(ActionProgress {
            phase: "msix_add_volume".to_string(),
            phase_label: format!("正在初始化 {target_drive} MSIX 应用包卷"),
            files_done: 0,
            files_total: Some(1),
            bytes_done: 0,
            bytes_total: (estimated_bytes > 0).then_some(estimated_bytes),
            percent: Some(5),
            cancellable: true,
            current_item: Some(format!(r"{target_drive}\")),
        });
        let mount = format!(r"{target_drive}\");
        let created = runtime
            .add_package_volume(&mount)
            .map_err(|err| map_msix_runtime_error("add_package_volume", err))?;
        added_package_volume = true;
        created
    };

    if cancel.is_some_and(CancelToken::is_cancelled) {
        return Err(ActionError::Cancelled {
            phase: "msix_move".to_string(),
            message: "MSIX 应用包移动已取消".to_string(),
        });
    }

    // 6. Execute MovePackageToVolumeAsync and forward DeploymentProgress.
    let target_vol_key = if !target_vol_info.name.trim().is_empty() {
        target_vol_info.name.clone()
    } else {
        target_vol_info.mount_point.clone()
    };

    on_progress(ActionProgress {
        phase: "msix_move".to_string(),
        phase_label: format!("正在将应用包原生迁移至 {target_drive}"),
        files_done: 0,
        files_total: Some(1),
        bytes_done: 0,
        bytes_total: (estimated_bytes > 0).then_some(estimated_bytes),
        percent: Some(10),
        cancellable: true,
        current_item: Some(package_full_name.clone()),
    });

    let mut progress_events = 0u32;
    let final_install_location = runtime
        .move_package_to_volume(&package_full_name, &target_vol_key, cancel, &mut |pct| {
            progress_events = progress_events.saturating_add(1);
            let clamped = pct.min(100) as u8;
            let bytes_done = if estimated_bytes > 0 {
                estimated_bytes.saturating_mul(u64::from(clamped)) / 100
            } else {
                0
            };
            on_progress(ActionProgress {
                phase: "msix_move".to_string(),
                phase_label: format!("正在将应用包原生迁移至 {target_drive}（{clamped}%）"),
                files_done: u64::from(clamped >= 100),
                files_total: Some(1),
                bytes_done,
                bytes_total: (estimated_bytes > 0).then_some(estimated_bytes),
                percent: Some(clamped),
                cancellable: true,
                current_item: Some(package_full_name.clone()),
            });
        })
        .map_err(|err| {
            if cancel.is_some_and(CancelToken::is_cancelled) {
                ActionError::Cancelled {
                    phase: "msix_move".to_string(),
                    message: "MSIX 应用包移动已取消".to_string(),
                }
            } else {
                map_msix_runtime_error("move_package_to_volume", err)
            }
        })?;

    Ok(MsixMoveOutcome {
        package_full_name,
        source_volume,
        target_volume: target_drive,
        target_volume_name: target_vol_key,
        added_package_volume,
        final_install_location,
        progress_events,
    })
}

fn map_msix_runtime_error(op: &'static str, err: MsixRuntimeError) -> ActionError {
    if err.is_unpackaged_identity_blocked() {
        ActionError::MsixBlockedByUnpackagedIdentity {
            operation: op,
            hresult: err.hresult,
            reason: err.message,
        }
    } else {
        ActionError::MsixOperationFailed {
            operation: op,
            hresult: err.hresult,
            reason: err.message,
        }
    }
}

/// Real Windows WinRT `Windows.Management.Deployment.PackageManager` runtime.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsMsixRuntime;

impl MsixRuntime for WindowsMsixRuntime {
    fn enumerate_package_volumes(&self) -> Result<Vec<MsixPackageVolumeInfo>, MsixRuntimeError> {
        #[cfg(windows)]
        {
            win_msix::enumerate_package_volumes_windows()
        }
        #[cfg(not(windows))]
        {
            Err(MsixRuntimeError::new(
                "find_package_volumes",
                None,
                "WinRT PackageManager is only supported on Windows",
            ))
        }
    }

    fn enumerate_user_packages(&self) -> Result<Vec<MsixRawPackageInfo>, MsixRuntimeError> {
        #[cfg(windows)]
        {
            win_msix::enumerate_user_packages_windows()
        }
        #[cfg(not(windows))]
        {
            Err(MsixRuntimeError::new(
                "find_packages",
                None,
                "WinRT PackageManager is only supported on Windows",
            ))
        }
    }

    fn probe_move_capability(&self) -> Result<(), MsixRuntimeError> {
        #[cfg(windows)]
        {
            win_msix::probe_move_capability_windows()
        }
        #[cfg(not(windows))]
        {
            Err(MsixRuntimeError::new(
                "probe_move_capability",
                None,
                "WinRT PackageManager is only supported on Windows",
            ))
        }
    }

    fn add_package_volume(
        &self,
        mount_point: &str,
    ) -> Result<MsixPackageVolumeInfo, MsixRuntimeError> {
        #[cfg(windows)]
        {
            win_msix::add_package_volume_windows(mount_point)
        }
        #[cfg(not(windows))]
        {
            let _ = mount_point;
            Err(MsixRuntimeError::new(
                "add_package_volume",
                None,
                "WinRT PackageManager is only supported on Windows",
            ))
        }
    }

    fn move_package_to_volume(
        &self,
        package_full_name: &str,
        target_volume_name_or_mount: &str,
        cancel: Option<&CancelToken>,
        on_progress: &mut dyn FnMut(u32),
    ) -> Result<Option<String>, MsixRuntimeError> {
        #[cfg(windows)]
        {
            win_msix::move_package_to_volume_windows(
                package_full_name,
                target_volume_name_or_mount,
                cancel,
                on_progress,
            )
        }
        #[cfg(not(windows))]
        {
            let _ = (
                package_full_name,
                target_volume_name_or_mount,
                cancel,
                on_progress,
            );
            Err(MsixRuntimeError::new(
                "move_package_to_volume",
                None,
                "WinRT PackageManager is only supported on Windows",
            ))
        }
    }
}

#[cfg(windows)]
mod win_msix {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    use core_protocol::CancelToken;
    use windows::core::HSTRING;
    use windows::ApplicationModel::{Package, PackageSignatureKind};
    use windows::Foundation::{AsyncOperationProgressHandler, AsyncStatus};
    use windows::Management::Deployment::{
        DeploymentOptions, DeploymentProgress, DeploymentResult, PackageManager, PackageVolume,
    };
    use windows::Win32::Foundation::RPC_E_CHANGED_MODE;
    use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_MULTITHREADED};

    use super::{
        extract_drive_letter_from_path, normalize_msix_drive_letter, MsixPackageVolumeInfo,
        MsixRawPackageInfo, MsixRuntimeError, MsixSignatureKind,
    };

    struct ComInitGuard {
        should_uninit: bool,
    }

    impl ComInitGuard {
        fn init_mta() -> Result<Self, MsixRuntimeError> {
            // SAFETY: Standard per-thread COM/WinRT MTA initialization; balanced with CoUninitialize
            // strictly when S_OK or S_FALSE is returned (not RPC_E_CHANGED_MODE).
            let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            if hr.is_ok() {
                Ok(Self {
                    should_uninit: true,
                })
            } else if hr == RPC_E_CHANGED_MODE {
                Ok(Self {
                    should_uninit: false,
                })
            } else {
                Err(MsixRuntimeError::new(
                    "co_initialize",
                    Some(hr.0),
                    format!("CoInitializeEx failed: {hr:?}"),
                ))
            }
        }
    }

    impl Drop for ComInitGuard {
        fn drop(&mut self) {
            if self.should_uninit {
                // SAFETY: Matches successful CoInitializeEx on the same thread.
                unsafe { CoUninitialize() };
            }
        }
    }

    fn err_from_win(op: &'static str, err: windows::core::Error) -> MsixRuntimeError {
        MsixRuntimeError::new(op, Some(err.code().0), err.message())
    }

    fn map_signature_kind(kind: PackageSignatureKind) -> MsixSignatureKind {
        match kind {
            PackageSignatureKind::None => MsixSignatureKind::None,
            PackageSignatureKind::Developer => MsixSignatureKind::Developer,
            PackageSignatureKind::Enterprise => MsixSignatureKind::Enterprise,
            PackageSignatureKind::Store => MsixSignatureKind::Store,
            PackageSignatureKind::System => MsixSignatureKind::System,
            _ => MsixSignatureKind::Unknown,
        }
    }

    fn volume_to_info(vol: &PackageVolume) -> MsixPackageVolumeInfo {
        let name = vol.Name().map(|s| s.to_string_lossy()).unwrap_or_default();
        let mount_point = vol
            .MountPoint()
            .map(|s| s.to_string_lossy())
            .unwrap_or_default();
        let package_store_path = vol
            .PackageStorePath()
            .map(|s| s.to_string_lossy())
            .unwrap_or_default();
        let volume_letter = normalize_msix_drive_letter(&mount_point)
            .or_else(|| extract_drive_letter_from_path(&package_store_path))
            .unwrap_or_default();
        let is_system_volume = vol.IsSystemVolume().unwrap_or(false);
        let is_offline = vol.IsOffline().unwrap_or(false);
        let supports_hard_links = vol.SupportsHardLinks().unwrap_or(false);

        MsixPackageVolumeInfo {
            name,
            mount_point,
            volume_letter,
            package_store_path,
            is_system_volume,
            is_offline,
            supports_hard_links,
            is_registered_package_volume: true,
            is_ntfs_local_fixed: true,
            total_bytes: None,
            free_bytes: None,
        }
    }

    fn package_to_raw(pkg: &Package) -> Option<MsixRawPackageInfo> {
        let id = pkg.Id().ok()?;
        let package_full_name = id.FullName().ok()?.to_string_lossy();
        if package_full_name.trim().is_empty() {
            return None;
        }
        let package_name = id.Name().map(|s| s.to_string_lossy()).unwrap_or_default();
        let package_family_name = id
            .FamilyName()
            .map(|s| s.to_string_lossy())
            .unwrap_or_default();
        let display_name = pkg
            .DisplayName()
            .map(|s| s.to_string_lossy())
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| package_name.clone());
        let publisher_display_name = pkg
            .PublisherDisplayName()
            .map(|s| s.to_string_lossy())
            .ok()
            .filter(|s| !s.trim().is_empty());
        let install_location = pkg
            .EffectivePath()
            .or_else(|_| pkg.InstalledPath())
            .map(|s| s.to_string_lossy())
            .ok()
            .filter(|s| !s.trim().is_empty());
        let volume_letter = install_location
            .as_deref()
            .and_then(extract_drive_letter_from_path);
        let signature_kind = pkg
            .SignatureKind()
            .map(map_signature_kind)
            .unwrap_or(MsixSignatureKind::Unknown);
        let is_framework = pkg.IsFramework().unwrap_or(false);
        let is_resource_package = pkg.IsResourcePackage().unwrap_or(false);
        let is_optional = pkg.IsOptional().unwrap_or(false);
        let is_stub = pkg.IsStub().unwrap_or(false);
        let is_non_removable = signature_kind == PackageSignatureKind::System.into_raw_eq()
            || install_location.as_deref().is_some_and(|p| {
                let lower = p.to_ascii_lowercase();
                lower.contains(r"\windows\systemapps\")
                    || lower.contains(r"\windows\immersivecontrolpanel")
            });

        Some(MsixRawPackageInfo {
            package_full_name,
            package_name,
            package_family_name,
            display_name,
            publisher_display_name,
            install_location,
            volume_letter,
            volume_name: None,
            signature_kind,
            is_framework,
            is_resource_package,
            is_optional,
            is_non_removable,
            is_inbox_store: false,
            is_stub,
            estimated_bytes: 0,
        })
    }

    trait SignatureKindExt {
        fn into_raw_eq(self) -> MsixSignatureKind;
    }

    impl SignatureKindExt for PackageSignatureKind {
        fn into_raw_eq(self) -> MsixSignatureKind {
            map_signature_kind(self)
        }
    }

    pub(super) fn enumerate_package_volumes_windows(
    ) -> Result<Vec<MsixPackageVolumeInfo>, MsixRuntimeError> {
        let _com = ComInitGuard::init_mta()?;
        let pm = PackageManager::new().map_err(|e| err_from_win("package_manager_new", e))?;
        let vols = pm
            .FindPackageVolumes()
            .map_err(|e| err_from_win("find_package_volumes", e))?;
        let mut out = Vec::new();
        for vol in vols {
            out.push(volume_to_info(&vol));
        }
        Ok(out)
    }

    pub(super) fn enumerate_user_packages_windows(
    ) -> Result<Vec<MsixRawPackageInfo>, MsixRuntimeError> {
        let _com = ComInitGuard::init_mta()?;
        let pm = PackageManager::new().map_err(|e| err_from_win("package_manager_new", e))?;
        // Empty user SID queries the current interactive user's packages.
        let empty_sid = HSTRING::new();
        let pkgs = pm
            .FindPackagesByUserSecurityId(&empty_sid)
            .map_err(|e| err_from_win("find_packages_by_user", e))?;
        let mut out = Vec::new();
        for pkg in pkgs {
            if let Some(raw) = package_to_raw(&pkg) {
                out.push(raw);
            }
        }
        Ok(out)
    }

    pub(super) fn probe_move_capability_windows() -> Result<(), MsixRuntimeError> {
        let _com = ComInitGuard::init_mta()?;
        let pm = PackageManager::new().map_err(|e| err_from_win("package_manager_new", e))?;
        // Verify both `FindPackageVolumes` and `GetDefaultPackageVolume` succeed without
        // E_ACCESSDENIED / APPMODEL_ERROR_NO_PACKAGE / E_ILLEGAL_METHOD_CALL.
        let _ = pm
            .FindPackageVolumes()
            .map_err(|e| err_from_win("find_package_volumes", e))?;
        let _ = pm
            .GetDefaultPackageVolume()
            .map_err(|e| err_from_win("get_default_package_volume", e))?;
        Ok(())
    }

    pub(super) fn add_package_volume_windows(
        mount_point: &str,
    ) -> Result<MsixPackageVolumeInfo, MsixRuntimeError> {
        let _com = ComInitGuard::init_mta()?;
        let pm = PackageManager::new().map_err(|e| err_from_win("package_manager_new", e))?;
        let path_hstr = HSTRING::from(mount_point);
        let op = pm
            .AddPackageVolumeAsync(&path_hstr)
            .map_err(|e| err_from_win("add_package_volume_async", e))?;
        let vol = op
            .join()
            .map_err(|e| err_from_win("add_package_volume_join", e))?;
        Ok(volume_to_info(&vol))
    }

    pub(super) fn move_package_to_volume_windows(
        package_full_name: &str,
        target_volume_name_or_mount: &str,
        cancel: Option<&CancelToken>,
        on_progress: &mut dyn FnMut(u32),
    ) -> Result<Option<String>, MsixRuntimeError> {
        let _com = ComInitGuard::init_mta()?;
        let pm = PackageManager::new().map_err(|e| err_from_win("package_manager_new", e))?;

        let target_vol = resolve_package_volume(&pm, target_volume_name_or_mount)?;
        let full_hstr = HSTRING::from(package_full_name);

        let op = pm
            .MovePackageToVolumeAsync(&full_hstr, DeploymentOptions::None, &target_vol)
            .map_err(|e| err_from_win("move_package_to_volume_async", e))?;

        let latest_pct = Arc::new(AtomicU32::new(u32::MAX));
        let pct_clone = Arc::clone(&latest_pct);
        let handler = AsyncOperationProgressHandler::<DeploymentResult, DeploymentProgress>::new(
            move |_async_op, progress| {
                pct_clone.store(progress.percentage.min(100), Ordering::Relaxed);
                Ok(())
            },
        );
        let _ = op.SetProgress(&handler);

        let mut last_reported = u32::MAX;
        loop {
            let cur_pct = latest_pct.load(Ordering::Relaxed);
            if cur_pct != u32::MAX && cur_pct != last_reported {
                last_reported = cur_pct;
                on_progress(cur_pct);
            }

            if cancel.is_some_and(CancelToken::is_cancelled) {
                let _ = op.Cancel();
            }

            let status = op
                .Status()
                .map_err(|e| err_from_win("move_package_status", e))?;
            if status != AsyncStatus::Started {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }

        let final_pct = latest_pct.load(Ordering::Relaxed);
        if final_pct != u32::MAX && final_pct != last_reported {
            on_progress(final_pct);
        }

        let result = op
            .GetResults()
            .map_err(|e| err_from_win("move_package_get_results", e))?;
        let ext_hr = result
            .ExtendedErrorCode()
            .map_err(|e| err_from_win("move_package_extended_error", e))?;
        if ext_hr.is_err() {
            let err_text = result
                .ErrorText()
                .map(|s| s.to_string_lossy())
                .unwrap_or_else(|_| format!("DeploymentResult failed (0x{:08X})", ext_hr.0 as u32));
            return Err(MsixRuntimeError::new(
                "move_package_to_volume",
                Some(ext_hr.0),
                err_text,
            ));
        }

        // Best-effort query of updated package location for relocation_records.after_state_json.
        let empty_sid = HSTRING::new();
        let final_loc = pm
            .FindPackageByUserSecurityIdPackageFullName(&empty_sid, &full_hstr)
            .ok()
            .and_then(|pkg| {
                pkg.EffectivePath()
                    .or_else(|_| pkg.InstalledPath())
                    .ok()
                    .map(|s| s.to_string_lossy())
            })
            .filter(|s| !s.trim().is_empty());

        Ok(final_loc)
    }

    fn resolve_package_volume(
        pm: &PackageManager,
        target_volume_name_or_mount: &str,
    ) -> Result<PackageVolume, MsixRuntimeError> {
        let trimmed = target_volume_name_or_mount.trim();
        let target_letter = normalize_msix_drive_letter(trimmed);
        let vols = pm
            .FindPackageVolumes()
            .map_err(|e| err_from_win("find_package_volumes", e))?;
        for vol in vols {
            let name = vol.Name().map(|s| s.to_string_lossy()).unwrap_or_default();
            let mount = vol
                .MountPoint()
                .map(|s| s.to_string_lossy())
                .unwrap_or_default();
            if name.eq_ignore_ascii_case(trimmed) || mount.eq_ignore_ascii_case(trimmed) {
                return Ok(vol);
            }
            if let Some(ref want) = target_letter {
                if normalize_msix_drive_letter(&mount).is_some_and(|d| d.eq_ignore_ascii_case(want))
                {
                    return Ok(vol);
                }
            }
        }
        Err(MsixRuntimeError::new(
            "find_package_volume",
            None,
            format!("no registered MSIX PackageVolume matched '{trimmed}'"),
        ))
    }
}

/// Deterministic mock [`MsixRuntime`] for unit and integration tests covering Gate A, Gate B,
/// system/framework filtering, `AddPackageVolumeAsync`, progress streaming, and rollback.
#[derive(Debug)]
pub struct MockMsixRuntime {
    volumes: Mutex<Vec<MsixPackageVolumeInfo>>,
    packages: Mutex<Vec<MsixRawPackageInfo>>,
    probe_result: Mutex<Result<(), MsixRuntimeError>>,
    add_volume_error: Mutex<Option<MsixRuntimeError>>,
    move_error: Mutex<Option<MsixRuntimeError>>,
    progress_steps: Mutex<Vec<u32>>,
    pub added_volumes: Mutex<Vec<String>>,
    pub move_calls: Mutex<Vec<(String, String)>>,
}

impl MockMsixRuntime {
    pub fn new(volumes: Vec<MsixPackageVolumeInfo>, packages: Vec<MsixRawPackageInfo>) -> Self {
        Self {
            volumes: Mutex::new(volumes),
            packages: Mutex::new(packages),
            probe_result: Mutex::new(Ok(())),
            add_volume_error: Mutex::new(None),
            move_error: Mutex::new(None),
            progress_steps: Mutex::new(vec![25, 60, 100]),
            added_volumes: Mutex::new(Vec::new()),
            move_calls: Mutex::new(Vec::new()),
        }
    }

    pub fn with_probe_error(self, err: MsixRuntimeError) -> Self {
        *self.probe_result.lock().unwrap() = Err(err);
        self
    }

    pub fn with_move_error(self, err: MsixRuntimeError) -> Self {
        *self.move_error.lock().unwrap() = Some(err);
        self
    }

    pub fn with_add_volume_error(self, err: MsixRuntimeError) -> Self {
        *self.add_volume_error.lock().unwrap() = Some(err);
        self
    }

    pub fn with_progress_steps(self, steps: Vec<u32>) -> Self {
        *self.progress_steps.lock().unwrap() = steps;
        self
    }
}

impl MsixRuntime for MockMsixRuntime {
    fn enumerate_package_volumes(&self) -> Result<Vec<MsixPackageVolumeInfo>, MsixRuntimeError> {
        Ok(self.volumes.lock().unwrap().clone())
    }

    fn enumerate_user_packages(&self) -> Result<Vec<MsixRawPackageInfo>, MsixRuntimeError> {
        Ok(self.packages.lock().unwrap().clone())
    }

    fn probe_move_capability(&self) -> Result<(), MsixRuntimeError> {
        self.probe_result.lock().unwrap().clone()
    }

    fn add_package_volume(
        &self,
        mount_point: &str,
    ) -> Result<MsixPackageVolumeInfo, MsixRuntimeError> {
        if let Some(err) = self.add_volume_error.lock().unwrap().clone() {
            return Err(err);
        }
        let letter = normalize_msix_drive_letter(mount_point).unwrap_or_else(|| "D:".to_string());
        let created = MsixPackageVolumeInfo {
            name: format!("\\\\?\\Volume{{mock-{}}}", letter.trim_end_matches(':')),
            mount_point: format!(r"{letter}\"),
            volume_letter: letter.clone(),
            package_store_path: format!(r"{letter}\WindowsApps"),
            is_system_volume: false,
            is_offline: false,
            supports_hard_links: true,
            is_registered_package_volume: true,
            is_ntfs_local_fixed: true,
            total_bytes: None,
            free_bytes: None,
        };
        self.added_volumes
            .lock()
            .unwrap()
            .push(mount_point.to_string());
        self.volumes.lock().unwrap().push(created.clone());
        Ok(created)
    }

    fn move_package_to_volume(
        &self,
        package_full_name: &str,
        target_volume_name_or_mount: &str,
        cancel: Option<&CancelToken>,
        on_progress: &mut dyn FnMut(u32),
    ) -> Result<Option<String>, MsixRuntimeError> {
        self.move_calls.lock().unwrap().push((
            package_full_name.to_string(),
            target_volume_name_or_mount.to_string(),
        ));
        if let Some(err) = self.move_error.lock().unwrap().clone() {
            return Err(err);
        }
        let steps = self.progress_steps.lock().unwrap().clone();
        for pct in steps {
            if cancel.is_some_and(CancelToken::is_cancelled) {
                return Err(MsixRuntimeError::new(
                    "move_package_to_volume",
                    None,
                    "cancelled",
                ));
            }
            on_progress(pct);
        }

        // Determine destination letter from volume table or target string and mutate mock state.
        let target_letter = {
            let vols = self.volumes.lock().unwrap();
            vols.iter()
                .find(|v| {
                    v.name.eq_ignore_ascii_case(target_volume_name_or_mount)
                        || v.mount_point
                            .eq_ignore_ascii_case(target_volume_name_or_mount)
                        || normalize_msix_drive_letter(target_volume_name_or_mount)
                            .is_some_and(|d| d.eq_ignore_ascii_case(&v.volume_letter))
                })
                .map(|v| v.volume_letter.clone())
                .or_else(|| normalize_msix_drive_letter(target_volume_name_or_mount))
                .unwrap_or_else(|| "D:".to_string())
        };
        let new_loc = format!(r"{target_letter}\WindowsApps\{package_full_name}");
        if let Some(pkg) = self
            .packages
            .lock()
            .unwrap()
            .iter_mut()
            .find(|p| p.package_full_name.eq_ignore_ascii_case(package_full_name))
        {
            pkg.volume_letter = Some(target_letter);
            pkg.volume_name = Some(target_volume_name_or_mount.to_string());
            pkg.install_location = Some(new_loc.clone());
        }
        Ok(Some(new_loc))
    }
}

/// Safely measures logical file size under an MSIX `install_location` without traversing
/// reparse points/symlinks. Used as an independent size fallback for the 10% free-space gate
/// when `inventory_hints` or WinRT metadata reports `estimated_bytes == 0` (P1-1).
pub fn measure_msix_install_location_bytes(root: &std::path::Path) -> u64 {
    let Ok(root_meta) = std::fs::symlink_metadata(root) else {
        return 0;
    };
    if crate::guardrails::is_metadata_reparse_point(&root_meta) || !root_meta.is_dir() {
        return 0;
    }

    let mut total: u64 = 0;
    let mut stack = vec![root.to_path_buf()];
    let mut visited_entries: usize = 0;
    const MAX_ENTRIES: usize = 200_000;

    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited_entries += 1;
            if visited_entries > MAX_ENTRIES {
                return total;
            }
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if crate::guardrails::is_metadata_reparse_point(&meta) {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guardrails::{ActionKind, PathGuard};
    use crate::quarantine::{MockVolumeProbe, VolumeCandidate};
    use core_protocol::UserContext;
    use std::collections::BTreeMap;

    fn sample_volumes() -> Vec<MsixPackageVolumeInfo> {
        vec![MsixPackageVolumeInfo {
            name: r"\\?\Volume{sys-c}".to_string(),
            mount_point: r"C:\".to_string(),
            volume_letter: "C:".to_string(),
            package_store_path: r"C:\Program Files\WindowsApps".to_string(),
            is_system_volume: true,
            is_offline: false,
            supports_hard_links: true,
            is_registered_package_volume: true,
            is_ntfs_local_fixed: true,
            total_bytes: None,
            free_bytes: Some(40 * 1024 * 1024 * 1024),
        }]
    }

    fn sample_raw_packages() -> Vec<MsixRawPackageInfo> {
        vec![
            // Movable third-party Store game
            MsixRawPackageInfo {
                package_full_name: "StudioAlpha.SpaceGame_2.1.0.0_x64__abc123def456".to_string(),
                package_name: "StudioAlpha.SpaceGame".to_string(),
                package_family_name: "StudioAlpha.SpaceGame_abc123def456".to_string(),
                display_name: "Space Game".to_string(),
                publisher_display_name: Some("Studio Alpha".to_string()),
                install_location: Some(
                    r"C:\Program Files\WindowsApps\StudioAlpha.SpaceGame_2.1.0.0_x64__abc123def456"
                        .to_string(),
                ),
                volume_letter: Some("C:".to_string()),
                volume_name: Some(r"\\?\Volume{sys-c}".to_string()),
                signature_kind: MsixSignatureKind::Store,
                is_framework: false,
                is_resource_package: false,
                is_optional: false,
                is_non_removable: false,
                is_inbox_store: false,
                is_stub: false,
                estimated_bytes: 4 * 1024 * 1024 * 1024,
            },
            // InboxStore app (must be filtered)
            MsixRawPackageInfo {
                package_full_name: "VendorInbox.Helper_1.0.0.0_x64__zzz111".to_string(),
                package_name: "VendorInbox.Helper".to_string(),
                package_family_name: "VendorInbox.Helper_zzz111".to_string(),
                display_name: "Inbox Helper".to_string(),
                publisher_display_name: None,
                install_location: Some(
                    r"C:\Program Files\WindowsApps\VendorInbox.Helper".to_string(),
                ),
                volume_letter: Some("C:".to_string()),
                volume_name: None,
                signature_kind: MsixSignatureKind::Store,
                is_framework: false,
                is_resource_package: false,
                is_optional: false,
                is_non_removable: false,
                is_inbox_store: true,
                is_stub: false,
                estimated_bytes: 500_000_000,
            },
            // System signature (must be filtered)
            MsixRawPackageInfo {
                package_full_name: "Contoso.SysDriver_1.0.0.0_x64__sys111".to_string(),
                package_name: "Contoso.SysDriver".to_string(),
                package_family_name: "Contoso.SysDriver_sys111".to_string(),
                display_name: "Sys Driver".to_string(),
                publisher_display_name: None,
                install_location: Some(
                    r"C:\Program Files\WindowsApps\Contoso.SysDriver".to_string(),
                ),
                volume_letter: Some("C:".to_string()),
                volume_name: None,
                signature_kind: MsixSignatureKind::System,
                is_framework: false,
                is_resource_package: false,
                is_optional: false,
                is_non_removable: false,
                is_inbox_store: false,
                is_stub: false,
                estimated_bytes: 120_000_000,
            },
            // Framework package (must be filtered)
            MsixRawPackageInfo {
                package_full_name: "Vendor.RuntimeFramework_1.4.0.0_x64__fwk111".to_string(),
                package_name: "Vendor.RuntimeFramework".to_string(),
                package_family_name: "Vendor.RuntimeFramework_fwk111".to_string(),
                display_name: "Runtime Framework".to_string(),
                publisher_display_name: None,
                install_location: None,
                volume_letter: Some("C:".to_string()),
                volume_name: None,
                signature_kind: MsixSignatureKind::Store,
                is_framework: true,
                is_resource_package: false,
                is_optional: false,
                is_non_removable: false,
                is_inbox_store: false,
                is_stub: false,
                estimated_bytes: 80_000_000,
            },
            // Resource package (must be filtered)
            MsixRawPackageInfo {
                package_full_name: "StudioAlpha.SpaceGame.LangZh_2.1.0.0_neutral__abc123def456"
                    .to_string(),
                package_name: "StudioAlpha.SpaceGame.LangZh".to_string(),
                package_family_name: "StudioAlpha.SpaceGame_abc123def456".to_string(),
                display_name: "Space Game ZH".to_string(),
                publisher_display_name: None,
                install_location: None,
                volume_letter: Some("C:".to_string()),
                volume_name: None,
                signature_kind: MsixSignatureKind::Store,
                is_framework: false,
                is_resource_package: true,
                is_optional: false,
                is_non_removable: false,
                is_inbox_store: false,
                is_stub: false,
                estimated_bytes: 50_000_000,
            },
            // Optional package (must be filtered)
            MsixRawPackageInfo {
                package_full_name: "StudioAlpha.SpaceGame.Dlc_2.1.0.0_x64__abc123def456"
                    .to_string(),
                package_name: "StudioAlpha.SpaceGame.Dlc".to_string(),
                package_family_name: "StudioAlpha.SpaceGame.Dlc_abc123def456".to_string(),
                display_name: "Space Game DLC".to_string(),
                publisher_display_name: None,
                install_location: None,
                volume_letter: Some("C:".to_string()),
                volume_name: None,
                signature_kind: MsixSignatureKind::Store,
                is_framework: false,
                is_resource_package: false,
                is_optional: true,
                is_non_removable: false,
                is_inbox_store: false,
                is_stub: false,
                estimated_bytes: 200_000_000,
            },
            // NonRemovable package (must be filtered)
            MsixRawPackageInfo {
                package_full_name: "Vendor.NonRemovableApp_1.0.0.0_x64__nr111".to_string(),
                package_name: "Vendor.NonRemovableApp".to_string(),
                package_family_name: "Vendor.NonRemovableApp_nr111".to_string(),
                display_name: "NonRemovable App".to_string(),
                publisher_display_name: None,
                install_location: None,
                volume_letter: Some("C:".to_string()),
                volume_name: None,
                signature_kind: MsixSignatureKind::Store,
                is_framework: false,
                is_resource_package: false,
                is_optional: false,
                is_non_removable: true,
                is_inbox_store: false,
                is_stub: false,
                estimated_bytes: 90_000_000,
            },
            // System package prefix (Microsoft.WindowsStore, must be filtered)
            MsixRawPackageInfo {
                package_full_name: "Microsoft.WindowsStore_22405.1401.0.0_x64__8wekyb3d8bbwe"
                    .to_string(),
                package_name: "Microsoft.WindowsStore".to_string(),
                package_family_name: "Microsoft.WindowsStore_8wekyb3d8bbwe".to_string(),
                display_name: "Microsoft Store".to_string(),
                publisher_display_name: Some("Microsoft Corporation".to_string()),
                install_location: None,
                volume_letter: Some("C:".to_string()),
                volume_name: None,
                signature_kind: MsixSignatureKind::Store,
                is_framework: false,
                is_resource_package: false,
                is_optional: false,
                is_non_removable: false,
                is_inbox_store: false,
                is_stub: false,
                estimated_bytes: 300_000_000,
            },
        ]
    }

    #[test]
    fn probe_filters_system_framework_inbox_and_surfaces_uninitialized_ntfs_drives() {
        let rt = MockMsixRuntime::new(sample_volumes(), sample_raw_packages());
        let vol_probe = MockVolumeProbe::new(vec![
            VolumeCandidate::fixed("C:", 40 * 1024 * 1024 * 1024),
            VolumeCandidate::fixed("D:", 200 * 1024 * 1024 * 1024),
            VolumeCandidate::fixed("E:", 100 * 1024 * 1024 * 1024),
        ]);
        // Only C: and D: are local fixed NTFS; E: is exFAT -> must not be surfaced as candidate.
        let fs_probe = MockMsixVolumeFsProbe::with_ntfs_drives(["C:", "D:"]);

        let report = probe_msix_relocation_with(
            &rt,
            &vol_probe,
            &fs_probe,
            &MsixRuntimeBackendContext::ElevatedSameUser {
                user_sid: "S-1-5-21-1001-1002-1003-1001".to_string(),
            },
            &[],
            Some("C:"),
        );

        assert_eq!(
            report.capability_status,
            MsixCapabilityStatus::ReadyElevatedSameUser
        );
        assert!(report.can_execute_native_move);
        assert_eq!(report.fallback_settings_uri, MSIX_FALLBACK_SETTINGS_URI);
        assert_eq!(report.filtered_out_count, 7);
        assert_eq!(report.movable_packages.len(), 1);
        assert_eq!(
            report.movable_packages[0].package_full_name,
            "StudioAlpha.SpaceGame_2.1.0.0_x64__abc123def456"
        );
        assert!(report.movable_packages[0].is_on_system_volume);

        // Volumes include registered C: and uninitialized NTFS D:, excluding exFAT E:.
        assert_eq!(report.volumes.len(), 2);
        let d_vol = report
            .volumes
            .iter()
            .find(|v| v.volume_letter == "D:")
            .expect("uninitialized NTFS D: must be surfaced");
        assert!(!d_vol.is_registered_package_volume);
        assert!(d_vol.is_ntfs_local_fixed);
        assert_eq!(d_vol.free_bytes, Some(200 * 1024 * 1024 * 1024));
    }

    #[test]
    fn capability_matrix_distinguishes_same_user_cross_account_service_and_unpackaged_hresults() {
        let rt = MockMsixRuntime::new(sample_volumes(), sample_raw_packages());
        let vol_probe = MockVolumeProbe::new(vec![VolumeCandidate::fixed("C:", 50_000_000_000)]);
        let fs_probe = MockMsixVolumeFsProbe::with_ntfs_drives(["C:", "D:"]);

        // 1. Normal UI -> RequiresSameUserElevation
        let normal = probe_msix_relocation_with(
            &rt,
            &vol_probe,
            &fs_probe,
            &MsixRuntimeBackendContext::NormalUnprivilegedUi,
            &[],
            Some("C:"),
        );
        assert_eq!(
            normal.capability_status,
            MsixCapabilityStatus::RequiresSameUserElevation
        );
        assert!(!normal.can_execute_native_move);

        // 2. WindowsService (LocalSystem) -> BlockedCrossAccountOrService
        let svc = probe_msix_relocation_with(
            &rt,
            &vol_probe,
            &fs_probe,
            &MsixRuntimeBackendContext::WindowsServiceLocalSystem,
            &[],
            Some("C:"),
        );
        assert_eq!(
            svc.capability_status,
            MsixCapabilityStatus::BlockedCrossAccountOrService
        );
        assert!(!svc.can_execute_native_move);

        // 3. Cross-account elevated Helper -> BlockedCrossAccountOrService
        let cross = probe_msix_relocation_with(
            &rt,
            &vol_probe,
            &fs_probe,
            &MsixRuntimeBackendContext::CrossAccountElevated {
                client_sid: "S-1-5-21-1-2-3-1001".to_string(),
                helper_sid: "S-1-5-21-1-2-3-500".to_string(),
            },
            &[],
            Some("C:"),
        );
        assert_eq!(
            cross.capability_status,
            MsixCapabilityStatus::BlockedCrossAccountOrService
        );
        assert!(!cross.can_execute_native_move);

        // 4. Elevated same-user but OS returns E_ACCESSDENIED / APPMODEL_ERROR_NO_PACKAGE / E_ILLEGAL_METHOD_CALL
        for hr in [
            HRESULT_E_ACCESSDENIED,
            HRESULT_APPMODEL_ERROR_NO_PACKAGE,
            HRESULT_E_ILLEGAL_METHOD_CALL,
        ] {
            let blocked_rt = MockMsixRuntime::new(sample_volumes(), sample_raw_packages())
                .with_probe_error(MsixRuntimeError::new(
                    "probe_move_capability",
                    Some(hr),
                    "access denied for unpackaged process",
                ));
            let res = probe_msix_relocation_with(
                &blocked_rt,
                &vol_probe,
                &fs_probe,
                &MsixRuntimeBackendContext::ElevatedSameUser {
                    user_sid: "S-1-5-21-1-2-3-1001".to_string(),
                },
                &[],
                Some("C:"),
            );
            assert_eq!(
                res.capability_status,
                MsixCapabilityStatus::BlockedByUnpackagedIdentity
            );
            assert!(!res.can_execute_native_move);
            assert_eq!(res.hresult_code, Some(hr));
            assert_eq!(res.fallback_settings_uri, MSIX_FALLBACK_SETTINGS_URI);
            assert!(res.fallback_guidance.contains("ms-settings:appsfeatures"));
            // Movable packages remain visible in Gate B.
            assert_eq!(res.movable_packages.len(), 1);
        }
    }

    #[test]
    fn execute_msix_move_enforces_confirmation_add_volume_progress_and_dual_gate_errors() {
        let rt = MockMsixRuntime::new(sample_volumes(), sample_raw_packages())
            .with_progress_steps(vec![20, 70, 100]);
        let vol_probe = MockVolumeProbe::new(vec![
            VolumeCandidate::fixed("C:", 40 * 1024 * 1024 * 1024),
            VolumeCandidate::fixed("D:", 200 * 1024 * 1024 * 1024),
        ]);
        let fs_probe = MockMsixVolumeFsProbe::with_ntfs_drives(["C:", "D:"]);
        let same_user = MsixRuntimeBackendContext::ElevatedSameUser {
            user_sid: "S-1-5-21-1-2-3-1001".to_string(),
        };

        let deps = MsixMoveDeps {
            runtime: &rt,
            vol_probe: &vol_probe,
            fs_probe: &fs_probe,
        };

        // 1. Uninitialized D: without add_package_volume_if_missing MUST require confirmation.
        let req_no_confirm = MsixMoveRequest {
            package_full_name: "StudioAlpha.SpaceGame_2.1.0.0_x64__abc123def456".to_string(),
            target_volume: "D:".to_string(),
            add_package_volume_if_missing: false,
            probe_only: false,
        };
        let err =
            execute_msix_move_with(&deps, &req_no_confirm, &same_user, &[], None, &mut |_| {})
                .unwrap_err();
        assert_eq!(err.code(), "msix_confirmation_required");

        // 2. With add_package_volume_if_missing=true -> registers D:, moves package, forwards progress.
        let req_ok = MsixMoveRequest {
            add_package_volume_if_missing: true,
            ..req_no_confirm.clone()
        };
        let mut percents = Vec::new();
        let outcome = execute_msix_move_with(&deps, &req_ok, &same_user, &[], None, &mut |p| {
            if let Some(pct) = p.percent {
                percents.push(pct);
            }
        })
        .expect("Gate A move should succeed");
        assert!(outcome.added_package_volume);
        assert_eq!(outcome.source_volume.as_deref(), Some("C:"));
        assert_eq!(outcome.target_volume, "D:");
        assert_eq!(outcome.progress_events, 3);
        assert!(percents.contains(&20) && percents.contains(&70) && percents.contains(&100));
        assert_eq!(rt.added_volumes.lock().unwrap().as_slice(), &[r"D:\"]);

        // 3. System / framework / cross-account / LocalSystem are strictly rejected.
        let sys_req = MsixMoveRequest {
            package_full_name: "Microsoft.WindowsStore_22405.1401.0.0_x64__8wekyb3d8bbwe"
                .to_string(),
            target_volume: "D:".to_string(),
            add_package_volume_if_missing: true,
            probe_only: false,
        };
        let sys_err = execute_msix_move_with(&deps, &sys_req, &same_user, &[], None, &mut |_| {})
            .unwrap_err();
        assert_eq!(sys_err.code(), "msix_system_package_blocked");

        let svc_err = execute_msix_move_with(
            &deps,
            &req_ok,
            &MsixRuntimeBackendContext::WindowsServiceLocalSystem,
            &[],
            None,
            &mut |_| {},
        )
        .unwrap_err();
        assert_eq!(svc_err.code(), "msix_blocked_cross_account_or_service");

        // 4. OS unpackaged identity error during MovePackageToVolumeAsync maps to Gate B error code.
        let gate_b_rt = MockMsixRuntime::new(sample_volumes(), sample_raw_packages())
            .with_move_error(MsixRuntimeError::new(
                "move_package_to_volume",
                Some(HRESULT_APPMODEL_ERROR_NO_PACKAGE),
                "The process has no package identity.",
            ));
        let gate_b_deps = MsixMoveDeps {
            runtime: &gate_b_rt,
            vol_probe: &vol_probe,
            fs_probe: &fs_probe,
        };
        let gate_b_err =
            execute_msix_move_with(&gate_b_deps, &req_ok, &same_user, &[], None, &mut |_| {})
                .unwrap_err();
        assert_eq!(gate_b_err.code(), "msix_blocked_by_unpackaged_identity");
    }

    #[test]
    fn p1_1_execute_msix_move_is_fail_closed_on_unknown_package_and_enforces_hints_and_disk_size() {
        let rt = MockMsixRuntime::new(sample_volumes(), sample_raw_packages());
        let vol_probe = MockVolumeProbe::new(vec![
            VolumeCandidate::fixed("C:", 40 * 1024 * 1024 * 1024),
            VolumeCandidate::fixed("D:", 200 * 1024 * 1024 * 1024),
        ]);
        let fs_probe = MockMsixVolumeFsProbe::with_ntfs_drives(["C:", "D:"]);
        let same_user = MsixRuntimeBackendContext::ElevatedSameUser {
            user_sid: "S-1-5-21-1-2-3-1001".to_string(),
        };
        let deps = MsixMoveDeps {
            runtime: &rt,
            vol_probe: &vol_probe,
            fs_probe: &fs_probe,
        };

        // 1. Package NOT present in `enumerate_user_packages()` MUST fail-closed (never skip filter).
        let ghost_req = MsixMoveRequest {
            package_full_name: "Forged.GhostPackage_1.0.0.0_x64__deadbeef1234".to_string(),
            target_volume: "D:".to_string(),
            add_package_volume_if_missing: true,
            probe_only: false,
        };
        let ghost_err =
            execute_msix_move_with(&deps, &ghost_req, &same_user, &[], None, &mut |_| {})
                .expect_err("unknown package must fail-closed");
        assert_eq!(ghost_err.code(), "invalid_command_parameter");
        assert!(
            rt.move_calls.lock().unwrap().is_empty(),
            "MovePackageToVolumeAsync must never be called for unverified packages"
        );

        // 2. `InboxStore` hint blocks even a package whose WinRT `is_inbox_store` flag was false.
        let inbox_hints = vec![MsixInventoryHint {
            package_full_name: "StudioAlpha.SpaceGame_2.1.0.0_x64__abc123def456".to_string(),
            package_name: "StudioAlpha.SpaceGame".to_string(),
            package_family_name: "StudioAlpha.SpaceGame_abc123def456".to_string(),
            is_inbox_store: true,
            display_name: Some("SpaceGame".to_string()),
            install_location: None,
            estimated_bytes: 512 * 1024 * 1024,
        }];
        let req = MsixMoveRequest {
            package_full_name: "StudioAlpha.SpaceGame_2.1.0.0_x64__abc123def456".to_string(),
            target_volume: "D:".to_string(),
            add_package_volume_if_missing: true,
            probe_only: false,
        };
        let inbox_err =
            execute_msix_move_with(&deps, &req, &same_user, &inbox_hints, None, &mut |_| {})
                .expect_err("InboxStore hint must block move");
        assert_eq!(inbox_err.code(), "msix_system_package_blocked");

        // 3. Real on-disk install_location fallback enforces 10% headroom even when hints & WinRT
        //    report `estimated_bytes == 0`.
        let temp_pkg_dir =
            std::env::temp_dir().join(format!("diskpulse_p1_1_msix_size_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_pkg_dir);
        std::fs::create_dir_all(&temp_pkg_dir).unwrap();
        std::fs::write(temp_pkg_dir.join("big.pak"), vec![0xABu8; 4096]).unwrap();

        let mut pkg_zero = sample_raw_packages()
            .into_iter()
            .find(|p| p.package_full_name == req.package_full_name)
            .unwrap();
        pkg_zero.estimated_bytes = 0;
        pkg_zero.install_location = Some(temp_pkg_dir.display().to_string());
        let rt_disk = MockMsixRuntime::new(sample_volumes(), vec![pkg_zero]);
        let tight_vol = MockVolumeProbe::new(vec![
            VolumeCandidate::fixed("C:", 10 * 1024 * 1024),
            VolumeCandidate::fixed("D:", 4200), // < 4096 * 1.10 (= 4505)
        ]);
        let tight_deps = MsixMoveDeps {
            runtime: &rt_disk,
            vol_probe: &tight_vol,
            fs_probe: &fs_probe,
        };
        let space_err =
            execute_msix_move_with(&tight_deps, &req, &same_user, &[], None, &mut |_| {})
                .expect_err(
                    "on-disk install_location size fallback must enforce 10% free-space gate",
                );
        assert_eq!(space_err.code(), "insufficient_space");
        assert!(rt_disk.move_calls.lock().unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&temp_pkg_dir);
    }

    #[test]
    fn windows_apps_and_local_packages_remain_hard_blacklisted_across_all_actions() {
        let user_ctx = UserContext {
            user_sid: "S-1-5-21-1001-1002-1003-1001".to_string(),
            user_profile: r"C:\Users\Alice".to_string(),
            local_app_data: r"C:\Users\Alice\AppData\Local".to_string(),
            username: Some("Alice".to_string()),
            user_env_overrides: BTreeMap::new(),
        };
        let guard = PathGuard::from_user_context(&user_ctx);

        for protected in [
            r"C:\Program Files\WindowsApps\StudioAlpha.SpaceGame_2.1.0.0_x64__abc123def456",
            r"C:\Users\Alice\AppData\Local\Packages\StudioAlpha.SpaceGame_abc123def456",
        ] {
            for (action, res) in [
                (ActionKind::Delete, guard.ensure_delete_allowed(protected)),
                (
                    ActionKind::Junction,
                    guard.ensure_junction_allowed(protected),
                ),
                (
                    ActionKind::Compress,
                    guard.ensure_compress_allowed(protected),
                ),
            ] {
                let err = res.expect_err(
                    "WindowsApps and LocalAppData\\Packages MUST remain hard-blacklisted",
                );
                assert!(
                    matches!(err, ActionError::BlacklistBlocked { .. }),
                    "expected BlacklistBlocked for {action:?} on {protected}, got {err:?}"
                );
            }
        }
    }
}
