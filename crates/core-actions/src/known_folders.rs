//! Windows Known Folder native redirection engine (`IKnownFolderManager::Redirect`, `E5.2b`,
//! Spec 09 §5).
//!
//! **Execution context invariant**: Known Folder probing, preflight, redirection, and rollback
//! MUST ONLY execute inside the normal-privilege real interactive user process (`diskpulse.exe`)
//! on a dedicated COM STA (`COINIT_APARTMENTTHREADED`) thread with RAII `CoUninitialize`, NEVER
//! routed to Helper or Service.
//!
//! Safety invariants enforced here:
//! 1. **Strict 6-folder allowlist**: Only `Downloads`, `Documents`, `Desktop`, `Pictures`,
//!    `Videos`, and `Music`. `AppData`, `StartMenu`, `Profile`, `Contacts`, and `Searches` are
//!    excluded at the type level.
//! 2. **Four-layer hard gates**:
//!    - OneDrive KFM / cloud sync mutual exclusion (`known_folder_managed_by_onedrive`): checks
//!      `PathGuard::is_cloud_sync_path_str`, active Cloud Filter sync root (`CfGetSyncRootInfoByPath`),
//!      and `HKCU\Software\Microsoft\OneDrive\Accounts\*` `UserFolder`s.
//!    - Policy & permission capabilities (`GetRedirectionCapabilities`): rejects `DENY_ALL` /
//!      `DENY_POLICY` / `DENY_POLICY_REDIRECTED` / `DENY_PERMISSIONS` (`known_folder_policy_denied`).
//!    - Target directory safety & nesting isolation: local fixed non-system drive dedicated
//!      subdirectory (never drive root `D:\`), non-reparse, empty if existing, non-blacklisted,
//!      and disjoint (no ancestor/descendant/equal) from the source and the other 5 Known Folders.
//!    - App-compatibility secondary confirmation (`confirm_known_folder_app_compat`) mandatory for
//!      `Documents` and `Desktop`.
//! 3. **Two-phase cancellable execution**:
//!    - Dry-run `IKnownFolderManager::Redirect(..., KF_REDIRECT_CHECK_ONLY, ...)` + Restart Manager
//!      occupancy check (explicitly surfacing `truncated`) + target free space `> max(logical, physical) * 1.1`.
//!    - Phase 1: Persist `relocation_records(status = 'running')`, stream-copy `source -> target`
//!      (skipping nested known subfolders & `desktop.ini` & name-surrogate reparse points) with
//!      `ActionProgress` and `CancelToken`, then independently verify source/target SHA-256.
//!      Cancellation or failure cleans up only newly written target content, leaving source intact.
//!    - Phase 2: Atomic `IKnownFolderManager::Redirect` with
//!      `KF_REDIRECT_COPY_SOURCE_DACL | KF_REDIRECT_OWNER_USER | KF_REDIRECT_EXCLUDE_ALL_KNOWN_SUBFOLDERS`
//!      (NEVER `COPY_CONTENTS` / `DEL_SOURCE_CONTENTS`), verify `IKnownFolder::GetPath == target`,
//!      remove only verified unchanged source files (keeping nested known subfolders, `desktop.ini`,
//!      and any newly modified/locked stragglers honestly reported as `partial`), emit
//!      `SHChangeNotify`, and settle `relocation_records` + `audit_logs` atomically.
//! 4. **One-click rollback**: Reads `before_state_json`, checks target volume free space and locks,
//!    optionally stream-copies data back with SHA-256 verification and conflict-skip protection,
//!    atomically redirects back to `previous_path`, emits `SHChangeNotify`, and marks `rolled_back`.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use core_protocol::CancelToken;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::ActionError;
use crate::guardrails::{
    canonicalize_action_path, classify_metadata_reparse_point, is_exact_or_under,
    is_reparse_entry_allowed, PathGuard, ReparseOperation, ReparsePointKind,
};
use crate::onedrive::{is_path_in_active_cloud_sync_root, read_hkcu_onedrive_account_folders};
use crate::quarantine::{VolumeProbe, WindowsVolumeProbe};
use crate::relocation_ledger::{
    generate_relocation_record_id, NewRelocationRecord, RelocationCompletion, RelocationKind,
    RelocationLedgerStore, RelocationRecord, RelocationStatus,
};
use crate::restart_manager::{
    LockCheckOptions, LockCheckReport, LockInspector, WindowsRestartManager,
};
use crate::ActionProgress;

/// Mandatory confirmation key for redirecting `Documents` or `Desktop` (Spec 09 §5.1 item 4).
pub const CONFIRM_KNOWN_FOLDER_APP_COMPAT: &str = "confirm_known_folder_app_compat";

/// Honest user-facing guidance emitted whenever a Known Folder is blocked by OneDrive KFM.
pub const KNOWN_FOLDER_ONEDRIVE_KFM_GUIDANCE: &str =
    "该文件夹正由 OneDrive 备份托管：请优先使用 OneDrive 官方脱水，或先在 OneDrive 设置中停止同步备份后再迁移";

/// Required free-space safety margin percentage (`> max(logical, physical) * 1.1`, Spec 09 §5.2).
pub const KNOWN_FOLDER_FREE_SPACE_MARGIN_PERCENT: u64 = 10;

/// Streaming buffer size (`64 KiB`) used for cancellable copy & SHA-256 hashing.
const STREAM_BUFFER_BYTES: usize = 64 * 1024;

/// Win32 `KF_REDIRECTION_CAPABILITIES` bit constants (matching `windows::Win32::UI::Shell`).
pub const KF_CAP_REDIRECTABLE: u32 = 0x0000_0001;
pub const KF_CAP_ALLOW_ALL: u32 = 0x0000_00FF;
pub const KF_CAP_DENY_POLICY_REDIRECTED: u32 = 0x0000_0100;
pub const KF_CAP_DENY_POLICY: u32 = 0x0000_0200;
pub const KF_CAP_DENY_PERMISSIONS: u32 = 0x0000_0400;
pub const KF_CAP_DENY_ALL: u32 = 0x000F_FF00;

/// Strict allowlist of the 6 standard user content Known Folders supported by V1.7 (Spec 09 §5.1).
///
/// `AppData`, `StartMenu`, `Profile`, `Contacts`, and `Searches` are intentionally excluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KnownFolderId {
    Downloads,
    Documents,
    Desktop,
    Pictures,
    Videos,
    Music,
}

impl KnownFolderId {
    /// All 6 supported folders ordered by recommendation priority (`Downloads` first).
    pub const ALL: [KnownFolderId; 6] = [
        Self::Downloads,
        Self::Videos,
        Self::Pictures,
        Self::Music,
        Self::Documents,
        Self::Desktop,
    ];

    /// Stable snake_case identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Downloads => "downloads",
            Self::Documents => "documents",
            Self::Desktop => "desktop",
            Self::Pictures => "pictures",
            Self::Videos => "videos",
            Self::Music => "music",
        }
    }

    /// Canonical `relocation_records.adapter_id` (e.g. `"kf:downloads"`, Spec 09 §3.2).
    pub const fn adapter_id(self) -> &'static str {
        match self {
            Self::Downloads => "kf:downloads",
            Self::Documents => "kf:documents",
            Self::Desktop => "kf:desktop",
            Self::Pictures => "kf:pictures",
            Self::Videos => "kf:videos",
            Self::Music => "kf:music",
        }
    }

    /// User-facing Chinese display label.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Downloads => "下载 (Downloads)",
            Self::Documents => "文档 (Documents)",
            Self::Desktop => "桌面 (Desktop)",
            Self::Pictures => "图片 (Pictures)",
            Self::Videos => "视频 (Videos)",
            Self::Music => "音乐 (Music)",
        }
    }

    /// Whether redirecting this folder requires `confirm_known_folder_app_compat` secondary
    /// confirmation (`Documents` & `Desktop`, Spec 09 §5.1 item 4).
    #[inline]
    pub const fn requires_app_compat_confirmation(self) -> bool {
        matches!(self, Self::Documents | Self::Desktop)
    }

    /// Whether this folder is the top recommended candidate (`Downloads`).
    #[inline]
    pub const fn is_top_recommended(self) -> bool {
        matches!(self, Self::Downloads)
    }

    /// Canonical Windows GUID string (informational / persisted snapshot).
    pub const fn guid_str(self) -> &'static str {
        match self {
            Self::Downloads => "{374DE290-123F-4565-9164-39C4925E467B}",
            Self::Documents => "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}",
            Self::Desktop => "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}",
            Self::Pictures => "{33E28130-4E1E-4676-835A-98395C3BC3BB}",
            Self::Videos => "{18989B1D-99B5-455B-841C-AB7C74E4DDFC}",
            Self::Music => "{4BD8D571-6D19-48D3-BE97-422220080E43}",
        }
    }
}

impl fmt::Display for KnownFolderId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for KnownFolderId {
    type Err = ActionError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let normalized = raw.trim().to_ascii_lowercase();
        let trimmed = normalized.strip_prefix("kf:").unwrap_or(&normalized);
        match trimmed {
            "downloads" => Ok(Self::Downloads),
            "documents" => Ok(Self::Documents),
            "desktop" => Ok(Self::Desktop),
            "pictures" => Ok(Self::Pictures),
            "videos" => Ok(Self::Videos),
            "music" => Ok(Self::Music),
            other => Err(ActionError::InvalidCommandParameter {
                template_id: "known_folder_redirect",
                parameter: "folder_id",
                reason: format!(
                    "unsupported Known Folder '{other}' (only downloads/documents/desktop/pictures/videos/music are allowed)"
                ),
            }),
        }
    }
}

/// Decoded `IKnownFolder::GetRedirectionCapabilities` bitmask.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownFolderRedirectionCaps {
    pub raw_bits: u32,
    pub redirectable: bool,
    pub deny_policy_redirected: bool,
    pub deny_policy: bool,
    pub deny_permissions: bool,
    pub deny_other: bool,
}

impl KnownFolderRedirectionCaps {
    /// Decodes a raw `u32` bitmask returned by `IKnownFolder::GetRedirectionCapabilities`.
    pub const fn from_raw(raw_bits: u32) -> Self {
        let deny_policy_redirected = (raw_bits & KF_CAP_DENY_POLICY_REDIRECTED) != 0;
        let deny_policy = (raw_bits & KF_CAP_DENY_POLICY) != 0;
        let deny_permissions = (raw_bits & KF_CAP_DENY_PERMISSIONS) != 0;
        let known_deny =
            KF_CAP_DENY_POLICY_REDIRECTED | KF_CAP_DENY_POLICY | KF_CAP_DENY_PERMISSIONS;
        let deny_other = (raw_bits & (KF_CAP_DENY_ALL & !known_deny)) != 0;
        let redirectable = (raw_bits & KF_CAP_REDIRECTABLE) != 0;
        Self {
            raw_bits,
            redirectable,
            deny_policy_redirected,
            deny_policy,
            deny_permissions,
            deny_other,
        }
    }

    /// Constructs capabilities allowing redirection (useful for tests).
    pub const fn allow_redirect() -> Self {
        Self::from_raw(KF_CAP_ALLOW_ALL)
    }

    /// Returns `true` when any Windows policy or permission deny bit is set.
    #[inline]
    pub const fn is_denied(&self) -> bool {
        self.deny_policy_redirected || self.deny_policy || self.deny_permissions || self.deny_other
    }

    /// Returns `true` ONLY when `REDIRECTABLE` is set and NO deny bit is set.
    #[inline]
    pub const fn is_allowed(&self) -> bool {
        self.redirectable && !self.is_denied()
    }

    /// Human-readable Chinese reason describing why redirection is denied.
    pub fn deny_reason(&self) -> String {
        if self.deny_policy_redirected {
            "受组策略强制重定向限制（KF_REDIRECTION_CAPABILITIES_DENY_POLICY_REDIRECTED）"
                .to_string()
        } else if self.deny_policy {
            "受组策略禁止重定向（KF_REDIRECTION_CAPABILITIES_DENY_POLICY）".to_string()
        } else if self.deny_permissions {
            "当前用户缺少重定向权限（KF_REDIRECTION_CAPABILITIES_DENY_PERMISSIONS）".to_string()
        } else if self.deny_other {
            format!(
                "Windows 策略禁止重定向该已知文件夹（capabilities=0x{:08X}）",
                self.raw_bits
            )
        } else if !self.redirectable {
            format!(
                "Windows 报告该已知文件夹不可重定向（capabilities=0x{:08X}）",
                self.raw_bits
            )
        } else {
            String::new()
        }
    }
}

/// Execution mode for Known Folder redirection (Spec 09 §5.2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KnownFolderRedirectMode {
    /// Mode A (default): stream-copy + SHA-256 verify + atomic `Redirect` + clean verified source files.
    #[default]
    MoveExistingData,
    /// Mode B: create target directory + atomic `Redirect` only (existing files stay untouched).
    RedirectOnly,
}

impl KnownFolderRedirectMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MoveExistingData => "move_existing_data",
            Self::RedirectOnly => "redirect_only",
        }
    }
}

impl FromStr for KnownFolderRedirectMode {
    type Err = ActionError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "move_existing_data" | "move" | "migrate" => Ok(Self::MoveExistingData),
            "redirect_only" | "redirect" => Ok(Self::RedirectOnly),
            other => Err(ActionError::InvalidCommandParameter {
                template_id: "known_folder_redirect",
                parameter: "mode",
                reason: format!(
                    "unsupported Known Folder redirect mode '{other}' (expected move_existing_data or redirect_only)"
                ),
            }),
        }
    }
}

/// Target validation policy (production defaults enforce non-system fixed drive; sandbox tests
/// may relax the non-system-drive check when only `C:` exists in CI temp directories).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownFolderTargetPolicy {
    /// Require target drive != system drive (`%SystemDrive%`, default `true` in production).
    pub require_non_system_drive: bool,
    /// Explicit system drive upper-case (e.g. `"C:"`); `None` auto-derives from `PathGuard`.
    pub system_drive_override: Option<String>,
}

impl Default for KnownFolderTargetPolicy {
    fn default() -> Self {
        Self {
            require_non_system_drive: true,
            system_drive_override: None,
        }
    }
}

/// Low-level runtime error returned by [`KnownFolderRuntime`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownFolderRuntimeError {
    pub operation: &'static str,
    pub hresult: Option<i32>,
    pub message: String,
}

impl KnownFolderRuntimeError {
    pub fn new(operation: &'static str, hresult: Option<i32>, message: impl Into<String>) -> Self {
        Self {
            operation,
            hresult,
            message: message.into(),
        }
    }
}

impl fmt::Display for KnownFolderRuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.hresult {
            Some(hr) => write!(
                f,
                "{} failed (HRESULT 0x{:08X}): {}",
                self.operation, hr as u32, self.message
            ),
            None => write!(f, "{} failed: {}", self.operation, self.message),
        }
    }
}

impl std::error::Error for KnownFolderRuntimeError {}

/// Abstraction over Win32 `IKnownFolderManager` / `IKnownFolder` / `SHChangeNotify` / KFM probes
/// so every gate, two-phase copy/verify/redirect, cancellation, and rollback can be deterministically
/// tested without mutating the developer's real Windows Shell folders.
pub trait KnownFolderRuntime {
    /// Queries current filesystem path via `IKnownFolder::GetPath`.
    fn get_folder_path(&self, id: KnownFolderId) -> Result<PathBuf, KnownFolderRuntimeError>;

    /// Queries policy & permission flags via `IKnownFolder::GetRedirectionCapabilities`.
    fn get_redirection_capabilities(
        &self,
        id: KnownFolderId,
    ) -> Result<KnownFolderRedirectionCaps, KnownFolderRuntimeError>;

    /// Runs `IKnownFolderManager::Redirect(..., KF_REDIRECT_CHECK_ONLY, ...)`.
    fn redirect_check_only(
        &self,
        id: KnownFolderId,
        target: &Path,
    ) -> Result<(), KnownFolderRuntimeError>;

    /// Runs atomic `IKnownFolderManager::Redirect` with
    /// `KF_REDIRECT_COPY_SOURCE_DACL | KF_REDIRECT_OWNER_USER | KF_REDIRECT_EXCLUDE_ALL_KNOWN_SUBFOLDERS`
    /// (NEVER `KF_REDIRECT_COPY_CONTENTS` or `KF_REDIRECT_DEL_SOURCE_CONTENTS`).
    fn redirect_atomic(
        &self,
        id: KnownFolderId,
        target: &Path,
    ) -> Result<(), KnownFolderRuntimeError>;

    /// Emits `SHChangeNotify` so Explorer / Quick Access / Shell views refresh immediately.
    fn notify_shell_change(&self, old_path: &Path, new_path: &Path);

    /// Checks whether `path` is governed by an active Windows Cloud Filter sync root
    /// (`CfGetSyncRootInfoByPath`).
    fn is_in_active_cloud_sync_root(&self, path: &Path) -> bool;

    /// Reads configured OneDrive `UserFolder` roots from `HKCU\Software\Microsoft\OneDrive\Accounts\*`.
    fn hkcu_onedrive_folders(&self) -> Vec<PathBuf>;
}

/// Probe result for a single Known Folder returned by [`probe_known_folders_with`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownFolderProbeItem {
    pub folder_id: KnownFolderId,
    pub adapter_id: String,
    pub display_name: String,
    pub current_path: Option<String>,
    pub current_volume: Option<String>,
    pub is_on_system_drive: bool,
    pub exists_on_disk: bool,
    pub capabilities: KnownFolderRedirectionCaps,
    pub managed_by_onedrive: bool,
    pub can_redirect: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_reason: Option<String>,
    pub requires_app_compat_confirmation: bool,
    pub is_top_recommended: bool,
    #[serde(default)]
    pub nested_known_subfolders: Vec<KnownFolderId>,
}

/// Aggregated probe report across all 6 standard user content Known Folders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownFolderProbeReport {
    pub system_drive: String,
    pub folders: Vec<KnownFolderProbeItem>,
    pub onedrive_kfm_blocked_count: usize,
    pub policy_denied_count: usize,
    pub redirectable_count: usize,
}

/// Bundled runtime dependencies for testable Known Folder preflight, execution, and rollback.
pub struct KnownFolderDeps<'a, R, L, V> {
    pub guard: &'a PathGuard,
    pub runtime: &'a R,
    pub lock_inspector: &'a L,
    pub vol_probe: &'a V,
    pub policy: &'a KnownFolderTargetPolicy,
}

/// Request payload for Known Folder preflight & execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownFolderRedirectRequest {
    pub folder_id: KnownFolderId,
    pub target_path: String,
    #[serde(default)]
    pub mode: KnownFolderRedirectMode,
    /// Must be `true` when redirecting `Documents` or `Desktop` (`CONFIRM_KNOWN_FOLDER_APP_COMPAT`).
    #[serde(default)]
    pub confirm_app_compat: bool,
}

/// Dry-run preflight report for a Known Folder redirection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownFolderPreflightReport {
    pub folder_id: KnownFolderId,
    pub adapter_id: String,
    pub display_name: String,
    pub mode: KnownFolderRedirectMode,
    pub source_path: String,
    pub target_path: String,
    pub source_volume: String,
    pub target_volume: String,
    pub is_cross_volume: bool,
    pub capabilities: KnownFolderRedirectionCaps,
    pub file_count: u64,
    pub logical_bytes: u64,
    pub physical_bytes: u64,
    pub required_free_bytes: u64,
    pub target_available_bytes: u64,
    pub lock_report: LockCheckReport,
    pub nested_known_subfolders: Vec<String>,
    pub skipped_reparse_entries: usize,
    pub requires_app_compat_confirmation: bool,
    pub warnings: Vec<String>,
}

/// Persisted JSON snapshot written to `relocation_records.before_state_json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownFolderBeforeState {
    pub folder_id: KnownFolderId,
    pub guid: String,
    pub previous_path: String,
    pub mode: KnownFolderRedirectMode,
    pub nested_known_subfolders: Vec<String>,
}

/// Persisted JSON snapshot written to `relocation_records.after_state_json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownFolderAfterState {
    pub folder_id: KnownFolderId,
    pub new_path: String,
    pub verified_get_path: String,
    pub sha256_root: Option<String>,
    pub cleaned_source_files: u64,
    pub remaining_source_files: Vec<String>,
    pub freed_source_bytes: u64,
}

/// Per-file verification entry captured during Phase 1 stream copy + SHA-256 verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopiedKnownFileRecord {
    /// Relative path using `/` separators.
    pub rel_path: String,
    pub source_full_path: PathBuf,
    pub target_full_path: PathBuf,
    pub logical_bytes: u64,
    pub physical_bytes: u64,
    pub mtime_ms: i64,
    pub sha256: String,
    /// `true` when `conflict_skip_mode` matched an identical pre-existing file at `target_full_path`
    /// without writing it; `cleanup_staged_target` MUST NEVER delete pre-existing user files (P1-4).
    #[serde(default)]
    pub target_existed_before: bool,
}

/// Intermediate state produced by Phase 1 (`stage_known_folder_copy_with`) and consumed by Phase 2
/// (`commit_known_folder_redirect_with`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownFolderStagedCopy {
    pub record_id: String,
    pub folder_id: KnownFolderId,
    pub source_path: PathBuf,
    pub target_path: PathBuf,
    pub source_volume: String,
    pub target_volume: String,
    pub is_cross_volume: bool,
    pub created_target_dir: bool,
    pub created_target_subdirs: Vec<PathBuf>,
    pub files: Vec<CopiedKnownFileRecord>,
    pub sha256_root: String,
    pub copied_logical_bytes: u64,
    pub copied_physical_bytes: u64,
    pub nested_known_subfolders: Vec<String>,
    pub skipped_reparse_entries: usize,
}

/// Final execution report returned by `commit_known_folder_redirect_with` or
/// `execute_known_folder_redirect_with`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownFolderRedirectReport {
    pub record_id: String,
    pub folder_id: KnownFolderId,
    pub mode: KnownFolderRedirectMode,
    pub status: RelocationStatus,
    pub source_path: String,
    pub target_path: String,
    pub source_volume: String,
    pub target_volume: String,
    pub is_cross_volume: bool,
    pub moved_files: u64,
    pub moved_bytes: u64,
    pub freed_source_bytes: u64,
    pub cleaned_source_files: u64,
    pub remaining_source_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_root: Option<String>,
    pub shell_notified: bool,
    pub warnings: Vec<String>,
}

/// Request options for rolling back a `known_folder` `relocation_records` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownFolderRollbackOptions {
    /// Whether to stream-copy files from the redirected path back to `previous_path` (`default: true`).
    pub move_data_back: bool,
}

impl Default for KnownFolderRollbackOptions {
    fn default() -> Self {
        Self {
            move_data_back: true,
        }
    }
}

/// Report returned by [`rollback_known_folder_relocation_with`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownFolderRollbackReport {
    pub record_id: String,
    pub folder_id: KnownFolderId,
    pub previous_path: String,
    pub restored_from_path: String,
    pub moved_data_back: bool,
    pub restored_files: u64,
    pub restored_bytes: u64,
    pub skipped_conflict_files: Vec<String>,
    pub remaining_at_redirected_files: Vec<String>,
    pub shell_notified: bool,
    pub warnings: Vec<String>,
    pub record: RelocationRecord,
}

/// Probes all 6 standard Known Folders using real Win32 COM STA APIs.
pub fn probe_known_folders(guard: &PathGuard) -> KnownFolderProbeReport {
    let runtime = WindowsKnownFolderRuntime;
    probe_known_folders_with(guard, &runtime, &KnownFolderTargetPolicy::default())
}

/// Testable probe entry point accepting an injected [`KnownFolderRuntime`].
pub fn probe_known_folders_with<R: KnownFolderRuntime>(
    guard: &PathGuard,
    runtime: &R,
    policy: &KnownFolderTargetPolicy,
) -> KnownFolderProbeReport {
    let system_drive = resolve_system_drive_upper(guard, policy);
    let hkcu_od_canonical = collect_canonical_hkcu_onedrive_roots(runtime);

    let mut raw_paths: BTreeMap<KnownFolderId, Option<PathBuf>> = BTreeMap::new();
    let mut canonical_paths: BTreeMap<KnownFolderId, String> = BTreeMap::new();
    for id in KnownFolderId::ALL {
        match runtime.get_folder_path(id) {
            Ok(p) => {
                if let Ok(canon) = canonicalize_path(&p) {
                    canonical_paths.insert(id, canon);
                }
                raw_paths.insert(id, Some(p));
            }
            Err(_) => {
                raw_paths.insert(id, None);
            }
        }
    }

    let mut folders = Vec::with_capacity(KnownFolderId::ALL.len());
    let mut onedrive_kfm_blocked_count = 0usize;
    let mut policy_denied_count = 0usize;
    let mut redirectable_count = 0usize;

    for id in KnownFolderId::ALL {
        let current_path_buf = raw_paths.get(&id).cloned().flatten();
        let current_path_str = current_path_buf
            .as_ref()
            .map(|p| p.to_string_lossy().to_string());
        let current_volume = current_path_str
            .as_deref()
            .and_then(extract_drive_upper_str);
        let is_on_system_drive = current_volume
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case(&system_drive));
        let exists_on_disk = current_path_buf.as_ref().is_some_and(|p| p.is_dir());

        let caps = runtime
            .get_redirection_capabilities(id)
            .unwrap_or_else(|_| KnownFolderRedirectionCaps::from_raw(0));

        let managed_by_onedrive = current_path_buf.as_ref().is_some_and(|p| {
            is_known_folder_managed_by_onedrive(p, guard, runtime, &hkcu_od_canonical)
        });

        let mut nested_known_subfolders = Vec::new();
        if let Some(self_canon) = canonical_paths.get(&id) {
            for (&other_id, other_canon) in &canonical_paths {
                if other_id != id
                    && other_canon != self_canon
                    && is_exact_or_under(other_canon, self_canon)
                {
                    nested_known_subfolders.push(other_id);
                }
            }
        }

        let (can_redirect, block_code, block_reason) = if current_path_buf.is_none() {
            (
                false,
                Some("known_folder_unavailable".to_string()),
                Some(format!(
                    "无法从 Windows Shell 解析 {} 的当前路径",
                    id.display_name()
                )),
            )
        } else if managed_by_onedrive {
            onedrive_kfm_blocked_count += 1;
            (
                false,
                Some("known_folder_managed_by_onedrive".to_string()),
                Some(KNOWN_FOLDER_ONEDRIVE_KFM_GUIDANCE.to_string()),
            )
        } else if !caps.is_allowed() {
            policy_denied_count += 1;
            (
                false,
                Some("known_folder_policy_denied".to_string()),
                Some(caps.deny_reason()),
            )
        } else {
            redirectable_count += 1;
            (true, None, None)
        };

        folders.push(KnownFolderProbeItem {
            folder_id: id,
            adapter_id: id.adapter_id().to_string(),
            display_name: id.display_name().to_string(),
            current_path: current_path_str,
            current_volume,
            is_on_system_drive,
            exists_on_disk,
            capabilities: caps,
            managed_by_onedrive,
            can_redirect,
            block_code,
            block_reason,
            requires_app_compat_confirmation: id.requires_app_compat_confirmation(),
            is_top_recommended: id.is_top_recommended(),
            nested_known_subfolders,
        });
    }

    KnownFolderProbeReport {
        system_drive,
        folders,
        onedrive_kfm_blocked_count,
        policy_denied_count,
        redirectable_count,
    }
}

/// Runs full dry-run preflight for Known Folder redirection using real Win32 runtimes.
pub fn preflight_known_folder_redirect(
    guard: &PathGuard,
    req: &KnownFolderRedirectRequest,
) -> Result<KnownFolderPreflightReport, ActionError> {
    let runtime = WindowsKnownFolderRuntime;
    let lock_inspector = WindowsRestartManager;
    let vol_probe = WindowsVolumeProbe;
    preflight_known_folder_redirect_with(
        guard,
        &runtime,
        &lock_inspector,
        &vol_probe,
        req,
        &KnownFolderTargetPolicy::default(),
    )
}

/// Testable dry-run preflight enforcing all 4 hard gates + `KF_REDIRECT_CHECK_ONLY` +
/// Restart Manager lock check + `> max(logical, physical) * 1.1` free space validation.
pub fn preflight_known_folder_redirect_with<R, L, V>(
    guard: &PathGuard,
    runtime: &R,
    lock_inspector: &L,
    vol_probe: &V,
    req: &KnownFolderRedirectRequest,
    policy: &KnownFolderTargetPolicy,
) -> Result<KnownFolderPreflightReport, ActionError>
where
    R: KnownFolderRuntime,
    L: LockInspector,
    V: VolumeProbe,
{
    let folder_id = req.folder_id;
    let source_path = runtime.get_folder_path(folder_id).map_err(|err| {
        ActionError::KnownFolderRedirectFailed {
            folder: folder_id.as_str().to_string(),
            operation: err.operation,
            hresult: err.hresult,
            reason: err.message,
        }
    })?;
    let source_canonical = canonicalize_path(&source_path)?;

    // Gate 1: OneDrive KFM & cloud sync mutual exclusion (Spec 09 §5.1 item 1)
    let hkcu_od_canonical = collect_canonical_hkcu_onedrive_roots(runtime);
    if is_known_folder_managed_by_onedrive(&source_path, guard, runtime, &hkcu_od_canonical) {
        return Err(ActionError::KnownFolderManagedByOneDrive {
            folder: folder_id.as_str().to_string(),
            path: source_path.display().to_string(),
            reason: KNOWN_FOLDER_ONEDRIVE_KFM_GUIDANCE.to_string(),
        });
    }

    // Gate 2: Windows group policy & permissions check (`GetRedirectionCapabilities`)
    let caps = runtime
        .get_redirection_capabilities(folder_id)
        .map_err(|err| ActionError::KnownFolderRedirectFailed {
            folder: folder_id.as_str().to_string(),
            operation: err.operation,
            hresult: err.hresult,
            reason: err.message,
        })?;
    if !caps.is_allowed() {
        return Err(ActionError::KnownFolderPolicyDenied {
            folder: folder_id.as_str().to_string(),
            capabilities_bits: caps.raw_bits,
            reason: caps.deny_reason(),
        });
    }

    // Gate 3: Target directory safety, local fixed non-system drive, non-root, empty, & nesting isolation
    let target_raw = req.target_path.trim();
    if target_raw.is_empty() {
        return Err(ActionError::KnownFolderTargetInvalid {
            folder: folder_id.as_str().to_string(),
            target: String::new(),
            reason: "目标迁移路径不能为空".to_string(),
        });
    }
    let target_path = PathBuf::from(target_raw);
    let target_canonical =
        canonicalize_path(&target_path).map_err(|err| ActionError::KnownFolderTargetInvalid {
            folder: folder_id.as_str().to_string(),
            target: target_raw.to_string(),
            reason: err.to_string(),
        })?;

    validate_known_folder_target(
        &KnownFolderDeps {
            guard,
            runtime,
            lock_inspector,
            vol_probe,
            policy,
        },
        folder_id,
        &source_canonical,
        &target_path,
        &target_canonical,
        true,
    )?;

    // Gate 4: Secondary app-compatibility confirmation for Documents & Desktop
    if folder_id.requires_app_compat_confirmation() && !req.confirm_app_compat {
        return Err(ActionError::KnownFolderConfirmationRequired {
            folder: folder_id.as_str().to_string(),
            confirmation_key: CONFIRM_KNOWN_FOLDER_APP_COMPAT,
            reason: format!(
                "重定向 {} 可能影响硬编码旧路径或在此存放配置的第三方软件，请先显式确认 ({CONFIRM_KNOWN_FOLDER_APP_COMPAT})",
                folder_id.display_name()
            ),
        });
    }

    // Win32 dry-run check (`KF_REDIRECT_CHECK_ONLY`)
    runtime
        .redirect_check_only(folder_id, &target_path)
        .map_err(|err| ActionError::KnownFolderRedirectFailed {
            folder: folder_id.as_str().to_string(),
            operation: err.operation,
            hresult: err.hresult,
            reason: err.message,
        })?;

    let source_volume =
        extract_drive_upper_str(&source_canonical).ok_or_else(|| ActionError::InvalidPath {
            path: source_path.display().to_string(),
            reason: "无法解析源已知文件夹所在盘符".to_string(),
        })?;
    let target_volume = extract_drive_upper_str(&target_canonical).ok_or_else(|| {
        ActionError::KnownFolderTargetInvalid {
            folder: folder_id.as_str().to_string(),
            target: target_raw.to_string(),
            reason: "无法解析目标迁移路径所在盘符".to_string(),
        }
    })?;
    let is_cross_volume = !source_volume.eq_ignore_ascii_case(&target_volume);

    let nested_known_subfolders =
        collect_nested_known_subfolders(folder_id, &source_canonical, runtime);
    let nested_canonical: Vec<String> = nested_known_subfolders
        .iter()
        .filter_map(|p| canonicalize_path(p).ok())
        .collect();

    let mut warnings = Vec::new();
    if folder_id.requires_app_compat_confirmation() {
        warnings.push(format!(
            "{} 可能被部分第三方软件用于存放配置或硬编码路径，迁移后如遇异常可在治理中心一键回滚。",
            folder_id.display_name()
        ));
    }
    if !nested_known_subfolders.is_empty() {
        warnings.push(format!(
            "检测到 {} 个嵌套已知子目录，迁移时将自动排除并保持独立（KF_REDIRECT_EXCLUDE_ALL_KNOWN_SUBFOLDERS）。",
            nested_known_subfolders.len()
        ));
    }

    let (file_count, logical_bytes, physical_bytes, skipped_reparse_entries, lock_report) = if req
        .mode
        == KnownFolderRedirectMode::MoveExistingData
        && source_path.is_dir()
    {
        let scan = scan_known_folder_contents(&source_path, &nested_canonical)?;
        if scan.skipped_reparse_entries > 0 {
            warnings.push(format!(
                "已跳过源目录中 {} 个重解析点/符号链接项以防越界复制或误删外部目标。",
                scan.skipped_reparse_entries
            ));
        }
        let lock_report =
            lock_inspector.inspect_path(&source_path, &LockCheckOptions::default())?;
        if lock_report.truncated {
            warnings.push(
                    "源目录文件数或深度超出单次占用扫描上限（Restart Manager 已截断），若迁移时存在漏网占用文件将自动保留在原位并诚实报告部分完成。".to_string(),
                );
        }
        lock_report.ensure_unlocked()?;
        (
            scan.file_count,
            scan.logical_bytes,
            scan.physical_bytes,
            scan.skipped_reparse_entries,
            lock_report,
        )
    } else {
        (
            0,
            0,
            0,
            0,
            LockCheckReport {
                target_path: source_path.clone(),
                scanned_file_count: 0,
                truncated: false,
                processes: Vec::new(),
                reboot_reasons: 0,
            },
        )
    };

    let target_available_bytes =
        vol_probe.available_space(Path::new(&format!("{target_volume}\\")))?;
    let required_free_bytes = if req.mode == KnownFolderRedirectMode::MoveExistingData {
        compute_required_space_with_margin(logical_bytes, physical_bytes)
    } else {
        0
    };
    if req.mode == KnownFolderRedirectMode::MoveExistingData
        && target_available_bytes <= required_free_bytes
        && (logical_bytes > 0 || physical_bytes > 0)
    {
        return Err(ActionError::InsufficientSpace {
            path: target_path,
            required_bytes: required_free_bytes.saturating_add(1),
            available_bytes: target_available_bytes,
        });
    }

    Ok(KnownFolderPreflightReport {
        folder_id,
        adapter_id: folder_id.adapter_id().to_string(),
        display_name: folder_id.display_name().to_string(),
        mode: req.mode,
        source_path: source_path.display().to_string(),
        target_path: target_path.display().to_string(),
        source_volume,
        target_volume,
        is_cross_volume,
        capabilities: caps,
        file_count,
        logical_bytes,
        physical_bytes,
        required_free_bytes,
        target_available_bytes,
        lock_report,
        nested_known_subfolders: nested_known_subfolders
            .into_iter()
            .map(|p| p.display().to_string())
            .collect(),
        skipped_reparse_entries,
        requires_app_compat_confirmation: folder_id.requires_app_compat_confirmation(),
        warnings,
    })
}

/// Phase 1 of Mode A (`MoveExistingData`): persists `relocation_records(running)`, stream-copies
/// `source -> target` with progress & `CancelToken`, and verifies independent source/target SHA-256
/// digests.
///
/// On cancellation or any error, cleans up ONLY newly written target content and settles the
/// `relocation_records` row to `failed`, leaving the source directory completely untouched.
pub fn stage_known_folder_copy_with<R, L, V, F>(
    deps: &KnownFolderDeps<'_, R, L, V>,
    ledger: &mut RelocationLedgerStore,
    req: &KnownFolderRedirectRequest,
    cancel: &CancelToken,
    on_progress: &mut F,
) -> Result<KnownFolderStagedCopy, ActionError>
where
    R: KnownFolderRuntime,
    L: LockInspector,
    V: VolumeProbe,
    F: FnMut(ActionProgress),
{
    if req.mode != KnownFolderRedirectMode::MoveExistingData {
        return Err(ActionError::InvalidCommandParameter {
            template_id: "known_folder_redirect",
            parameter: "mode",
            reason: "stage_known_folder_copy_with requires MoveExistingData mode".to_string(),
        });
    }

    let preflight = preflight_known_folder_redirect_with(
        deps.guard,
        deps.runtime,
        deps.lock_inspector,
        deps.vol_probe,
        req,
        deps.policy,
    )?;

    let source_path = PathBuf::from(&preflight.source_path);
    let target_path = PathBuf::from(&preflight.target_path);
    let record_id = generate_relocation_record_id();

    let before_state = KnownFolderBeforeState {
        folder_id: req.folder_id,
        guid: req.folder_id.guid_str().to_string(),
        previous_path: preflight.source_path.clone(),
        mode: req.mode,
        nested_known_subfolders: preflight.nested_known_subfolders.clone(),
    };
    let before_state_json =
        serde_json::to_string(&before_state).map_err(|err| ActionError::CorruptedData {
            message: format!("failed to serialize before_state_json: {err}"),
        })?;

    ledger.begin_record(&NewRelocationRecord {
        record_id: record_id.clone(),
        relocation_kind: RelocationKind::KnownFolder,
        adapter_id: req.folder_id.adapter_id().to_string(),
        display_name: req.folder_id.display_name().to_string(),
        source_path: preflight.source_path.clone(),
        target_path: preflight.target_path.clone(),
        reversible: true,
        before_state_json,
        config_backup_path: None,
        note: Some("phase 1: streaming copy & SHA-256 verification".to_string()),
        created_at_ms: None,
    })?;

    let created_target_dir = !target_path.exists();
    if created_target_dir {
        if let Err(err) = fs::create_dir_all(&target_path) {
            let _ = ledger.finish_record(
                &record_id,
                &RelocationCompletion {
                    status: RelocationStatus::Failed,
                    moved_bytes: 0,
                    file_count: 0,
                    after_state_json: None,
                    config_backup_path: None,
                    note: Some(format!("failed to create target directory: {err}")),
                    reclaimed_audit_bytes: 0,
                    updated_at_ms: None,
                },
            );
            return Err(ActionError::Io(err));
        }
    }

    let nested_canonical: Vec<String> = preflight
        .nested_known_subfolders
        .iter()
        .filter_map(|p| canonicalize_action_path(p).ok())
        .collect();

    let mut stage_out = TreeCopyScratch::default();
    let copy_res = stream_copy_and_verify_tree(
        &TreeCopySpec {
            source_root: &source_path,
            target_root: &target_path,
            nested_known_canonical: &nested_canonical,
            total_files_hint: preflight.file_count,
            total_bytes_hint: preflight.logical_bytes,
            conflict_skip_mode: false,
        },
        cancel,
        on_progress,
        &mut stage_out,
    );
    let copied_files = stage_out.copied_files;
    let created_subdirs = stage_out.created_subdirs;
    let skipped_reparse = stage_out.skipped_reparse;

    if let Err(err) = copy_res {
        cleanup_staged_target(
            &target_path,
            created_target_dir,
            &copied_files,
            &created_subdirs,
        );
        let note = match &err {
            ActionError::Cancelled { message, .. } => {
                format!(
                    "cancelled during copy/verify; target cleaned up, source untouched: {message}"
                )
            }
            other => format!("copy/verify failed; target cleaned up, source untouched: {other}"),
        };
        let _ = ledger.finish_record(
            &record_id,
            &RelocationCompletion {
                status: RelocationStatus::Failed,
                moved_bytes: 0,
                file_count: 0,
                after_state_json: None,
                config_backup_path: None,
                note: Some(note),
                reclaimed_audit_bytes: 0,
                updated_at_ms: None,
            },
        );
        return Err(err);
    }

    let sha256_root = compute_manifest_root_digest(&copied_files);
    let copied_logical_bytes: u64 = copied_files.iter().map(|f| f.logical_bytes).sum();
    let copied_physical_bytes: u64 = copied_files.iter().map(|f| f.physical_bytes).sum();

    let _ = ledger.update_running_progress(
        &record_id,
        copied_physical_bytes,
        copied_files.len() as u64,
        None,
        Some("phase 1 verified; awaiting atomic IKnownFolderManager::Redirect"),
        None,
    );

    Ok(KnownFolderStagedCopy {
        record_id,
        folder_id: req.folder_id,
        source_path,
        target_path,
        source_volume: preflight.source_volume,
        target_volume: preflight.target_volume,
        is_cross_volume: preflight.is_cross_volume,
        created_target_dir,
        created_target_subdirs: created_subdirs,
        files: copied_files,
        sha256_root,
        copied_logical_bytes,
        copied_physical_bytes,
        nested_known_subfolders: preflight.nested_known_subfolders,
        skipped_reparse_entries: skipped_reparse,
    })
}

/// Aborts an uncommitted [`KnownFolderStagedCopy`] (e.g. when the user cancels between Phase 1 and
/// Phase 2 in an `ActionPlan`), deleting only newly written target content and marking the ledger
/// row `failed` while leaving the source directory completely intact.
pub fn abort_staged_known_folder_copy_with(
    ledger: &mut RelocationLedgerStore,
    staged: &KnownFolderStagedCopy,
    reason: &str,
) {
    cleanup_staged_target(
        &staged.target_path,
        staged.created_target_dir,
        &staged.files,
        &staged.created_target_subdirs,
    );
    let _ = ledger.finish_record(
        &staged.record_id,
        &RelocationCompletion {
            status: RelocationStatus::Failed,
            moved_bytes: 0,
            file_count: 0,
            after_state_json: None,
            config_backup_path: None,
            note: Some(reason.to_string()),
            reclaimed_audit_bytes: 0,
            updated_at_ms: None,
        },
    );
}

/// Phase 2 of Mode A (`MoveExistingData`): calls atomic `IKnownFolderManager::Redirect`, verifies
/// `IKnownFolder::GetPath == target`, cleans only verified unchanged source files (keeping nested
/// known subfolders, `desktop.ini`, and any modified/locked stragglers), fires `SHChangeNotify`,
/// and settles `relocation_records` + `audit_logs` atomically.
pub fn commit_known_folder_redirect_with<R: KnownFolderRuntime>(
    runtime: &R,
    ledger: &mut RelocationLedgerStore,
    staged: &KnownFolderStagedCopy,
) -> Result<KnownFolderRedirectReport, ActionError> {
    // Atomic Shell redirection (NO COPY_CONTENTS / DEL_SOURCE_CONTENTS)
    if let Err(err) = runtime.redirect_atomic(staged.folder_id, &staged.target_path) {
        let action_err = ActionError::KnownFolderRedirectFailed {
            folder: staged.folder_id.as_str().to_string(),
            operation: err.operation,
            hresult: err.hresult,
            reason: err.message,
        };
        abort_staged_known_folder_copy_with(
            ledger,
            staged,
            &format!("atomic Redirect failed before switch; source untouched: {action_err}"),
        );
        return Err(action_err);
    }

    // Verify `IKnownFolder::GetPath` now equals target before touching ANY source file!
    let verified_path = runtime.get_folder_path(staged.folder_id).map_err(|err| {
        ActionError::KnownFolderRedirectFailed {
            folder: staged.folder_id.as_str().to_string(),
            operation: err.operation,
            hresult: err.hresult,
            reason: format!("post-redirect GetPath failed: {}", err.message),
        }
    })?;
    let verified_canon = canonicalize_path(&verified_path)?;
    let target_canon = canonicalize_path(&staged.target_path)?;
    if verified_canon != target_canon {
        let err = ActionError::KnownFolderRedirectFailed {
            folder: staged.folder_id.as_str().to_string(),
            operation: "VerifyGetPath",
            hresult: None,
            reason: format!(
                "post-redirect GetPath mismatch: expected '{}', got '{}'; source files preserved",
                staged.target_path.display(),
                verified_path.display()
            ),
        };
        let _ = ledger.finish_record(
            &staged.record_id,
            &RelocationCompletion {
                status: RelocationStatus::Failed,
                moved_bytes: 0,
                file_count: 0,
                after_state_json: None,
                config_backup_path: None,
                note: Some(err.to_string()),
                reclaimed_audit_bytes: 0,
                updated_at_ms: None,
            },
        );
        return Err(err);
    }

    // Step 4: Clean ONLY verified unchanged source files (keep nested known subfolders & desktop.ini)
    let mut cleaned_source_files = 0u64;
    let mut freed_source_bytes = 0u64;
    let mut remaining_source_files = Vec::new();

    for file in &staged.files {
        match verify_source_file_unchanged(file) {
            Ok(true) => match fs::remove_file(&file.source_full_path) {
                Ok(()) => {
                    cleaned_source_files += 1;
                    freed_source_bytes = freed_source_bytes.saturating_add(file.physical_bytes);
                }
                Err(_) => {
                    remaining_source_files.push(file.rel_path.clone());
                }
            },
            Ok(false) | Err(_) => {
                remaining_source_files.push(file.rel_path.clone());
            }
        }
    }

    // Best-effort removal of now-empty old subdirectories (never removes source root or nested known folders)
    let nested_canonical: Vec<String> = staged
        .nested_known_subfolders
        .iter()
        .filter_map(|p| canonicalize_action_path(p).ok())
        .collect();
    prune_empty_subdirectories(&staged.source_path, &nested_canonical);

    // Notify Explorer / Shell of the new location
    runtime.notify_shell_change(&staged.source_path, &staged.target_path);

    let status = if remaining_source_files.is_empty() {
        RelocationStatus::Active
    } else {
        RelocationStatus::Partial
    };

    let mut warnings = Vec::new();
    if !remaining_source_files.is_empty() {
        warnings.push(format!(
            "已知文件夹已成功切换至新位置，但原目录有 {} 个文件在迁移期间被修改或被占用，已安全保留在原位未强删。",
            remaining_source_files.len()
        ));
    }

    let after_state = KnownFolderAfterState {
        folder_id: staged.folder_id,
        new_path: staged.target_path.display().to_string(),
        verified_get_path: verified_path.display().to_string(),
        sha256_root: Some(staged.sha256_root.clone()),
        cleaned_source_files,
        remaining_source_files: remaining_source_files.clone(),
        freed_source_bytes,
    };
    let after_state_json =
        serde_json::to_string(&after_state).map_err(|err| ActionError::CorruptedData {
            message: format!("failed to serialize after_state_json: {err}"),
        })?;

    let reclaimed_audit_bytes = if staged.is_cross_volume {
        freed_source_bytes
    } else {
        0
    };
    let note = if remaining_source_files.is_empty() {
        Some(format!(
            "redirected {} -> {} ({} files verified via SHA-256)",
            staged.source_path.display(),
            staged.target_path.display(),
            staged.files.len()
        ))
    } else {
        Some(format!(
            "redirected with {} remaining source file(s) preserved (modified or locked)",
            remaining_source_files.len()
        ))
    };

    ledger.finish_record(
        &staged.record_id,
        &RelocationCompletion {
            status,
            moved_bytes: staged.copied_physical_bytes,
            file_count: staged.files.len() as u64,
            after_state_json: Some(after_state_json),
            config_backup_path: None,
            note,
            reclaimed_audit_bytes,
            updated_at_ms: None,
        },
    )?;

    Ok(KnownFolderRedirectReport {
        record_id: staged.record_id.clone(),
        folder_id: staged.folder_id,
        mode: KnownFolderRedirectMode::MoveExistingData,
        status,
        source_path: staged.source_path.display().to_string(),
        target_path: staged.target_path.display().to_string(),
        source_volume: staged.source_volume.clone(),
        target_volume: staged.target_volume.clone(),
        is_cross_volume: staged.is_cross_volume,
        moved_files: staged.files.len() as u64,
        moved_bytes: staged.copied_physical_bytes,
        freed_source_bytes,
        cleaned_source_files,
        remaining_source_files,
        sha256_root: Some(staged.sha256_root.clone()),
        shell_notified: true,
        warnings,
    })
}

/// Executes Mode B (`RedirectOnly`): creates target directory, atomically redirects via
/// `IKnownFolderManager::Redirect`, verifies `GetPath == target`, emits `SHChangeNotify`, and
/// persists `relocation_records` + `audit_logs` (`moved_bytes = 0`).
pub fn execute_known_folder_redirect_only_with<R, L, V>(
    guard: &PathGuard,
    runtime: &R,
    lock_inspector: &L,
    vol_probe: &V,
    ledger: &mut RelocationLedgerStore,
    req: &KnownFolderRedirectRequest,
    policy: &KnownFolderTargetPolicy,
) -> Result<KnownFolderRedirectReport, ActionError>
where
    R: KnownFolderRuntime,
    L: LockInspector,
    V: VolumeProbe,
{
    let mut redirect_req = req.clone();
    redirect_req.mode = KnownFolderRedirectMode::RedirectOnly;
    let preflight = preflight_known_folder_redirect_with(
        guard,
        runtime,
        lock_inspector,
        vol_probe,
        &redirect_req,
        policy,
    )?;

    let source_path = PathBuf::from(&preflight.source_path);
    let target_path = PathBuf::from(&preflight.target_path);
    let record_id = generate_relocation_record_id();

    let before_state = KnownFolderBeforeState {
        folder_id: req.folder_id,
        guid: req.folder_id.guid_str().to_string(),
        previous_path: preflight.source_path.clone(),
        mode: KnownFolderRedirectMode::RedirectOnly,
        nested_known_subfolders: preflight.nested_known_subfolders.clone(),
    };
    let before_state_json =
        serde_json::to_string(&before_state).map_err(|err| ActionError::CorruptedData {
            message: format!("failed to serialize before_state_json: {err}"),
        })?;

    ledger.begin_record(&NewRelocationRecord {
        record_id: record_id.clone(),
        relocation_kind: RelocationKind::KnownFolder,
        adapter_id: req.folder_id.adapter_id().to_string(),
        display_name: req.folder_id.display_name().to_string(),
        source_path: preflight.source_path.clone(),
        target_path: preflight.target_path.clone(),
        reversible: true,
        before_state_json,
        config_backup_path: None,
        note: Some("redirect_only: switching Shell folder without moving old files".to_string()),
        created_at_ms: None,
    })?;

    let created_target_dir = !target_path.exists();
    if created_target_dir {
        if let Err(err) = fs::create_dir_all(&target_path) {
            let _ = ledger.finish_record(
                &record_id,
                &RelocationCompletion {
                    status: RelocationStatus::Failed,
                    moved_bytes: 0,
                    file_count: 0,
                    after_state_json: None,
                    config_backup_path: None,
                    note: Some(format!("failed to create target directory: {err}")),
                    reclaimed_audit_bytes: 0,
                    updated_at_ms: None,
                },
            );
            return Err(ActionError::Io(err));
        }
    }

    if let Err(err) = runtime.redirect_atomic(req.folder_id, &target_path) {
        if created_target_dir {
            let _ = fs::remove_dir(&target_path);
        }
        let action_err = ActionError::KnownFolderRedirectFailed {
            folder: req.folder_id.as_str().to_string(),
            operation: err.operation,
            hresult: err.hresult,
            reason: err.message,
        };
        let _ = ledger.finish_record(
            &record_id,
            &RelocationCompletion {
                status: RelocationStatus::Failed,
                moved_bytes: 0,
                file_count: 0,
                after_state_json: None,
                config_backup_path: None,
                note: Some(action_err.to_string()),
                reclaimed_audit_bytes: 0,
                updated_at_ms: None,
            },
        );
        return Err(action_err);
    }

    let verified_path = runtime.get_folder_path(req.folder_id).map_err(|err| {
        ActionError::KnownFolderRedirectFailed {
            folder: req.folder_id.as_str().to_string(),
            operation: err.operation,
            hresult: err.hresult,
            reason: format!("post-redirect GetPath failed: {}", err.message),
        }
    })?;
    let verified_canon = canonicalize_path(&verified_path)?;
    let target_canon = canonicalize_path(&target_path)?;
    if verified_canon != target_canon {
        let err = ActionError::KnownFolderRedirectFailed {
            folder: req.folder_id.as_str().to_string(),
            operation: "VerifyGetPath",
            hresult: None,
            reason: format!(
                "post-redirect GetPath mismatch: expected '{}', got '{}'",
                target_path.display(),
                verified_path.display()
            ),
        };
        let _ = ledger.finish_record(
            &record_id,
            &RelocationCompletion {
                status: RelocationStatus::Failed,
                moved_bytes: 0,
                file_count: 0,
                after_state_json: None,
                config_backup_path: None,
                note: Some(err.to_string()),
                reclaimed_audit_bytes: 0,
                updated_at_ms: None,
            },
        );
        return Err(err);
    }

    runtime.notify_shell_change(&source_path, &target_path);

    let after_state = KnownFolderAfterState {
        folder_id: req.folder_id,
        new_path: target_path.display().to_string(),
        verified_get_path: verified_path.display().to_string(),
        sha256_root: None,
        cleaned_source_files: 0,
        remaining_source_files: Vec::new(),
        freed_source_bytes: 0,
    };
    let after_state_json =
        serde_json::to_string(&after_state).map_err(|err| ActionError::CorruptedData {
            message: format!("failed to serialize after_state_json: {err}"),
        })?;

    ledger.finish_record(
        &record_id,
        &RelocationCompletion {
            status: RelocationStatus::Active,
            moved_bytes: 0,
            file_count: 0,
            after_state_json: Some(after_state_json),
            config_backup_path: None,
            note: Some("redirect_only completed; old files left at original path".to_string()),
            reclaimed_audit_bytes: 0,
            updated_at_ms: None,
        },
    )?;

    Ok(KnownFolderRedirectReport {
        record_id,
        folder_id: req.folder_id,
        mode: KnownFolderRedirectMode::RedirectOnly,
        status: RelocationStatus::Active,
        source_path: preflight.source_path,
        target_path: preflight.target_path,
        source_volume: preflight.source_volume,
        target_volume: preflight.target_volume,
        is_cross_volume: preflight.is_cross_volume,
        moved_files: 0,
        moved_bytes: 0,
        freed_source_bytes: 0,
        cleaned_source_files: 0,
        remaining_source_files: Vec::new(),
        sha256_root: None,
        shell_notified: true,
        warnings: preflight.warnings,
    })
}

/// Full end-to-end Known Folder redirection supporting both `MoveExistingData` and `RedirectOnly`
/// using real Win32 runtimes.
pub fn execute_known_folder_redirect<F>(
    guard: &PathGuard,
    ledger: &mut RelocationLedgerStore,
    req: &KnownFolderRedirectRequest,
    cancel: &CancelToken,
    on_progress: &mut F,
) -> Result<KnownFolderRedirectReport, ActionError>
where
    F: FnMut(ActionProgress),
{
    let runtime = WindowsKnownFolderRuntime;
    let lock_inspector = WindowsRestartManager;
    let vol_probe = WindowsVolumeProbe;
    let policy = KnownFolderTargetPolicy::default();
    let deps = KnownFolderDeps {
        guard,
        runtime: &runtime,
        lock_inspector: &lock_inspector,
        vol_probe: &vol_probe,
        policy: &policy,
    };
    execute_known_folder_redirect_with(&deps, ledger, req, cancel, on_progress)
}

/// Testable full end-to-end Known Folder redirection accepting injected runtimes.
pub fn execute_known_folder_redirect_with<R, L, V, F>(
    deps: &KnownFolderDeps<'_, R, L, V>,
    ledger: &mut RelocationLedgerStore,
    req: &KnownFolderRedirectRequest,
    cancel: &CancelToken,
    on_progress: &mut F,
) -> Result<KnownFolderRedirectReport, ActionError>
where
    R: KnownFolderRuntime,
    L: LockInspector,
    V: VolumeProbe,
    F: FnMut(ActionProgress),
{
    match req.mode {
        KnownFolderRedirectMode::MoveExistingData => {
            let staged = stage_known_folder_copy_with(deps, ledger, req, cancel, on_progress)?;
            if cancel.is_cancelled() {
                abort_staged_known_folder_copy_with(
                    ledger,
                    &staged,
                    "cancelled before atomic IKnownFolderManager::Redirect; source untouched",
                );
                return Err(ActionError::Cancelled {
                    phase: "known_folder_redirect".to_string(),
                    message: "已知文件夹迁移在切换前已取消，源目录未改动".to_string(),
                });
            }
            commit_known_folder_redirect_with(deps.runtime, ledger, &staged)
        }
        KnownFolderRedirectMode::RedirectOnly => execute_known_folder_redirect_only_with(
            deps.guard,
            deps.runtime,
            deps.lock_inspector,
            deps.vol_probe,
            ledger,
            req,
            deps.policy,
        ),
    }
}

/// One-click rollback for a persisted `known_folder` `relocation_records` entry using real Win32 runtimes.
pub fn rollback_known_folder_relocation<F>(
    guard: &PathGuard,
    ledger: &mut RelocationLedgerStore,
    record_id: &str,
    options: &KnownFolderRollbackOptions,
    cancel: &CancelToken,
    on_progress: &mut F,
) -> Result<KnownFolderRollbackReport, ActionError>
where
    F: FnMut(ActionProgress),
{
    let runtime = WindowsKnownFolderRuntime;
    let lock_inspector = WindowsRestartManager;
    let vol_probe = WindowsVolumeProbe;
    let policy = KnownFolderTargetPolicy::default();
    let deps = KnownFolderDeps {
        guard,
        runtime: &runtime,
        lock_inspector: &lock_inspector,
        vol_probe: &vol_probe,
        policy: &policy,
    };
    rollback_known_folder_relocation_with(&deps, ledger, record_id, options, cancel, on_progress)
}

/// Testable one-click rollback for a persisted `known_folder` `relocation_records` entry (Spec 09 §5.2 item 4).
pub fn rollback_known_folder_relocation_with<R, L, V, F>(
    deps: &KnownFolderDeps<'_, R, L, V>,
    ledger: &mut RelocationLedgerStore,
    record_id: &str,
    options: &KnownFolderRollbackOptions,
    cancel: &CancelToken,
    on_progress: &mut F,
) -> Result<KnownFolderRollbackReport, ActionError>
where
    R: KnownFolderRuntime,
    L: LockInspector,
    V: VolumeProbe,
    F: FnMut(ActionProgress),
{
    let guard = deps.guard;
    let runtime = deps.runtime;
    let lock_inspector = deps.lock_inspector;
    let vol_probe = deps.vol_probe;
    let existing =
        ledger
            .get_record(record_id)?
            .ok_or_else(|| ActionError::RelocationRecordNotFound {
                record_id: record_id.to_string(),
            })?;
    if existing.relocation_kind != RelocationKind::KnownFolder {
        return Err(ActionError::InvalidRelocationState {
            record_id: record_id.to_string(),
            current_status: existing.relocation_kind.as_str().to_string(),
            expected: "known_folder",
        });
    }
    if !existing.can_rollback() {
        return Err(ActionError::InvalidRelocationState {
            record_id: record_id.to_string(),
            current_status: existing.status.as_str().to_string(),
            expected: "reversible active | partial | interrupted",
        });
    }

    let before_state: KnownFolderBeforeState = serde_json::from_str(&existing.before_state_json)
        .map_err(|err| ActionError::CorruptedData {
            message: format!("invalid known_folder before_state_json in '{record_id}': {err}"),
        })?;
    let folder_id = before_state.folder_id;
    let previous_path = PathBuf::from(&before_state.previous_path);
    let previous_canon = canonicalize_path(&previous_path)?;

    let current_path = runtime.get_folder_path(folder_id).map_err(|err| {
        ActionError::KnownFolderRedirectFailed {
            folder: folder_id.as_str().to_string(),
            operation: err.operation,
            hresult: err.hresult,
            reason: err.message,
        }
    })?;
    let current_canon = canonicalize_path(&current_path)?;

    let mut warnings = Vec::new();
    let mut restored_files = 0u64;
    let mut restored_bytes = 0u64;
    let mut skipped_conflict_files = Vec::new();
    let mut remaining_at_redirected_files = Vec::new();
    let mut shell_notified = false;

    if current_canon != previous_canon {
        // Check capabilities and OneDrive KFM guard before reversing
        let hkcu_od_canonical = collect_canonical_hkcu_onedrive_roots(runtime);
        if is_known_folder_managed_by_onedrive(&current_path, guard, runtime, &hkcu_od_canonical) {
            return Err(ActionError::KnownFolderManagedByOneDrive {
                folder: folder_id.as_str().to_string(),
                path: current_path.display().to_string(),
                reason: KNOWN_FOLDER_ONEDRIVE_KFM_GUIDANCE.to_string(),
            });
        }
        let caps = runtime
            .get_redirection_capabilities(folder_id)
            .map_err(|err| ActionError::KnownFolderRedirectFailed {
                folder: folder_id.as_str().to_string(),
                operation: err.operation,
                hresult: err.hresult,
                reason: err.message,
            })?;
        if !caps.is_allowed() {
            return Err(ActionError::KnownFolderPolicyDenied {
                folder: folder_id.as_str().to_string(),
                capabilities_bits: caps.raw_bits,
                reason: caps.deny_reason(),
            });
        }

        // Dry-run check on reverse direction
        runtime
            .redirect_check_only(folder_id, &previous_path)
            .map_err(|err| ActionError::KnownFolderRedirectFailed {
                folder: folder_id.as_str().to_string(),
                operation: err.operation,
                hresult: err.hresult,
                reason: err.message,
            })?;

        let mut copied_back: Vec<CopiedKnownFileRecord> = Vec::new();
        let mut created_subdirs: Vec<PathBuf> = Vec::new();
        let mut nested_canonical: Vec<String> = Vec::new();
        let created_previous_dir = !previous_path.exists();

        if options.move_data_back && current_path.is_dir() {
            let nested_known = collect_nested_known_subfolders(folder_id, &current_canon, runtime);
            nested_canonical = nested_known
                .iter()
                .filter_map(|p| canonicalize_path(p).ok())
                .collect();

            let scan = scan_known_folder_contents(&current_path, &nested_canonical)?;
            let prev_vol = extract_drive_upper_str(&previous_canon).ok_or_else(|| {
                ActionError::InvalidPath {
                    path: previous_path.display().to_string(),
                    reason: "无法解析原已知文件夹盘符".to_string(),
                }
            })?;
            let available = vol_probe.available_space(Path::new(&format!("{prev_vol}\\")))?;
            let required =
                compute_required_space_with_margin(scan.logical_bytes, scan.physical_bytes);
            if available <= required && (scan.logical_bytes > 0 || scan.physical_bytes > 0) {
                return Err(ActionError::InsufficientSpace {
                    path: previous_path.clone(),
                    required_bytes: required.saturating_add(1),
                    available_bytes: available,
                });
            }

            let lock_report =
                lock_inspector.inspect_path(&current_path, &LockCheckOptions::default())?;
            lock_report.ensure_unlocked()?;

            if created_previous_dir {
                fs::create_dir_all(&previous_path)?;
            }

            let mut copy_out = TreeCopyScratch::default();
            let copy_res = stream_copy_and_verify_tree(
                &TreeCopySpec {
                    source_root: &current_path,
                    target_root: &previous_path,
                    nested_known_canonical: &nested_canonical,
                    total_files_hint: scan.file_count,
                    total_bytes_hint: scan.logical_bytes,
                    conflict_skip_mode: true,
                },
                cancel,
                on_progress,
                &mut copy_out,
            );
            copied_back = copy_out.copied_files;
            created_subdirs = copy_out.created_subdirs;
            skipped_conflict_files = copy_out.skipped_conflicts;
            if let Err(err) = copy_res {
                cleanup_staged_target(
                    &previous_path,
                    created_previous_dir,
                    &copied_back,
                    &created_subdirs,
                );
                return Err(err);
            }
        } else if created_previous_dir {
            fs::create_dir_all(&previous_path)?;
        }

        // Atomic reverse redirect
        if let Err(err) = runtime.redirect_atomic(folder_id, &previous_path) {
            if options.move_data_back {
                cleanup_staged_target(
                    &previous_path,
                    created_previous_dir,
                    &copied_back,
                    &created_subdirs,
                );
            }
            return Err(ActionError::KnownFolderRedirectFailed {
                folder: folder_id.as_str().to_string(),
                operation: err.operation,
                hresult: err.hresult,
                reason: err.message,
            });
        }

        let verified_path = runtime.get_folder_path(folder_id).map_err(|err| {
            ActionError::KnownFolderRedirectFailed {
                folder: folder_id.as_str().to_string(),
                operation: err.operation,
                hresult: err.hresult,
                reason: format!("post-rollback GetPath failed: {}", err.message),
            }
        })?;
        if canonicalize_path(&verified_path)? != previous_canon {
            return Err(ActionError::KnownFolderRedirectFailed {
                folder: folder_id.as_str().to_string(),
                operation: "VerifyRollbackGetPath",
                hresult: None,
                reason: format!(
                    "rollback GetPath mismatch: expected '{}', got '{}'",
                    previous_path.display(),
                    verified_path.display()
                ),
            });
        }

        if options.move_data_back {
            for file in &copied_back {
                restored_files += 1;
                restored_bytes = restored_bytes.saturating_add(file.physical_bytes);
                match verify_source_file_unchanged(file) {
                    Ok(true) => {
                        if fs::remove_file(&file.source_full_path).is_err() {
                            remaining_at_redirected_files.push(file.rel_path.clone());
                        }
                    }
                    Ok(false) | Err(_) => {
                        remaining_at_redirected_files.push(file.rel_path.clone());
                    }
                }
            }
            prune_empty_subdirectories(&current_path, &nested_canonical);
        }

        runtime.notify_shell_change(&current_path, &previous_path);
        shell_notified = true;

        if !skipped_conflict_files.is_empty() {
            warnings.push(format!(
                "回滚时有 {} 个文件在原目录已存在不同版本，已跳过覆写并保留在新目录中。",
                skipped_conflict_files.len()
            ));
        }
        if !remaining_at_redirected_files.is_empty() {
            warnings.push(format!(
                "有 {} 个已回迁文件在新目录清理时被占用或已变动，已安全保留。",
                remaining_at_redirected_files.len()
            ));
        }
    } else {
        warnings.push("Windows Shell 已指向原路径，已幂等标记台账为已回滚。".to_string());
    }

    let rollback_note = format!(
        "rolled back {} to '{}' (move_data_back={}, restored_files={}, conflicts={})",
        folder_id.as_str(),
        previous_path.display(),
        options.move_data_back,
        restored_files,
        skipped_conflict_files.len()
    );
    let (updated_record, _) = ledger.mark_rolled_back(record_id, Some(&rollback_note), None)?;

    Ok(KnownFolderRollbackReport {
        record_id: record_id.to_string(),
        folder_id,
        previous_path: previous_path.display().to_string(),
        restored_from_path: current_path.display().to_string(),
        moved_data_back: options.move_data_back,
        restored_files,
        restored_bytes,
        skipped_conflict_files,
        remaining_at_redirected_files,
        shell_notified,
        warnings,
        record: updated_record,
    })
}

// ============================================================================
// Internal validation, scanning, streaming copy, SHA-256 & cleanup helpers
// ============================================================================

fn canonicalize_path(path: &Path) -> Result<String, ActionError> {
    canonicalize_action_path(&path.to_string_lossy())
}

fn resolve_system_drive_upper(guard: &PathGuard, policy: &KnownFolderTargetPolicy) -> String {
    if let Some(ref ov) = policy.system_drive_override {
        if let Some(d) = extract_drive_upper_str(ov) {
            return d;
        }
    }
    if let Ok(sd) = std::env::var("SystemDrive") {
        if let Some(d) = extract_drive_upper_str(&sd) {
            return d;
        }
    }
    // Fall back to C: if SystemDrive isn't set
    let _ = guard;
    "C:".to_string()
}

pub(crate) fn extract_drive_upper_str(raw: &str) -> Option<String> {
    let bytes = raw.trim().as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

fn is_drive_root_canonical(canonical: &str) -> bool {
    let trimmed = canonical.trim_end_matches('\\');
    trimmed.len() == 2
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
}

fn collect_canonical_hkcu_onedrive_roots<R: KnownFolderRuntime>(runtime: &R) -> Vec<String> {
    let mut out = Vec::new();
    for folder in runtime.hkcu_onedrive_folders() {
        if let Ok(canon) = canonicalize_path(&folder) {
            if !out.contains(&canon) {
                out.push(canon);
            }
        }
    }
    out
}

fn is_known_folder_managed_by_onedrive<R: KnownFolderRuntime>(
    path: &Path,
    guard: &PathGuard,
    runtime: &R,
    hkcu_od_canonical: &[String],
) -> bool {
    let path_str = path.to_string_lossy();
    if guard.is_cloud_sync_path_str(&path_str) {
        return true;
    }
    if let Ok(canon) = canonicalize_path(path) {
        if hkcu_od_canonical
            .iter()
            .any(|od_root| is_exact_or_under(&canon, od_root))
        {
            return true;
        }
    }
    runtime.is_in_active_cloud_sync_root(path)
}

fn validate_known_folder_target<R, L, V>(
    deps: &KnownFolderDeps<'_, R, L, V>,
    folder_id: KnownFolderId,
    source_canonical: &str,
    target_path: &Path,
    target_canonical: &str,
    require_empty_if_exists: bool,
) -> Result<(), ActionError>
where
    R: KnownFolderRuntime,
    V: VolumeProbe,
{
    let guard = deps.guard;
    let runtime = deps.runtime;
    let vol_probe = deps.vol_probe;
    let policy = deps.policy;
    let target_display = target_path.display().to_string();

    // Reject drive roots (e.g. D:\) — must be a dedicated subdirectory
    if is_drive_root_canonical(target_canonical) {
        return Err(ActionError::KnownFolderTargetInvalid {
            folder: folder_id.as_str().to_string(),
            target: target_display,
            reason: "严禁直接将已知文件夹重定向到盘符根目录（如 D:\\），请指定专用子目录（如 D:\\UserData\\Downloads）".to_string(),
        });
    }

    // Must be on a local fixed volume
    let target_drive = extract_drive_upper_str(target_canonical).ok_or_else(|| {
        ActionError::KnownFolderTargetInvalid {
            folder: folder_id.as_str().to_string(),
            target: target_display.clone(),
            reason: "目标路径必须是本地盘符路径".to_string(),
        }
    })?;

    let system_drive = resolve_system_drive_upper(guard, policy);
    if policy.require_non_system_drive && target_drive.eq_ignore_ascii_case(&system_drive) {
        return Err(ActionError::KnownFolderTargetInvalid {
            folder: folder_id.as_str().to_string(),
            target: target_display,
            reason: format!(
                "目标必须位于非系统盘（当前系统盘为 {system_drive}），请改选其他本地固定数据盘"
            ),
        });
    }

    let fixed_volumes = vol_probe.list_fixed_volumes()?;
    let target_is_fixed = fixed_volumes.iter().any(|v| {
        v.is_fixed
            && extract_drive_upper_str(&v.drive)
                .is_some_and(|d| d.eq_ignore_ascii_case(&target_drive))
    });
    if !target_is_fixed {
        return Err(ActionError::KnownFolderTargetInvalid {
            folder: folder_id.as_str().to_string(),
            target: target_display,
            reason: format!(
                "目标盘 {target_drive} 不是本地固定磁盘（禁止迁移至可移动介质或网络映射盘）"
            ),
        });
    }

    // Must not match PathGuard blacklists (Windows / WindowsApps / Packages / CloudSync / WSL)
    let target_str = target_path.to_string_lossy();
    guard.ensure_delete_allowed(&target_str)?;
    guard.ensure_junction_allowed(&target_str)?;

    // Also reject cloud sync roots discovered dynamically
    let hkcu_od_canonical = collect_canonical_hkcu_onedrive_roots(runtime);
    if is_known_folder_managed_by_onedrive(target_path, guard, runtime, &hkcu_od_canonical) {
        return Err(ActionError::KnownFolderTargetInvalid {
            folder: folder_id.as_str().to_string(),
            target: target_display,
            reason: "严禁将已知文件夹重定向到 OneDrive 或其他云盘同步目录内".to_string(),
        });
    }

    // Must not equal or nest with source directory
    if is_exact_or_under(target_canonical, source_canonical)
        || is_exact_or_under(source_canonical, target_canonical)
    {
        return Err(ActionError::KnownFolderTargetInvalid {
            folder: folder_id.as_str().to_string(),
            target: target_display,
            reason: "目标目录不得与源已知文件夹相同或互为父子目录".to_string(),
        });
    }

    // Must not equal or nest with any of the other 5 Known Folders
    for other_id in KnownFolderId::ALL {
        if other_id == folder_id {
            continue;
        }
        if let Ok(other_path) = runtime.get_folder_path(other_id) {
            if let Ok(other_canon) = canonicalize_path(&other_path) {
                if is_exact_or_under(target_canonical, &other_canon)
                    || is_exact_or_under(&other_canon, target_canonical)
                {
                    return Err(ActionError::KnownFolderTargetInvalid {
                        folder: folder_id.as_str().to_string(),
                        target: target_display,
                        reason: format!(
                            "目标目录与已知文件夹 {} ('{}') 相同或互为父子目录，已拦截以防目录混叠",
                            other_id.display_name(),
                            other_path.display()
                        ),
                    });
                }
            }
        }
    }

    // Reject reparse points on target or any existing ancestor
    ensure_no_reparse_ancestors(folder_id, target_path)?;

    // If target already exists, it must be a real directory and (by default) empty
    match fs::symlink_metadata(target_path) {
        Ok(meta) => {
            if classify_metadata_reparse_point(target_path, &meta) != ReparsePointKind::None {
                return Err(ActionError::KnownFolderTargetInvalid {
                    folder: folder_id.as_str().to_string(),
                    target: target_display,
                    reason: "目标路径是重解析点或符号链接，拒绝作为重定向目标".to_string(),
                });
            }
            if !meta.is_dir() {
                return Err(ActionError::KnownFolderTargetInvalid {
                    folder: folder_id.as_str().to_string(),
                    target: target_display,
                    reason: "目标路径已存在且不是文件夹".to_string(),
                });
            }
            if require_empty_if_exists {
                let mut entries = fs::read_dir(target_path)?;
                if entries.next().transpose()?.is_some() {
                    return Err(ActionError::KnownFolderTargetInvalid {
                        folder: folder_id.as_str().to_string(),
                        target: target_display,
                        reason: "目标目录已存在且非空，请指定新的专用空子目录以防混入已有文件"
                            .to_string(),
                    });
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(ActionError::Io(err)),
    }

    Ok(())
}

fn ensure_no_reparse_ancestors(folder_id: KnownFolderId, path: &Path) -> Result<(), ActionError> {
    let mut cursor = Some(path);
    while let Some(p) = cursor {
        if let Ok(canon) = canonicalize_path(p) {
            if is_drive_root_canonical(&canon) {
                break;
            }
        }
        match fs::symlink_metadata(p) {
            Ok(meta) => {
                if classify_metadata_reparse_point(p, &meta) != ReparsePointKind::None {
                    return Err(ActionError::KnownFolderTargetInvalid {
                        folder: folder_id.as_str().to_string(),
                        target: path.display().to_string(),
                        reason: format!(
                            "目标路径或其父目录 '{}' 为重解析点/符号链接，已拒绝",
                            p.display()
                        ),
                    });
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(ActionError::Io(err)),
        }
        cursor = p.parent();
    }
    Ok(())
}

fn collect_nested_known_subfolders<R: KnownFolderRuntime>(
    self_id: KnownFolderId,
    self_canonical: &str,
    runtime: &R,
) -> Vec<PathBuf> {
    let mut nested = Vec::new();
    for other_id in KnownFolderId::ALL {
        if other_id == self_id {
            continue;
        }
        if let Ok(other_path) = runtime.get_folder_path(other_id) {
            if let Ok(other_canon) = canonicalize_path(&other_path) {
                if other_canon != self_canonical && is_exact_or_under(&other_canon, self_canonical)
                {
                    nested.push(other_path);
                }
            }
        }
    }
    nested
}

pub fn compute_required_space_with_margin(logical_bytes: u64, physical_bytes: u64) -> u64 {
    let base = logical_bytes.max(physical_bytes);
    let margin = base
        .saturating_mul(KNOWN_FOLDER_FREE_SPACE_MARGIN_PERCENT)
        .div_ceil(100);
    base.saturating_add(margin)
}

#[derive(Debug, Default)]
struct FolderScanSummary {
    file_count: u64,
    logical_bytes: u64,
    physical_bytes: u64,
    skipped_reparse_entries: usize,
}

fn scan_known_folder_contents(
    root: &Path,
    nested_known_canonical: &[String],
) -> Result<FolderScanSummary, ActionError> {
    let mut summary = FolderScanSummary::default();
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(it) => it,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(ActionError::Io(err)),
        };
        for entry_res in entries {
            let entry = entry_res?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();

            if is_nested_known_dir(&path, nested_known_canonical) {
                continue;
            }
            if dir == root && name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }

            let meta = fs::symlink_metadata(&path)?;
            if !is_reparse_entry_allowed(&path, &meta, ReparseOperation::MigrationCopyAndHash) {
                summary.skipped_reparse_entries += 1;
                continue;
            }

            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                let logical = meta.len();
                let physical = measure_file_physical_bytes(&path, logical);
                summary.file_count += 1;
                summary.logical_bytes = summary.logical_bytes.saturating_add(logical);
                summary.physical_bytes = summary.physical_bytes.saturating_add(physical);
            }
        }
    }

    Ok(summary)
}

struct TreeCopySpec<'a> {
    source_root: &'a Path,
    target_root: &'a Path,
    nested_known_canonical: &'a [String],
    total_files_hint: u64,
    total_bytes_hint: u64,
    conflict_skip_mode: bool,
}

#[derive(Default)]
struct TreeCopyScratch {
    copied_files: Vec<CopiedKnownFileRecord>,
    created_subdirs: Vec<PathBuf>,
    skipped_reparse: usize,
    skipped_conflicts: Vec<String>,
}

fn compute_progress_percent(
    bytes_done: u64,
    total_bytes_hint: u64,
    files_done: u64,
    total_files_hint: u64,
) -> Option<u8> {
    if let Some(pct) = bytes_done
        .min(total_bytes_hint)
        .saturating_mul(100)
        .checked_div(total_bytes_hint)
    {
        return Some(pct as u8);
    }
    if let Some(pct) = files_done
        .min(total_files_hint)
        .saturating_mul(100)
        .checked_div(total_files_hint)
    {
        return Some(pct as u8);
    }
    Some(100)
}

fn stream_copy_and_verify_tree<F>(
    spec: &TreeCopySpec<'_>,
    cancel: &CancelToken,
    on_progress: &mut F,
    out: &mut TreeCopyScratch,
) -> Result<(), ActionError>
where
    F: FnMut(ActionProgress),
{
    let mut bytes_done = 0u64;
    let mut files_done = 0u64;
    let mut stack: Vec<(PathBuf, String)> = vec![(spec.source_root.to_path_buf(), String::new())];
    let mut buf = vec![0u8; STREAM_BUFFER_BYTES];
    let phase = if spec.conflict_skip_mode {
        "rollback_copy"
    } else {
        "copy_and_verify"
    };
    let phase_label = if spec.conflict_skip_mode {
        "回迁原目录并校验 SHA-256"
    } else {
        "流式复制并校验 SHA-256"
    };

    while let Some((src_dir, rel_dir)) = stack.pop() {
        if cancel.is_cancelled() {
            return Err(ActionError::Cancelled {
                phase: phase.to_string(),
                message: "已知文件夹数据复制已取消".to_string(),
            });
        }

        let mut entries: Vec<_> = fs::read_dir(&src_dir)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            if cancel.is_cancelled() {
                return Err(ActionError::Cancelled {
                    phase: phase.to_string(),
                    message: "已知文件夹数据复制已取消".to_string(),
                });
            }

            let src_path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();

            if is_nested_known_dir(&src_path, spec.nested_known_canonical) {
                continue;
            }
            if rel_dir.is_empty() && name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }

            let rel_path = if rel_dir.is_empty() {
                name.clone()
            } else {
                format!("{rel_dir}/{name}")
            };
            let dst_path = spec.target_root.join(rel_path.replace('/', "\\"));

            let meta = fs::symlink_metadata(&src_path)?;
            if !is_reparse_entry_allowed(&src_path, &meta, ReparseOperation::MigrationCopyAndHash) {
                out.skipped_reparse += 1;
                continue;
            }

            if meta.is_dir() {
                if !dst_path.exists() {
                    fs::create_dir_all(&dst_path)?;
                    out.created_subdirs.push(dst_path);
                }
                stack.push((src_path, rel_path));
            } else if meta.is_file() {
                let src_mtime = meta.modified().ok();
                let mtime_ms = system_time_to_unix_ms(src_mtime);
                let logical_bytes = meta.len();
                let physical_bytes = measure_file_physical_bytes(&src_path, logical_bytes);

                if spec.conflict_skip_mode && dst_path.exists() {
                    let src_hash = hash_file_sha256(&src_path, &mut buf, cancel)?;
                    let dst_hash = hash_file_sha256(&dst_path, &mut buf, cancel)?;
                    if src_hash != dst_hash {
                        out.skipped_conflicts.push(rel_path);
                        continue;
                    }
                    out.copied_files.push(CopiedKnownFileRecord {
                        rel_path: rel_path.clone(),
                        source_full_path: src_path,
                        target_full_path: dst_path,
                        logical_bytes,
                        physical_bytes,
                        mtime_ms,
                        sha256: src_hash,
                        target_existed_before: true,
                    });
                    files_done += 1;
                    continue;
                }

                if let Some(parent) = dst_path.parent() {
                    if !parent.exists() {
                        fs::create_dir_all(parent)?;
                        out.created_subdirs.push(parent.to_path_buf());
                    }
                }

                let src_hash = stream_copy_single_file(
                    &src_path,
                    &dst_path,
                    src_mtime,
                    &mut buf,
                    cancel,
                    &mut |chunk| {
                        bytes_done = bytes_done.saturating_add(chunk);
                    },
                )?;

                let dst_hash = hash_file_sha256(&dst_path, &mut buf, cancel)?;
                if src_hash != dst_hash {
                    return Err(ActionError::JunctionVerificationFailed {
                        source: src_path,
                        target: dst_path,
                        reason: format!(
                            "SHA-256 mismatch after known folder copy: source={src_hash}, target={dst_hash}"
                        ),
                    });
                }

                out.copied_files.push(CopiedKnownFileRecord {
                    rel_path: rel_path.clone(),
                    source_full_path: src_path,
                    target_full_path: dst_path,
                    logical_bytes,
                    physical_bytes,
                    mtime_ms,
                    sha256: src_hash,
                    target_existed_before: false,
                });

                files_done += 1;
                let percent = compute_progress_percent(
                    bytes_done,
                    spec.total_bytes_hint,
                    files_done,
                    spec.total_files_hint,
                );
                on_progress(ActionProgress {
                    phase: phase.to_string(),
                    phase_label: phase_label.to_string(),
                    files_done,
                    files_total: Some(spec.total_files_hint.max(files_done)),
                    bytes_done,
                    bytes_total: Some(spec.total_bytes_hint.max(bytes_done)),
                    percent,
                    cancellable: true,
                    current_item: Some(rel_path),
                });
            }
        }
    }

    Ok(())
}

fn stream_copy_single_file<F>(
    src: &Path,
    dst: &Path,
    src_mtime: Option<SystemTime>,
    buf: &mut [u8],
    cancel: &CancelToken,
    on_chunk: &mut F,
) -> Result<String, ActionError>
where
    F: FnMut(u64),
{
    let mut reader = File::open(src)?;
    let mut writer = File::create(dst)?;
    let mut hasher = Sha256::new();

    loop {
        if cancel.is_cancelled() {
            drop(writer);
            let _ = fs::remove_file(dst);
            return Err(ActionError::Cancelled {
                phase: "copying".to_string(),
                message: "已知文件夹流式复制已取消".to_string(),
            });
        }
        let n = reader.read(buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        writer.write_all(&buf[..n])?;
        on_chunk(n as u64);
    }

    writer.flush()?;
    if let Some(mtime) = src_mtime {
        let _ = writer.set_modified(mtime);
    }
    drop(writer);

    Ok(hex_lower(&hasher.finalize()))
}

fn hash_file_sha256(
    path: &Path,
    buf: &mut [u8],
    cancel: &CancelToken,
) -> Result<String, ActionError> {
    let mut reader = File::open(path)?;
    let mut hasher = Sha256::new();
    loop {
        if cancel.is_cancelled() {
            return Err(ActionError::Cancelled {
                phase: "verifying_sha256".to_string(),
                message: "已知文件夹 SHA-256 校验已取消".to_string(),
            });
        }
        let n = reader.read(buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_lower(&hasher.finalize()))
}

fn compute_manifest_root_digest(files: &[CopiedKnownFileRecord]) -> String {
    let mut sorted: Vec<&CopiedKnownFileRecord> = files.iter().collect();
    sorted.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    let mut hasher = Sha256::new();
    hasher.update(b"DISKPULSE-KNOWN-FOLDER-SHA256-V1\n");
    for f in sorted {
        hasher.update(f.rel_path.as_bytes());
        hasher.update(b"\t");
        hasher.update(f.logical_bytes.to_string().as_bytes());
        hasher.update(b"\t");
        hasher.update(f.sha256.as_bytes());
        hasher.update(b"\n");
    }
    hex_lower(&hasher.finalize())
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn verify_source_file_unchanged(record: &CopiedKnownFileRecord) -> Result<bool, ActionError> {
    let meta = fs::symlink_metadata(&record.source_full_path)?;
    if !meta.is_file() {
        return Ok(false);
    }
    if !is_reparse_entry_allowed(
        &record.source_full_path,
        &meta,
        ReparseOperation::MigrationCopyAndHash,
    ) {
        return Ok(false);
    }
    let cur_len = meta.len();
    let cur_mtime = system_time_to_unix_ms(meta.modified().ok());
    Ok(cur_len == record.logical_bytes && cur_mtime == record.mtime_ms)
}

fn cleanup_staged_target(
    target_root: &Path,
    created_target_dir: bool,
    copied_files: &[CopiedKnownFileRecord],
    created_subdirs: &[PathBuf],
) {
    // P1-4: Only remove files freshly written by this operation; NEVER delete files that
    // already existed at `target_root` before rollback/copy (`target_existed_before == true`).
    for f in copied_files {
        if !f.target_existed_before {
            let _ = fs::remove_file(&f.target_full_path);
        }
    }
    let mut dirs = created_subdirs.to_vec();
    dirs.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
    for d in dirs {
        let _ = fs::remove_dir(&d);
    }
    if created_target_dir {
        let _ = fs::remove_dir(target_root);
    }
}

fn prune_empty_subdirectories(root: &Path, nested_known_canonical: &[String]) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    let mut dirs = Vec::new();
    let mut stack = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if is_nested_known_dir(&path, nested_known_canonical) {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.is_dir()
                && classify_metadata_reparse_point(&path, &meta) == ReparsePointKind::None
            {
                stack.push(path);
            }
        }
    }

    while let Some(dir) = stack.pop() {
        dirs.push(dir.clone());
        if let Ok(children) = fs::read_dir(&dir) {
            for child in children.flatten() {
                let p = child.path();
                if is_nested_known_dir(&p, nested_known_canonical) {
                    continue;
                }
                if let Ok(meta) = fs::symlink_metadata(&p) {
                    if meta.is_dir()
                        && classify_metadata_reparse_point(&p, &meta) == ReparsePointKind::None
                    {
                        stack.push(p);
                    }
                }
            }
        }
    }

    dirs.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
    for d in dirs {
        let _ = fs::remove_dir(&d);
    }
}

fn is_nested_known_dir(path: &Path, nested_known_canonical: &[String]) -> bool {
    if nested_known_canonical.is_empty() {
        return false;
    }
    canonicalize_path(path).is_ok_and(|canon| {
        nested_known_canonical
            .iter()
            .any(|nested| is_exact_or_under(&canon, nested))
    })
}

fn system_time_to_unix_ms(ts: Option<SystemTime>) -> i64 {
    ts.and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(windows)]
fn measure_file_physical_bytes(path: &Path, fallback_logical: u64) -> u64 {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::GetLastError;
    use windows::Win32::Storage::FileSystem::{GetCompressedFileSizeW, INVALID_FILE_SIZE};

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut high: u32 = 0;
    let low = unsafe { GetCompressedFileSizeW(PCWSTR(wide.as_ptr()), Some(&mut high)) };
    if low == INVALID_FILE_SIZE && unsafe { GetLastError() }.0 != 0 {
        fallback_logical
    } else {
        (u64::from(high) << 32) | u64::from(low)
    }
}

#[cfg(not(windows))]
fn measure_file_physical_bytes(_path: &Path, fallback_logical: u64) -> u64 {
    fallback_logical
}

// ============================================================================
// Real Windows COM STA implementation (`WindowsKnownFolderRuntime`)
// ============================================================================

/// Production Win32 COM STA implementation of [`KnownFolderRuntime`] calling
/// `IKnownFolderManager` / `IKnownFolder` / `SHChangeNotify` on a dedicated
/// `COINIT_APARTMENTTHREADED` thread with RAII `CoUninitialize` & `CoTaskMemFree`.
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsKnownFolderRuntime;

#[cfg(windows)]
impl WindowsKnownFolderRuntime {
    fn folder_guid(id: KnownFolderId) -> windows::core::GUID {
        use windows::Win32::UI::Shell::{
            FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, FOLDERID_Music,
            FOLDERID_Pictures, FOLDERID_Videos,
        };
        match id {
            KnownFolderId::Downloads => FOLDERID_Downloads,
            KnownFolderId::Documents => FOLDERID_Documents,
            KnownFolderId::Desktop => FOLDERID_Desktop,
            KnownFolderId::Pictures => FOLDERID_Pictures,
            KnownFolderId::Videos => FOLDERID_Videos,
            KnownFolderId::Music => FOLDERID_Music,
        }
    }

    fn run_on_sta_thread<T, F>(op_name: &'static str, work: F) -> Result<T, KnownFolderRuntimeError>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, KnownFolderRuntimeError> + Send + 'static,
    {
        let handle = std::thread::Builder::new()
            .name("diskpulse-known-folder-sta".to_string())
            .spawn(move || {
                use windows::Win32::Foundation::{S_FALSE, S_OK};
                use windows::Win32::System::Com::{
                    CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED,
                    COINIT_DISABLE_OLE1DDE,
                };

                struct ComStaGuard {
                    should_uninit: bool,
                }
                impl Drop for ComStaGuard {
                    fn drop(&mut self) {
                        if self.should_uninit {
                            unsafe {
                                CoUninitialize();
                            }
                        }
                    }
                }

                let init_hr = unsafe {
                    CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE)
                };
                if init_hr != S_OK && init_hr != S_FALSE {
                    return Err(KnownFolderRuntimeError::new(
                        "CoInitializeEx",
                        Some(init_hr.0),
                        format!("COM STA initialization failed: {init_hr:?}"),
                    ));
                }
                let _com_guard = ComStaGuard {
                    should_uninit: true,
                };
                work()
            })
            .map_err(|err| {
                KnownFolderRuntimeError::new(
                    op_name,
                    None,
                    format!("failed to spawn COM STA thread: {err}"),
                )
            })?;

        handle.join().map_err(|_| {
            KnownFolderRuntimeError::new(op_name, None, "COM STA worker thread panicked")
        })?
    }
}

#[cfg(windows)]
fn take_co_task_mem_pwstr(pwstr: windows::core::PWSTR) -> Option<String> {
    use std::ffi::c_void;
    use windows::Win32::System::Com::CoTaskMemFree;

    struct PwstrGuard(windows::core::PWSTR);
    impl Drop for PwstrGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CoTaskMemFree(Some(self.0 .0 as *const c_void));
                }
            }
        }
    }

    if pwstr.is_null() {
        return None;
    }
    let _guard = PwstrGuard(pwstr);
    unsafe { pwstr.to_string().ok() }
}

#[cfg(windows)]
impl KnownFolderRuntime for WindowsKnownFolderRuntime {
    fn get_folder_path(&self, id: KnownFolderId) -> Result<PathBuf, KnownFolderRuntimeError> {
        let guid = Self::folder_guid(id);
        Self::run_on_sta_thread("IKnownFolder::GetPath", move || {
            use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
            use windows::Win32::UI::Shell::{
                IKnownFolderManager, KnownFolderManager, KF_FLAG_NO_ALIAS,
            };

            let mgr: IKnownFolderManager =
                unsafe { CoCreateInstance(&KnownFolderManager, None, CLSCTX_INPROC_SERVER) }
                    .map_err(|err| {
                        KnownFolderRuntimeError::new(
                            "CoCreateInstance(KnownFolderManager)",
                            Some(err.code().0),
                            err.to_string(),
                        )
                    })?;
            let folder = unsafe { mgr.GetFolder(&guid) }.map_err(|err| {
                KnownFolderRuntimeError::new(
                    "IKnownFolderManager::GetFolder",
                    Some(err.code().0),
                    err.to_string(),
                )
            })?;
            let pwstr = unsafe { folder.GetPath(KF_FLAG_NO_ALIAS.0 as u32) }.map_err(|err| {
                KnownFolderRuntimeError::new(
                    "IKnownFolder::GetPath",
                    Some(err.code().0),
                    err.to_string(),
                )
            })?;
            let path_str = take_co_task_mem_pwstr(pwstr).ok_or_else(|| {
                KnownFolderRuntimeError::new(
                    "IKnownFolder::GetPath",
                    None,
                    "GetPath returned null/invalid UTF-16 string",
                )
            })?;
            Ok(PathBuf::from(path_str))
        })
    }

    fn get_redirection_capabilities(
        &self,
        id: KnownFolderId,
    ) -> Result<KnownFolderRedirectionCaps, KnownFolderRuntimeError> {
        let guid = Self::folder_guid(id);
        Self::run_on_sta_thread("IKnownFolder::GetRedirectionCapabilities", move || {
            use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
            use windows::Win32::UI::Shell::{IKnownFolderManager, KnownFolderManager};

            let mgr: IKnownFolderManager =
                unsafe { CoCreateInstance(&KnownFolderManager, None, CLSCTX_INPROC_SERVER) }
                    .map_err(|err| {
                        KnownFolderRuntimeError::new(
                            "CoCreateInstance(KnownFolderManager)",
                            Some(err.code().0),
                            err.to_string(),
                        )
                    })?;
            let folder = unsafe { mgr.GetFolder(&guid) }.map_err(|err| {
                KnownFolderRuntimeError::new(
                    "IKnownFolderManager::GetFolder",
                    Some(err.code().0),
                    err.to_string(),
                )
            })?;
            let raw = unsafe { folder.GetRedirectionCapabilities() }.map_err(|err| {
                KnownFolderRuntimeError::new(
                    "IKnownFolder::GetRedirectionCapabilities",
                    Some(err.code().0),
                    err.to_string(),
                )
            })?;
            Ok(KnownFolderRedirectionCaps::from_raw(raw))
        })
    }

    fn redirect_check_only(
        &self,
        id: KnownFolderId,
        target: &Path,
    ) -> Result<(), KnownFolderRuntimeError> {
        let guid = Self::folder_guid(id);
        let target_owned = target.to_path_buf();
        Self::run_on_sta_thread("IKnownFolderManager::Redirect(CHECK_ONLY)", move || {
            use std::os::windows::ffi::OsStrExt;
            use windows::core::{PCWSTR, PWSTR};
            use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
            use windows::Win32::UI::Shell::{
                IKnownFolderManager, KnownFolderManager, KF_REDIRECT_CHECK_ONLY,
            };

            let mgr: IKnownFolderManager =
                unsafe { CoCreateInstance(&KnownFolderManager, None, CLSCTX_INPROC_SERVER) }
                    .map_err(|err| {
                        KnownFolderRuntimeError::new(
                            "CoCreateInstance(KnownFolderManager)",
                            Some(err.code().0),
                            err.to_string(),
                        )
                    })?;
            let wide: Vec<u16> = target_owned
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let mut err_pwstr = PWSTR::null();
            let res = unsafe {
                mgr.Redirect(
                    &guid,
                    None,
                    KF_REDIRECT_CHECK_ONLY.0 as u32,
                    PCWSTR(wide.as_ptr()),
                    None,
                    Some(&mut err_pwstr),
                )
            };
            let detail = take_co_task_mem_pwstr(err_pwstr);
            res.map_err(|err| {
                let msg = match detail {
                    Some(d) if !d.trim().is_empty() => format!("{err}: {d}"),
                    _ => err.to_string(),
                };
                KnownFolderRuntimeError::new(
                    "IKnownFolderManager::Redirect(CHECK_ONLY)",
                    Some(err.code().0),
                    msg,
                )
            })
        })
    }

    fn redirect_atomic(
        &self,
        id: KnownFolderId,
        target: &Path,
    ) -> Result<(), KnownFolderRuntimeError> {
        let guid = Self::folder_guid(id);
        let target_owned = target.to_path_buf();
        Self::run_on_sta_thread("IKnownFolderManager::Redirect", move || {
            use std::os::windows::ffi::OsStrExt;
            use windows::core::{PCWSTR, PWSTR};
            use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
            use windows::Win32::UI::Shell::{
                IKnownFolderManager, KnownFolderManager, KF_REDIRECT_COPY_SOURCE_DACL,
                KF_REDIRECT_EXCLUDE_ALL_KNOWN_SUBFOLDERS, KF_REDIRECT_OWNER_USER,
            };

            let mgr: IKnownFolderManager =
                unsafe { CoCreateInstance(&KnownFolderManager, None, CLSCTX_INPROC_SERVER) }
                    .map_err(|err| {
                        KnownFolderRuntimeError::new(
                            "CoCreateInstance(KnownFolderManager)",
                            Some(err.code().0),
                            err.to_string(),
                        )
                    })?;
            let wide: Vec<u16> = target_owned
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            // Strictly atomic namespace switch without COPY_CONTENTS / DEL_SOURCE_CONTENTS (Spec 09 §5.2)
            let flags = (KF_REDIRECT_COPY_SOURCE_DACL.0
                | KF_REDIRECT_OWNER_USER.0
                | KF_REDIRECT_EXCLUDE_ALL_KNOWN_SUBFOLDERS.0) as u32;
            let mut err_pwstr = PWSTR::null();
            let res = unsafe {
                mgr.Redirect(
                    &guid,
                    None,
                    flags,
                    PCWSTR(wide.as_ptr()),
                    None,
                    Some(&mut err_pwstr),
                )
            };
            let detail = take_co_task_mem_pwstr(err_pwstr);
            res.map_err(|err| {
                let msg = match detail {
                    Some(d) if !d.trim().is_empty() => format!("{err}: {d}"),
                    _ => err.to_string(),
                };
                KnownFolderRuntimeError::new(
                    "IKnownFolderManager::Redirect",
                    Some(err.code().0),
                    msg,
                )
            })
        })
    }

    fn notify_shell_change(&self, old_path: &Path, new_path: &Path) {
        let old_owned = old_path.to_path_buf();
        let new_owned = new_path.to_path_buf();
        let _ = Self::run_on_sta_thread("SHChangeNotify", move || {
            use std::ffi::c_void;
            use std::os::windows::ffi::OsStrExt;
            use windows::Win32::UI::Shell::{
                SHChangeNotify, SHCNE_ASSOCCHANGED, SHCNE_UPDATEDIR, SHCNF_FLUSHNOWAIT,
                SHCNF_IDLIST, SHCNF_PATHW,
            };

            let old_wide: Vec<u16> = old_owned
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let new_wide: Vec<u16> = new_owned
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            unsafe {
                SHChangeNotify(
                    SHCNE_UPDATEDIR,
                    SHCNF_PATHW | SHCNF_FLUSHNOWAIT,
                    Some(old_wide.as_ptr() as *const c_void),
                    None,
                );
                SHChangeNotify(
                    SHCNE_UPDATEDIR,
                    SHCNF_PATHW | SHCNF_FLUSHNOWAIT,
                    Some(new_wide.as_ptr() as *const c_void),
                    None,
                );
                SHChangeNotify(
                    SHCNE_ASSOCCHANGED,
                    SHCNF_IDLIST | SHCNF_FLUSHNOWAIT,
                    None,
                    None,
                );
            }
            Ok(())
        });
    }

    fn is_in_active_cloud_sync_root(&self, path: &Path) -> bool {
        is_path_in_active_cloud_sync_root(path)
    }

    fn hkcu_onedrive_folders(&self) -> Vec<PathBuf> {
        read_hkcu_onedrive_account_folders()
            .into_iter()
            .map(|(path, _, _)| PathBuf::from(path))
            .collect()
    }
}

#[cfg(not(windows))]
impl KnownFolderRuntime for WindowsKnownFolderRuntime {
    fn get_folder_path(&self, _id: KnownFolderId) -> Result<PathBuf, KnownFolderRuntimeError> {
        Err(KnownFolderRuntimeError::new(
            "IKnownFolder::GetPath",
            None,
            "Known Folder redirection is only supported on Windows",
        ))
    }

    fn get_redirection_capabilities(
        &self,
        _id: KnownFolderId,
    ) -> Result<KnownFolderRedirectionCaps, KnownFolderRuntimeError> {
        Err(KnownFolderRuntimeError::new(
            "IKnownFolder::GetRedirectionCapabilities",
            None,
            "Known Folder redirection is only supported on Windows",
        ))
    }

    fn redirect_check_only(
        &self,
        _id: KnownFolderId,
        _target: &Path,
    ) -> Result<(), KnownFolderRuntimeError> {
        Err(KnownFolderRuntimeError::new(
            "IKnownFolderManager::Redirect(CHECK_ONLY)",
            None,
            "Known Folder redirection is only supported on Windows",
        ))
    }

    fn redirect_atomic(
        &self,
        _id: KnownFolderId,
        _target: &Path,
    ) -> Result<(), KnownFolderRuntimeError> {
        Err(KnownFolderRuntimeError::new(
            "IKnownFolderManager::Redirect",
            None,
            "Known Folder redirection is only supported on Windows",
        ))
    }

    fn notify_shell_change(&self, _old_path: &Path, _new_path: &Path) {}

    fn is_in_active_cloud_sync_root(&self, _path: &Path) -> bool {
        false
    }

    fn hkcu_onedrive_folders(&self) -> Vec<PathBuf> {
        Vec::new()
    }
}

// ============================================================================
// Deterministic Mock Runtime for unit & integration testing
// ============================================================================

#[derive(Debug, Default)]
struct MockKnownFolderInner {
    paths: HashMap<KnownFolderId, PathBuf>,
    caps: HashMap<KnownFolderId, KnownFolderRedirectionCaps>,
    cloud_sync_roots: Vec<String>,
    hkcu_onedrive_folders: Vec<PathBuf>,
    check_only_errors: HashMap<KnownFolderId, KnownFolderRuntimeError>,
    redirect_errors: HashMap<KnownFolderId, KnownFolderRuntimeError>,
    /// If true, `redirect_atomic` returns `Ok(())` without updating `paths` (tests post-redirect mismatch).
    simulate_get_path_mismatch: bool,
    check_only_calls: Vec<(KnownFolderId, PathBuf)>,
    redirect_calls: Vec<(KnownFolderId, PathBuf)>,
    shell_notify_calls: Vec<(PathBuf, PathBuf)>,
}

/// Deterministic in-memory mock of [`KnownFolderRuntime`] for sandbox testing.
#[derive(Debug, Default)]
pub struct MockKnownFolderRuntime {
    inner: Mutex<MockKnownFolderInner>,
}

impl MockKnownFolderRuntime {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_folder(
        &self,
        id: KnownFolderId,
        path: impl Into<PathBuf>,
        caps: KnownFolderRedirectionCaps,
    ) {
        let mut guard = self.inner.lock().unwrap();
        guard.paths.insert(id, path.into());
        guard.caps.insert(id, caps);
    }

    pub fn add_active_cloud_sync_root(&self, root: impl AsRef<Path>) {
        if let Ok(canon) = canonicalize_path(root.as_ref()) {
            let mut guard = self.inner.lock().unwrap();
            guard.cloud_sync_roots.push(canon);
        }
    }

    pub fn add_hkcu_onedrive_folder(&self, folder: impl Into<PathBuf>) {
        let mut guard = self.inner.lock().unwrap();
        guard.hkcu_onedrive_folders.push(folder.into());
    }

    pub fn set_check_only_error(&self, id: KnownFolderId, err: KnownFolderRuntimeError) {
        let mut guard = self.inner.lock().unwrap();
        guard.check_only_errors.insert(id, err);
    }

    pub fn set_redirect_error(&self, id: KnownFolderId, err: KnownFolderRuntimeError) {
        let mut guard = self.inner.lock().unwrap();
        guard.redirect_errors.insert(id, err);
    }

    pub fn set_simulate_get_path_mismatch(&self, enabled: bool) {
        let mut guard = self.inner.lock().unwrap();
        guard.simulate_get_path_mismatch = enabled;
    }

    pub fn check_only_calls(&self) -> Vec<(KnownFolderId, PathBuf)> {
        self.inner.lock().unwrap().check_only_calls.clone()
    }

    pub fn redirect_calls(&self) -> Vec<(KnownFolderId, PathBuf)> {
        self.inner.lock().unwrap().redirect_calls.clone()
    }

    pub fn shell_notify_calls(&self) -> Vec<(PathBuf, PathBuf)> {
        self.inner.lock().unwrap().shell_notify_calls.clone()
    }
}

impl KnownFolderRuntime for MockKnownFolderRuntime {
    fn get_folder_path(&self, id: KnownFolderId) -> Result<PathBuf, KnownFolderRuntimeError> {
        let guard = self.inner.lock().unwrap();
        guard.paths.get(&id).cloned().ok_or_else(|| {
            KnownFolderRuntimeError::new(
                "MockGetFolderPath",
                None,
                format!("known folder '{}' not configured in mock", id.as_str()),
            )
        })
    }

    fn get_redirection_capabilities(
        &self,
        id: KnownFolderId,
    ) -> Result<KnownFolderRedirectionCaps, KnownFolderRuntimeError> {
        let guard = self.inner.lock().unwrap();
        Ok(guard
            .caps
            .get(&id)
            .copied()
            .unwrap_or_else(KnownFolderRedirectionCaps::allow_redirect))
    }

    fn redirect_check_only(
        &self,
        id: KnownFolderId,
        target: &Path,
    ) -> Result<(), KnownFolderRuntimeError> {
        let mut guard = self.inner.lock().unwrap();
        guard.check_only_calls.push((id, target.to_path_buf()));
        if let Some(err) = guard.check_only_errors.get(&id) {
            return Err(err.clone());
        }
        Ok(())
    }

    fn redirect_atomic(
        &self,
        id: KnownFolderId,
        target: &Path,
    ) -> Result<(), KnownFolderRuntimeError> {
        let mut guard = self.inner.lock().unwrap();
        guard.redirect_calls.push((id, target.to_path_buf()));
        if let Some(err) = guard.redirect_errors.get(&id) {
            return Err(err.clone());
        }
        if !guard.simulate_get_path_mismatch {
            guard.paths.insert(id, target.to_path_buf());
        }
        Ok(())
    }

    fn notify_shell_change(&self, old_path: &Path, new_path: &Path) {
        let mut guard = self.inner.lock().unwrap();
        guard
            .shell_notify_calls
            .push((old_path.to_path_buf(), new_path.to_path_buf()));
    }

    fn is_in_active_cloud_sync_root(&self, path: &Path) -> bool {
        let guard = self.inner.lock().unwrap();
        canonicalize_path(path).is_ok_and(|canon| {
            guard
                .cloud_sync_roots
                .iter()
                .any(|root| is_exact_or_under(&canon, root))
        })
    }

    fn hkcu_onedrive_folders(&self) -> Vec<PathBuf> {
        self.inner.lock().unwrap().hkcu_onedrive_folders.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{AuditActionType, AuditLogFilter, AuditLogStore};
    use crate::quarantine::{MockVolumeProbe, VolumeCandidate};
    use crate::restart_manager::{LockingAppType, LockingProcess, MockLockInspector};
    use core_protocol::UserContext;

    fn unique_sandbox(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("dp_kf_unit_{tag}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sandbox_guard(sandbox: &Path) -> PathGuard {
        let profile = sandbox.join("Users").join("Alice");
        let local = profile.join("AppData").join("Local");
        fs::create_dir_all(&local).unwrap();
        PathGuard::from_user_context(&UserContext {
            user_sid: "S-1-5-21-1-2-3-1001".to_string(),
            user_profile: profile.display().to_string(),
            local_app_data: local.display().to_string(),
            username: Some("Alice".to_string()),
            user_env_overrides: BTreeMap::new(),
        })
    }

    fn sandbox_volume_probe(sandbox: &Path, available_bytes: u64) -> MockVolumeProbe {
        let drive = extract_drive_upper_str(&sandbox.display().to_string())
            .unwrap_or_else(|| "C:".to_string());
        MockVolumeProbe::new(vec![
            VolumeCandidate {
                drive: drive.clone(),
                available_bytes,
                is_fixed: true,
                quarantine_root_override: None,
            },
            VolumeCandidate {
                drive: "Z:".to_string(),
                available_bytes,
                is_fixed: true,
                quarantine_root_override: None,
            },
        ])
    }

    fn sandbox_policy_same_drive_ok() -> KnownFolderTargetPolicy {
        KnownFolderTargetPolicy {
            require_non_system_drive: false,
            system_drive_override: Some("C:".to_string()),
        }
    }

    #[test]
    fn known_folder_id_parses_only_the_six_standard_folders() {
        assert_eq!(KnownFolderId::ALL.len(), 6);
        assert_eq!(
            "downloads".parse::<KnownFolderId>().unwrap(),
            KnownFolderId::Downloads
        );
        assert_eq!(
            "kf:documents".parse::<KnownFolderId>().unwrap(),
            KnownFolderId::Documents
        );
        assert!(KnownFolderId::Documents.requires_app_compat_confirmation());
        assert!(KnownFolderId::Desktop.requires_app_compat_confirmation());
        assert!(!KnownFolderId::Downloads.requires_app_compat_confirmation());
        assert!("appdata".parse::<KnownFolderId>().is_err());
        assert!("startmenu".parse::<KnownFolderId>().is_err());
        assert!("profile".parse::<KnownFolderId>().is_err());
    }

    #[test]
    fn probe_blocks_onedrive_kfm_and_policy_denied_folders() {
        let sandbox = unique_sandbox("probe_gates");
        let guard = sandbox_guard(&sandbox);
        let runtime = MockKnownFolderRuntime::new();

        let dl = sandbox.join("Users").join("Alice").join("Downloads");
        let od_root = sandbox.join("Users").join("Alice").join("OneDrive");
        let docs = od_root.join("Documents");
        let desktop = sandbox.join("Users").join("Alice").join("Desktop");
        let pics = sandbox.join("Users").join("Alice").join("Pictures");
        let vids = sandbox.join("Users").join("Alice").join("Videos");
        let music = sandbox.join("Users").join("Alice").join("Music");
        for d in [&dl, &docs, &desktop, &pics, &vids, &music] {
            fs::create_dir_all(d).unwrap();
        }

        runtime.add_hkcu_onedrive_folder(&od_root);
        runtime.add_active_cloud_sync_root(&pics); // Active CFAPI sync root even outside OneDrive name
        runtime.set_folder(
            KnownFolderId::Downloads,
            &dl,
            KnownFolderRedirectionCaps::allow_redirect(),
        );
        runtime.set_folder(
            KnownFolderId::Documents,
            &docs,
            KnownFolderRedirectionCaps::allow_redirect(),
        );
        runtime.set_folder(
            KnownFolderId::Desktop,
            &desktop,
            KnownFolderRedirectionCaps::from_raw(KF_CAP_DENY_POLICY),
        );
        runtime.set_folder(
            KnownFolderId::Pictures,
            &pics,
            KnownFolderRedirectionCaps::allow_redirect(),
        );
        runtime.set_folder(
            KnownFolderId::Videos,
            &vids,
            KnownFolderRedirectionCaps::allow_redirect(),
        );
        runtime.set_folder(
            KnownFolderId::Music,
            &music,
            KnownFolderRedirectionCaps::allow_redirect(),
        );

        let report =
            probe_known_folders_with(&guard, &runtime, &KnownFolderTargetPolicy::default());
        assert_eq!(report.folders.len(), 6);
        assert_eq!(report.onedrive_kfm_blocked_count, 2);
        assert_eq!(report.policy_denied_count, 1);
        assert_eq!(report.redirectable_count, 3);

        let docs_item = report
            .folders
            .iter()
            .find(|f| f.folder_id == KnownFolderId::Documents)
            .unwrap();
        assert!(docs_item.managed_by_onedrive);
        assert!(!docs_item.can_redirect);
        assert_eq!(
            docs_item.block_code.as_deref(),
            Some("known_folder_managed_by_onedrive")
        );

        let desk_item = report
            .folders
            .iter()
            .find(|f| f.folder_id == KnownFolderId::Desktop)
            .unwrap();
        assert!(!desk_item.can_redirect);
        assert_eq!(
            desk_item.block_code.as_deref(),
            Some("known_folder_policy_denied")
        );

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn preflight_enforces_drive_root_non_system_nesting_empty_confirmation_and_locks() {
        let sandbox = unique_sandbox("preflight_rules");
        let guard = sandbox_guard(&sandbox);
        let runtime = MockKnownFolderRuntime::new();
        let dl = sandbox.join("Users").join("Alice").join("Downloads");
        let docs = sandbox.join("Users").join("Alice").join("Documents");
        fs::create_dir_all(&dl).unwrap();
        fs::create_dir_all(&docs).unwrap();
        fs::write(dl.join("installer.exe"), vec![b'A'; 4096]).unwrap();

        runtime.set_folder(
            KnownFolderId::Downloads,
            &dl,
            KnownFolderRedirectionCaps::allow_redirect(),
        );
        runtime.set_folder(
            KnownFolderId::Documents,
            &docs,
            KnownFolderRedirectionCaps::allow_redirect(),
        );

        let vol_probe = sandbox_volume_probe(&sandbox, 10 * 1024 * 1024 * 1024);
        let locks = MockLockInspector::unlocked();

        // 1. Drive root rejected
        let err = preflight_known_folder_redirect_with(
            &guard,
            &runtime,
            &locks,
            &vol_probe,
            &KnownFolderRedirectRequest {
                folder_id: KnownFolderId::Downloads,
                target_path: r"Z:\".to_string(),
                mode: KnownFolderRedirectMode::MoveExistingData,
                confirm_app_compat: false,
            },
            &KnownFolderTargetPolicy::default(),
        )
        .unwrap_err();
        assert_eq!(err.code(), "known_folder_target_invalid");

        // 2. Non-empty target rejected
        let nonempty = sandbox.join("ExistingTarget");
        fs::create_dir_all(&nonempty).unwrap();
        fs::write(nonempty.join("keep.txt"), b"hello").unwrap();
        let err = preflight_known_folder_redirect_with(
            &guard,
            &runtime,
            &locks,
            &vol_probe,
            &KnownFolderRedirectRequest {
                folder_id: KnownFolderId::Downloads,
                target_path: nonempty.display().to_string(),
                mode: KnownFolderRedirectMode::MoveExistingData,
                confirm_app_compat: false,
            },
            &sandbox_policy_same_drive_ok(),
        )
        .unwrap_err();
        assert_eq!(err.code(), "known_folder_target_invalid");

        // 3. Nesting inside another known folder rejected
        let nested_in_docs = docs.join("MyDownloads");
        let err = preflight_known_folder_redirect_with(
            &guard,
            &runtime,
            &locks,
            &vol_probe,
            &KnownFolderRedirectRequest {
                folder_id: KnownFolderId::Downloads,
                target_path: nested_in_docs.display().to_string(),
                mode: KnownFolderRedirectMode::MoveExistingData,
                confirm_app_compat: false,
            },
            &sandbox_policy_same_drive_ok(),
        )
        .unwrap_err();
        assert_eq!(err.code(), "known_folder_target_invalid");

        // 4. Documents requires confirm_known_folder_app_compat
        let docs_target = sandbox.join("MovedDocs");
        let err = preflight_known_folder_redirect_with(
            &guard,
            &runtime,
            &locks,
            &vol_probe,
            &KnownFolderRedirectRequest {
                folder_id: KnownFolderId::Documents,
                target_path: docs_target.display().to_string(),
                mode: KnownFolderRedirectMode::MoveExistingData,
                confirm_app_compat: false,
            },
            &sandbox_policy_same_drive_ok(),
        )
        .unwrap_err();
        assert_eq!(err.code(), "known_folder_confirmation_required");

        // 5. Locked file blocks preflight
        let busy_locks = MockLockInspector::locked_with(vec![LockingProcess {
            pid: 4242,
            process_start_time_100ns: 0,
            app_name: "chrome.exe".to_string(),
            service_short_name: None,
            app_type: LockingAppType::MainWindow,
            restartable: true,
            session_id: 1,
            executable_path: None,
        }]);
        let dl_target = sandbox.join("MovedDownloads");
        let err = preflight_known_folder_redirect_with(
            &guard,
            &runtime,
            &busy_locks,
            &vol_probe,
            &KnownFolderRedirectRequest {
                folder_id: KnownFolderId::Downloads,
                target_path: dl_target.display().to_string(),
                mode: KnownFolderRedirectMode::MoveExistingData,
                confirm_app_compat: false,
            },
            &sandbox_policy_same_drive_ok(),
        )
        .unwrap_err();
        assert_eq!(err.code(), "locked_by_processes");

        // 6. Insufficient free space rejected
        let tiny_vol = sandbox_volume_probe(&sandbox, 1024);
        let err = preflight_known_folder_redirect_with(
            &guard,
            &runtime,
            &locks,
            &tiny_vol,
            &KnownFolderRedirectRequest {
                folder_id: KnownFolderId::Downloads,
                target_path: dl_target.display().to_string(),
                mode: KnownFolderRedirectMode::MoveExistingData,
                confirm_app_compat: false,
            },
            &sandbox_policy_same_drive_ok(),
        )
        .unwrap_err();
        assert_eq!(err.code(), "insufficient_space");

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn move_existing_data_verifies_sha256_redirects_preserves_nested_and_rolls_back() {
        let sandbox = unique_sandbox("move_and_rollback");
        let guard = sandbox_guard(&sandbox);
        let runtime = MockKnownFolderRuntime::new();
        let db_path = sandbox.join("diskpulse.db");
        let mut ledger = RelocationLedgerStore::open(&db_path).unwrap();

        let docs = sandbox.join("Users").join("Alice").join("Documents");
        let nested_pics = docs.join("My Pictures");
        let sub = docs.join("Reports");
        fs::create_dir_all(&nested_pics).unwrap();
        fs::create_dir_all(&sub).unwrap();
        fs::write(docs.join("desktop.ini"), b"[.ShellClassInfo]\r\n").unwrap();
        fs::write(docs.join("notes.txt"), b"important notes v1").unwrap();
        fs::write(sub.join("q4.pdf"), vec![0x5Au8; 8192]).unwrap();
        fs::write(nested_pics.join("photo.jpg"), b"keep-in-nested-pics").unwrap();

        runtime.set_folder(
            KnownFolderId::Documents,
            &docs,
            KnownFolderRedirectionCaps::allow_redirect(),
        );
        runtime.set_folder(
            KnownFolderId::Pictures,
            &nested_pics,
            KnownFolderRedirectionCaps::allow_redirect(),
        );

        let target = sandbox.join("Relocated").join("Documents");
        let vol_probe = sandbox_volume_probe(&sandbox, 10 * 1024 * 1024 * 1024);
        let locks = MockLockInspector::unlocked();
        let cancel = CancelToken::new();
        let mut progress_count = 0usize;

        let policy = sandbox_policy_same_drive_ok();
        let deps = KnownFolderDeps {
            guard: &guard,
            runtime: &runtime,
            lock_inspector: &locks,
            vol_probe: &vol_probe,
            policy: &policy,
        };
        let report = execute_known_folder_redirect_with(
            &deps,
            &mut ledger,
            &KnownFolderRedirectRequest {
                folder_id: KnownFolderId::Documents,
                target_path: target.display().to_string(),
                mode: KnownFolderRedirectMode::MoveExistingData,
                confirm_app_compat: true,
            },
            &cancel,
            &mut |_| progress_count += 1,
        )
        .unwrap();

        assert_eq!(report.status, RelocationStatus::Active);
        assert_eq!(report.moved_files, 2);
        assert_eq!(report.cleaned_source_files, 2);
        assert!(report.remaining_source_files.is_empty());
        assert!(report.shell_notified);
        assert!(progress_count >= 2);
        assert_eq!(runtime.check_only_calls().len(), 1);
        assert_eq!(runtime.redirect_calls().len(), 1);
        assert_eq!(runtime.shell_notify_calls().len(), 1);
        assert_eq!(
            runtime.get_folder_path(KnownFolderId::Documents).unwrap(),
            target
        );

        // Files moved & intact at target; desktop.ini & nested Pictures stayed in source!
        assert_eq!(
            fs::read(target.join("notes.txt")).unwrap(),
            b"important notes v1"
        );
        assert_eq!(
            fs::read(target.join("Reports").join("q4.pdf")).unwrap(),
            vec![0x5Au8; 8192]
        );
        assert!(!target.join("My Pictures").exists());
        assert!(!target.join("desktop.ini").exists());
        assert!(!docs.join("notes.txt").exists());
        assert!(docs.join("desktop.ini").exists());
        assert_eq!(
            fs::read(nested_pics.join("photo.jpg")).unwrap(),
            b"keep-in-nested-pics"
        );

        // Persisted ledger record exists and is active
        let rec = ledger.get_record(&report.record_id).unwrap().unwrap();
        assert_eq!(rec.relocation_kind, RelocationKind::KnownFolder);
        assert_eq!(rec.adapter_id, "kf:documents");
        assert_eq!(rec.status, RelocationStatus::Active);
        assert!(rec.can_rollback());

        // Add a new file in target + a conflicting file in source before rollback
        fs::write(target.join("new_after_move.txt"), b"created-at-new-loc").unwrap();
        fs::write(docs.join("notes.txt"), b"diverged-old-copy").unwrap();

        let rb = rollback_known_folder_relocation_with(
            &deps,
            &mut ledger,
            &report.record_id,
            &KnownFolderRollbackOptions {
                move_data_back: true,
            },
            &cancel,
            &mut |_| {},
        )
        .unwrap();

        assert_eq!(rb.record.status, RelocationStatus::RolledBack);
        assert_eq!(
            runtime.get_folder_path(KnownFolderId::Documents).unwrap(),
            docs
        );
        assert!(rb.shell_notified);
        assert_eq!(rb.skipped_conflict_files, vec!["notes.txt".to_string()]);
        // Conflict preserved at old path & not overwritten; non-conflicting files restored
        assert_eq!(
            fs::read(docs.join("notes.txt")).unwrap(),
            b"diverged-old-copy"
        );
        assert_eq!(
            fs::read(target.join("notes.txt")).unwrap(),
            b"important notes v1"
        );
        assert_eq!(
            fs::read(docs.join("new_after_move.txt")).unwrap(),
            b"created-at-new-loc"
        );
        assert_eq!(
            fs::read(docs.join("Reports").join("q4.pdf")).unwrap(),
            vec![0x5Au8; 8192]
        );

        // Audit logs recorded both KnownFolderRedirect and RelocationRollback
        let audit_store = AuditLogStore::open(&db_path).unwrap();
        let rb_audits = audit_store
            .list(&AuditLogFilter {
                action_type: Some(AuditActionType::RelocationRollback),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(rb_audits.len(), 1);

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn cancelled_copy_leaves_source_untouched_and_cleans_target() {
        let sandbox = unique_sandbox("cancel_copy");
        let guard = sandbox_guard(&sandbox);
        let runtime = MockKnownFolderRuntime::new();
        let mut ledger = RelocationLedgerStore::open_in_memory().unwrap();

        let dl = sandbox.join("Users").join("Alice").join("Downloads");
        fs::create_dir_all(&dl).unwrap();
        fs::write(dl.join("big.bin"), vec![0x33u8; 256 * 1024]).unwrap();
        runtime.set_folder(
            KnownFolderId::Downloads,
            &dl,
            KnownFolderRedirectionCaps::allow_redirect(),
        );

        let target = sandbox.join("Relocated").join("Downloads");
        let vol_probe = sandbox_volume_probe(&sandbox, 10 * 1024 * 1024 * 1024);
        let locks = MockLockInspector::unlocked();
        let cancel = CancelToken::new();
        cancel.cancel();

        let policy = sandbox_policy_same_drive_ok();
        let deps = KnownFolderDeps {
            guard: &guard,
            runtime: &runtime,
            lock_inspector: &locks,
            vol_probe: &vol_probe,
            policy: &policy,
        };
        let err = execute_known_folder_redirect_with(
            &deps,
            &mut ledger,
            &KnownFolderRedirectRequest {
                folder_id: KnownFolderId::Downloads,
                target_path: target.display().to_string(),
                mode: KnownFolderRedirectMode::MoveExistingData,
                confirm_app_compat: false,
            },
            &cancel,
            &mut |_| {},
        )
        .unwrap_err();
        assert_eq!(err.code(), "operation_cancelled");
        assert!(dl.join("big.bin").exists());
        assert!(!target.exists());
        assert!(runtime.redirect_calls().is_empty());

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn p1_4_rollback_conflict_skip_failure_and_cancel_preserve_preexisting_files_and_nested_known_dir(
    ) {
        // 1. Setup: redirect Documents -> Relocated\Documents
        let sandbox = unique_sandbox("p1_4_rollback_cleanup");
        let guard = sandbox_guard(&sandbox);
        let runtime = MockKnownFolderRuntime::new();
        let mut ledger = RelocationLedgerStore::open_in_memory().unwrap();

        let docs = sandbox.join("Users").join("Alice").join("Documents");
        let target = sandbox.join("Relocated").join("Documents");
        fs::create_dir_all(&docs).unwrap();
        fs::write(docs.join("existing_same.txt"), b"identical-content").unwrap();
        runtime.set_folder(
            KnownFolderId::Documents,
            &docs,
            KnownFolderRedirectionCaps::allow_redirect(),
        );

        let vol_probe = sandbox_volume_probe(&sandbox, 10 * 1024 * 1024 * 1024);
        let locks = MockLockInspector::unlocked();
        let policy = sandbox_policy_same_drive_ok();
        let deps = KnownFolderDeps {
            guard: &guard,
            runtime: &runtime,
            lock_inspector: &locks,
            vol_probe: &vol_probe,
            policy: &policy,
        };

        let report = execute_known_folder_redirect_with(
            &deps,
            &mut ledger,
            &KnownFolderRedirectRequest {
                folder_id: KnownFolderId::Documents,
                target_path: target.display().to_string(),
                mode: KnownFolderRedirectMode::MoveExistingData,
                confirm_app_compat: true,
            },
            &CancelToken::new(),
            &mut |_| {},
        )
        .unwrap();

        // Simulate pre-existing files left at `previous_path` (`docs`):
        // - `existing_same.txt`: identical hash to `target/existing_same.txt` (hits conflict_skip_mode same-hash path)
        // - `existing_diff.txt`: different content from `target/existing_diff.txt`
        // - `new_file.txt`: only in `target`, will be freshly copied during rollback
        fs::create_dir_all(&docs).unwrap();
        fs::write(docs.join("existing_same.txt"), b"identical-content").unwrap();
        fs::write(docs.join("existing_diff.txt"), b"old-user-version").unwrap();
        fs::write(target.join("existing_diff.txt"), b"new-version").unwrap();
        fs::write(target.join("new_file.txt"), b"fresh-from-target").unwrap();
        fs::write(target.join("z_second_new.txt"), b"second-fresh").unwrap();

        // Case A: Mid-copy cancellation during rollback MUST keep pre-existing `existing_same.txt`
        // and `existing_diff.txt`, while removing freshly copied `new_file.txt`.
        let cancel_mid = CancelToken::new();
        let cancel_clone = cancel_mid.clone();
        let cancel_err = rollback_known_folder_relocation_with(
            &deps,
            &mut ledger,
            &report.record_id,
            &KnownFolderRollbackOptions {
                move_data_back: true,
            },
            &cancel_mid,
            &mut |_ap| {
                // Cancel after the first fresh file copy (`new_file.txt`) completes.
                cancel_clone.cancel();
            },
        )
        .expect_err("rollback cancelled mid-copy must fail with Cancelled");
        assert_eq!(cancel_err.code(), "operation_cancelled");
        assert_eq!(
            fs::read(docs.join("existing_same.txt")).unwrap(),
            b"identical-content",
            "pre-existing identical file in previous_path MUST NEVER be deleted on cancel"
        );
        assert_eq!(
            fs::read(docs.join("existing_diff.txt")).unwrap(),
            b"old-user-version"
        );
        assert!(
            !docs.join("new_file.txt").exists(),
            "freshly copied file must be cleaned on cancel"
        );
        assert!(!docs.join("z_second_new.txt").exists());

        // Case B: `redirect_atomic` fails after copy finishes -> MUST still preserve pre-existing
        // `existing_same.txt` & `existing_diff.txt` while cleaning `new_file.txt` & `z_second_new.txt`.
        runtime.set_redirect_error(
            KnownFolderId::Documents,
            KnownFolderRuntimeError {
                operation: "Redirect",
                hresult: Some(-2147024891),
                message: "simulated redirect failure".to_string(),
            },
        );
        let redir_err = rollback_known_folder_relocation_with(
            &deps,
            &mut ledger,
            &report.record_id,
            &KnownFolderRollbackOptions {
                move_data_back: true,
            },
            &CancelToken::new(),
            &mut |_| {},
        )
        .expect_err("simulated redirect_atomic failure must return KnownFolderRedirectFailed");
        assert_eq!(redir_err.code(), "known_folder_redirect_failed");
        assert_eq!(
            fs::read(docs.join("existing_same.txt")).unwrap(),
            b"identical-content",
            "pre-existing identical file MUST NEVER be deleted when reverse redirect fails"
        );
        assert_eq!(
            fs::read(docs.join("existing_diff.txt")).unwrap(),
            b"old-user-version"
        );
        assert!(!docs.join("new_file.txt").exists());
        assert!(!docs.join("z_second_new.txt").exists());

        // Case C: Nested empty Known Folder inside `target` MUST NOT be pruned by
        // `prune_empty_subdirectories` during successful rollback.
        let runtime_ok = MockKnownFolderRuntime::new();
        runtime_ok.set_folder(
            KnownFolderId::Documents,
            &target,
            KnownFolderRedirectionCaps::allow_redirect(),
        );
        let nested_pictures = target.join("MyPictures");
        fs::create_dir_all(&nested_pictures).unwrap();
        runtime_ok.set_folder(
            KnownFolderId::Pictures,
            &nested_pictures,
            KnownFolderRedirectionCaps::allow_redirect(),
        );
        let deps_ok = KnownFolderDeps {
            guard: &guard,
            runtime: &runtime_ok,
            lock_inspector: &locks,
            vol_probe: &vol_probe,
            policy: &policy,
        };
        let rb = rollback_known_folder_relocation_with(
            &deps_ok,
            &mut ledger,
            &report.record_id,
            &KnownFolderRollbackOptions {
                move_data_back: true,
            },
            &CancelToken::new(),
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(rb.record.status, RelocationStatus::RolledBack);
        assert!(
            nested_pictures.is_dir(),
            "empty nested Known Folder subdirectory must not be deleted by rollback pruning"
        );

        let _ = fs::remove_dir_all(&sandbox);
    }
}
