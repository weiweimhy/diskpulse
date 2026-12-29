//! Official OneDrive Cloud Filters API (`cldapi.dll`) dehydration engine (`E5.2a`, Spec 09 §4).
//!
//! **Execution context invariant**: OneDrive dehydration MUST ONLY execute inside the normal-privilege
//! real interactive user process (`diskpulse.exe`), NEVER routed to Helper or Service.
//!
//! Safety invariants enforced here:
//! 1. **Guardrail isolation**: Uses [`crate::ActionKind::Dehydrate`] reverse-allowlist strictly inside
//!    verified OneDrive sync roots (`CfGetSyncRootInfoByPath`), without ever weakening `Delete` /
//!    `Junction` / `Compress` hard protection over `ProtectedCategory::OneDriveRoot`.
//! 2. **Zero secondary disk traversal discovery**: Evaluates in-memory `DirectoryTree` file snapshots
//!    for hydrated local files (`!is_cloud_placeholder && own_allocated_bytes >= min_file_bytes`),
//!    filtering cold files (`min_age_days`, default `14`) and grouping by folder.
//! 3. **Four-layer per-file hard gates** before touching any file:
//!    - Double `IN_SYNC` proof via `CfGetPlaceholderStateFromAttributeTag` AND handle-based
//!      `CfGetPlaceholderInfo(CF_PLACEHOLDER_INFO_BASIC)` — un-synced / uploading / conflicting /
//!      non-placeholder files are skipped as `skipped_not_in_sync`.
//!    - Pinned file protection (`FILE_ATTR_PINNED` / `CF_PIN_STATE_PINNED`) excluded by default
//!      (`include_pinned: false`); unpinning requires BOTH `include_pinned: true` AND explicit
//!      `confirm_unpin_onedrive_files: true`.
//!    - Risky extension & system/encrypted file exclusion (`.pst`, `.ost`, `.one`, `.onetoc2`,
//!      `.db`, `.sqlite*`, `.vhdx`, `desktop.ini`, encrypted or system files).
//!    - Exclusive oplock acquisition (`CfOpenFileWithOplock(path, CF_OPEN_FILE_FLAG_EXCLUSIVE)`);
//!      in-use files are safely skipped (`skipped_in_use`), never force-unlocked.
//! 4. **Honest physical vs async attribution**: Measures `GetCompressedFileSizeW` before and after
//!    `CfSetPinState(UNPINNED)` + `CfDehydratePlaceholder`. Immediately reclaimed clusters go to
//!    `reclaimed_bytes` (`target_physical_delta` negative); any remaining physical footprint when
//!    sync policy defers dehydration to the background goes strictly to `pending_async_bytes` and
//!    is NEVER counted as already reclaimed.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use core_protocol::CancelToken;
use serde::{Deserialize, Serialize};

use crate::audit::{AuditActionType, AuditLogStore, NewAuditLog};
use crate::error::ActionError;
use crate::guardrails::{
    canonicalize_action_path, is_exact_or_under, is_strictly_under, PathGuard,
    REPARSE_TAG_NAME_SURROGATE_BIT,
};
use crate::ActionProgress;

/// Default minimum physical allocated size (`1 MiB`) for OneDrive dehydration candidate discovery.
pub const DEFAULT_ONEDRIVE_MIN_FILE_BYTES: u64 = 1024 * 1024;

/// Default minimum inactivity age in days (`14`) for default-checked OneDrive dehydration candidates.
pub const DEFAULT_ONEDRIVE_MIN_AGE_DAYS: u32 = 14;

/// Supported UI preset thresholds (in days) for OneDrive cold-file dehydration.
pub const ONEDRIVE_AGE_PRESET_DAYS: &[u32] = &[0, 7, 14, 30, 90];

/// Milliseconds per calendar day.
const MILLIS_PER_DAY_I64: i64 = 86_400_000;

/// Exact lowercase file extensions excluded from OneDrive dehydration (Spec 09 §4.2 item 2).
///
/// `.sqlite*` (e.g. `.sqlite`, `.sqlite3`, `.sqlite-wal`, `.sqlite-shm`, `.sqlite-journal`) is
/// additionally matched by prefix in [`is_onedrive_excluded_filename_or_ext`].
pub const ONEDRIVE_EXCLUDED_EXTENSIONS: &[&str] = &["pst", "ost", "one", "onetoc2", "db", "vhdx"];

/// Exact lowercase filenames excluded from OneDrive dehydration.
pub const ONEDRIVE_EXCLUDED_FILENAMES: &[&str] = &["desktop.ini"];

/// Windows file attribute constants relevant to OneDrive / Cloud Filters.
pub const ONEDRIVE_WIN_ATTR_READONLY: u32 = 0x0000_0001;
pub const ONEDRIVE_WIN_ATTR_SYSTEM: u32 = 0x0000_0004;
pub const ONEDRIVE_WIN_ATTR_DIRECTORY: u32 = 0x0000_0010;
pub const ONEDRIVE_WIN_ATTR_REPARSE_POINT: u32 = 0x0000_0400;
pub const ONEDRIVE_WIN_ATTR_OFFLINE: u32 = 0x0000_1000;
pub const ONEDRIVE_WIN_ATTR_ENCRYPTED: u32 = 0x0000_4000;
pub const ONEDRIVE_WIN_ATTR_PINNED: u32 = 0x0008_0000;
pub const ONEDRIVE_WIN_ATTR_UNPINNED: u32 = 0x0010_0000;
pub const ONEDRIVE_WIN_ATTR_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

/// Honest user-facing notice emitted whenever `pending_async_bytes > 0` (Spec 09 §4.2 item 3).
pub const ONEDRIVE_PENDING_ASYNC_NOTICE: &str =
    "已通知 OneDrive 仅联机保留，同步引擎将在后台完成本地空间释放";

/// Classification of a discovered OneDrive account root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OneDriveAccountKind {
    Personal,
    Business,
    Unknown,
}

/// Discovered OneDrive sync root verified against Windows Cloud Filters (`CfGetSyncRootInfoByPath`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneDriveSyncRootInfo {
    /// Original display path on disk (e.g. `C:\Users\Alice\OneDrive`).
    pub path: String,
    /// Canonical lowercase path used for prefix matching.
    pub canonical_path: String,
    pub account_kind: OneDriveAccountKind,
    /// Redacted human-readable label (never contains email or secrets).
    pub label: String,
    /// Discovery source (`"registry_hkcu"` or `"env_var"`).
    pub source: String,
    /// `true` ONLY when `CfGetSyncRootInfoByPath` confirmed an active Windows Cloud Filter sync root.
    pub is_active_cloud_sync_root: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_root_file_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_name: Option<String>,
}

/// Decoded `CF_PLACEHOLDER_STATE` flags returned by `CfGetPlaceholderStateFromAttributeTag`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CfPlaceholderStateFlags {
    pub is_placeholder: bool,
    pub is_in_sync: bool,
    pub is_sync_root: bool,
    pub is_partial: bool,
    pub is_partially_on_disk: bool,
    pub raw_bits: u32,
}

impl CfPlaceholderStateFlags {
    /// Returns `true` when BOTH `CF_PLACEHOLDER_STATE_PLACEHOLDER` and
    /// `CF_PLACEHOLDER_STATE_IN_SYNC` are present.
    #[inline]
    pub const fn is_in_sync_placeholder(&self) -> bool {
        self.is_placeholder && self.is_in_sync
    }

    /// Constructs flags representing a fully hydrated, in-sync placeholder (test helper).
    pub const fn in_sync_placeholder() -> Self {
        Self {
            is_placeholder: true,
            is_in_sync: true,
            is_sync_root: false,
            is_partial: false,
            is_partially_on_disk: false,
            raw_bits: 0x0000_0009,
        }
    }

    /// Constructs flags representing a placeholder that is NOT in sync (e.g. uploading/conflict).
    pub const fn not_in_sync_placeholder() -> Self {
        Self {
            is_placeholder: true,
            is_in_sync: false,
            is_sync_root: false,
            is_partial: false,
            is_partially_on_disk: false,
            raw_bits: 0x0000_0001,
        }
    }

    /// Constructs flags representing an ordinary non-placeholder local file.
    pub const fn not_placeholder() -> Self {
        Self {
            is_placeholder: false,
            is_in_sync: false,
            is_sync_root: false,
            is_partial: false,
            is_partially_on_disk: false,
            raw_bits: 0,
        }
    }
}

/// Decoded `CF_PIN_STATE` from `CfGetPlaceholderInfo(CF_PLACEHOLDER_INFO_BASIC)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CfPinState {
    Unspecified,
    Pinned,
    Unpinned,
    Excluded,
    Inherit,
    Unknown(i32),
}

/// Result of `CfGetSyncRootInfoByPath`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CfSyncRootProbe {
    pub sync_root_file_id: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_name: Option<String>,
}

/// File-level metadata snapshot obtained before acquiring an oplock handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CfFileAttrSnapshot {
    pub file_attributes: u32,
    pub reparse_tag: u32,
    pub placeholder_state: CfPlaceholderStateFlags,
    pub physical_bytes: u64,
    pub is_dir: bool,
}

/// Handle-based `CF_PLACEHOLDER_BASIC_INFO` snapshot returned by `CfGetPlaceholderInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CfPlaceholderBasicSnapshot {
    pub pin_state: CfPinState,
    pub in_sync: bool,
    pub file_id: i64,
    pub sync_root_file_id: i64,
}

/// Errors returned by [`CloudFilterRuntime`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CfRuntimeError {
    /// Path is not under an active Windows Cloud Filter sync root.
    NotSyncRoot(String),
    /// Target file does not exist on disk.
    NotFound(String),
    /// File is locked/open by another application (sharing/oplock violation).
    InUse(String),
    /// Caller lacks permission to open or update placeholder state.
    PermissionDenied(String),
    /// Sync provider policy disallowed immediate synchronous dehydration (may still complete asynchronously).
    DehydrationDisallowed(String),
    /// Other Win32 / Cloud Filter API failure.
    ApiError {
        operation: &'static str,
        code: u32,
        message: String,
    },
}

impl std::fmt::Display for CfRuntimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotSyncRoot(msg) => write!(f, "not an active Cloud Filter sync root: {msg}"),
            Self::NotFound(msg) => write!(f, "file not found: {msg}"),
            Self::InUse(msg) => write!(f, "file is currently in use: {msg}"),
            Self::PermissionDenied(msg) => write!(f, "permission denied: {msg}"),
            Self::DehydrationDisallowed(msg) => {
                write!(
                    f,
                    "synchronous dehydration disallowed by sync provider: {msg}"
                )
            }
            Self::ApiError {
                operation,
                code,
                message,
            } => write!(f, "{operation} failed (code 0x{code:08X}): {message}"),
        }
    }
}

impl std::error::Error for CfRuntimeError {}

/// Abstraction over Windows Cloud Filters API (`cldapi.dll`) and physical file size queries so
/// every safety gate and async attribution path can be verified deterministically in unit tests.
pub trait CloudFilterRuntime {
    type Handle;

    /// Verifies `path` is governed by an active Cloud Filter sync root (`CfGetSyncRootInfoByPath`).
    fn get_sync_root_info(&self, path: &Path) -> Result<CfSyncRootProbe, CfRuntimeError>;

    /// Reads file attributes, reparse tag, `CfGetPlaceholderStateFromAttributeTag`, and current
    /// physical on-disk bytes (`GetCompressedFileSizeW`) without following symlinks.
    fn inspect_file(&self, path: &Path) -> Result<CfFileAttrSnapshot, CfRuntimeError>;

    /// Opens an exclusive oplock handle via `CfOpenFileWithOplock(path, CF_OPEN_FILE_FLAG_EXCLUSIVE)`.
    fn open_exclusive_oplock(&self, path: &Path) -> Result<Self::Handle, CfRuntimeError>;

    /// Queries `CfGetPlaceholderInfo(handle, CF_PLACEHOLDER_INFO_BASIC, ...)`.
    fn get_placeholder_basic_info(
        &self,
        handle: &Self::Handle,
    ) -> Result<CfPlaceholderBasicSnapshot, CfRuntimeError>;

    /// Marks the file as online-only (`CfSetPinState(handle, CF_PIN_STATE_UNPINNED, CF_SET_PIN_FLAG_NONE, None)`).
    fn set_pin_state_unpinned(&self, handle: &Self::Handle) -> Result<(), CfRuntimeError>;

    /// Requests immediate dehydration (`CfDehydratePlaceholder(handle, 0, -1, CF_DEHYDRATE_FLAG_NONE, None)`).
    fn dehydrate_placeholder(&self, handle: &Self::Handle) -> Result<(), CfRuntimeError>;

    /// Measures current physical on-disk footprint via `GetCompressedFileSizeW`.
    fn measure_physical_size(&self, path: &Path) -> Result<u64, CfRuntimeError>;
}

/// Returns a static exclusion reason when `path` matches a risky OneDrive file extension or name
/// (`.pst`, `.ost`, `.one`, `.onetoc2`, `.db`, `.sqlite*`, `.vhdx`, `desktop.ini`).
pub fn is_onedrive_excluded_filename_or_ext(path: &Path) -> Option<&'static str> {
    let file_name = path.file_name()?.to_string_lossy().to_ascii_lowercase();
    if ONEDRIVE_EXCLUDED_FILENAMES.contains(&file_name.as_str()) {
        return Some("excluded_system_metadata_file");
    }

    if let Some((_, ext)) = file_name.rsplit_once('.') {
        if ONEDRIVE_EXCLUDED_EXTENSIONS.contains(&ext) {
            return Some("excluded_risky_extension");
        }
        if ext.starts_with("sqlite") {
            return Some("excluded_risky_extension");
        }
    }

    None
}

/// Returns a static exclusion reason when `file_attributes` indicate an encrypted or system file
/// (covering encrypted files and read-only system files).
#[inline]
pub const fn is_onedrive_excluded_attributes(file_attributes: u32) -> Option<&'static str> {
    if (file_attributes & ONEDRIVE_WIN_ATTR_ENCRYPTED) != 0 {
        return Some("excluded_encrypted_file");
    }
    if (file_attributes & ONEDRIVE_WIN_ATTR_SYSTEM) != 0 {
        return Some("excluded_system_file");
    }
    None
}

/// Returns `true` when `FILE_ATTRIBUTE_PINNED` ("Always keep on this device") is set.
#[inline]
pub const fn is_onedrive_pinned_attribute(file_attributes: u32) -> bool {
    (file_attributes & ONEDRIVE_WIN_ATTR_PINNED) != 0
}

/// Returns `true` when `file_attributes` indicate an already-dehydrated cloud placeholder.
#[inline]
pub const fn is_onedrive_already_dehydrated_attributes(file_attributes: u32) -> bool {
    (file_attributes & (ONEDRIVE_WIN_ATTR_RECALL_ON_DATA_ACCESS | ONEDRIVE_WIN_ATTR_OFFLINE)) != 0
}

/// Lightweight file snapshot extracted from an in-memory `DirectoryTree` for zero-secondary-walk
/// OneDrive hydrated candidate discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OneDriveTreeFileInput {
    pub path: String,
    pub parent_dir: String,
    pub own_allocated_bytes: u64,
    pub logical_bytes: u64,
    pub modified_time_ms: i64,
    pub file_attributes: u32,
    pub is_cloud_placeholder: bool,
    pub is_reparse_point: bool,
    pub reparse_tag: Option<u32>,
    pub is_hardlink_duplicate: bool,
}

/// Filtering options for [`evaluate_onedrive_tree_candidates`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneDriveDiscoveryOptions {
    /// Minimum physical on-disk bytes (`default = 1 MiB`).
    pub min_file_bytes: u64,
    /// Minimum age in days since last modification for `default_selected` (`default = 14`; presets `0/7/14/30/90`).
    pub min_age_days: u32,
    /// Whether to include pinned ("Always keep on this device") files in returned candidate items (`default = false`).
    pub include_pinned: bool,
    /// Optional deterministic reference wall clock (`None` uses current `SystemTime`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now_unix_ms: Option<i64>,
}

impl Default for OneDriveDiscoveryOptions {
    fn default() -> Self {
        Self {
            min_file_bytes: DEFAULT_ONEDRIVE_MIN_FILE_BYTES,
            min_age_days: DEFAULT_ONEDRIVE_MIN_AGE_DAYS,
            include_pinned: false,
            now_unix_ms: None,
        }
    }
}

/// Single hydrated local OneDrive file candidate discovered from the in-memory tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneDriveCandidateFile {
    pub path: String,
    pub parent_dir: String,
    pub sync_root_path: String,
    pub own_allocated_bytes: u64,
    pub logical_bytes: u64,
    pub modified_time_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub age_days: Option<u32>,
    pub is_pinned: bool,
    pub default_selected: bool,
}

/// Folder-level aggregation of hydrated OneDrive candidates for UI display (Spec 09 §4.2 item 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneDriveCandidateFolderGroup {
    pub folder_path: String,
    pub sync_root_path: String,
    pub file_count: usize,
    pub allocated_bytes: u64,
    pub default_selected_file_count: usize,
    pub default_selected_bytes: u64,
    pub pinned_file_count: usize,
    pub pinned_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_mtime_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub newest_mtime_ms: Option<i64>,
    pub files: Vec<OneDriveCandidateFile>,
}

/// Aggregated result of zero-secondary-walk OneDrive hydrated candidate discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneDriveDiscoverySummary {
    pub now_unix_ms: i64,
    pub min_file_bytes: u64,
    pub min_age_days: u32,
    pub include_pinned: bool,
    pub sync_roots: Vec<OneDriveSyncRootInfo>,
    pub folder_groups: Vec<OneDriveCandidateFolderGroup>,
    pub total_candidate_files: usize,
    pub total_candidate_bytes: u64,
    pub default_selected_files: usize,
    pub default_selected_bytes: u64,
    pub pinned_files: usize,
    pub pinned_bytes: u64,
    pub skipped_below_min_bytes: usize,
    pub skipped_cloud_placeholder: usize,
    pub skipped_risky_extension: usize,
    pub skipped_encrypted_or_system: usize,
    pub skipped_reparse_surrogate: usize,
    pub skipped_not_in_active_sync_root: usize,
    pub skipped_hardlink_duplicate: usize,
}

/// Pure in-memory evaluator discovering hydrated OneDrive files from scanned `DirectoryTree` inputs
/// (zero secondary disk traversal).
pub fn evaluate_onedrive_tree_candidates(
    sync_roots: &[OneDriveSyncRootInfo],
    files: &[OneDriveTreeFileInput],
    options: &OneDriveDiscoveryOptions,
) -> OneDriveDiscoverySummary {
    let now_unix_ms = options.now_unix_ms.unwrap_or_else(current_unix_ms);
    let active_roots: Vec<&OneDriveSyncRootInfo> = sync_roots
        .iter()
        .filter(|root| root.is_active_cloud_sync_root && !root.canonical_path.is_empty())
        .collect();

    let mut grouped: BTreeMap<String, OneDriveCandidateFolderGroup> = BTreeMap::new();
    let mut total_candidate_files = 0usize;
    let mut total_candidate_bytes = 0u64;
    let mut default_selected_files = 0usize;
    let mut default_selected_bytes = 0u64;
    let mut pinned_files = 0usize;
    let mut pinned_bytes = 0u64;
    let mut skipped_below_min_bytes = 0usize;
    let mut skipped_cloud_placeholder = 0usize;
    let mut skipped_risky_extension = 0usize;
    let mut skipped_encrypted_or_system = 0usize;
    let mut skipped_reparse_surrogate = 0usize;
    let mut skipped_not_in_active_sync_root = 0usize;
    let mut skipped_hardlink_duplicate = 0usize;

    for file in files {
        let Ok(canon_path) = canonicalize_action_path(&file.path) else {
            skipped_not_in_active_sync_root = skipped_not_in_active_sync_root.saturating_add(1);
            continue;
        };

        // Choose the most specific (longest) active OneDrive sync root containing this file.
        let matched_root = active_roots
            .iter()
            .filter(|root| is_strictly_under(&canon_path, &root.canonical_path))
            .max_by_key(|root| root.canonical_path.len())
            .copied();

        let Some(root) = matched_root else {
            skipped_not_in_active_sync_root = skipped_not_in_active_sync_root.saturating_add(1);
            continue;
        };

        if file.is_hardlink_duplicate {
            skipped_hardlink_duplicate = skipped_hardlink_duplicate.saturating_add(1);
            continue;
        }
        if file.is_cloud_placeholder
            || is_onedrive_already_dehydrated_attributes(file.file_attributes)
        {
            skipped_cloud_placeholder = skipped_cloud_placeholder.saturating_add(1);
            continue;
        }
        if file.own_allocated_bytes < options.min_file_bytes {
            skipped_below_min_bytes = skipped_below_min_bytes.saturating_add(1);
            continue;
        }
        if file.is_reparse_point
            && file
                .reparse_tag
                .is_some_and(|tag| (tag & REPARSE_TAG_NAME_SURROGATE_BIT) != 0)
        {
            skipped_reparse_surrogate = skipped_reparse_surrogate.saturating_add(1);
            continue;
        }
        if is_onedrive_excluded_filename_or_ext(Path::new(&file.path)).is_some() {
            skipped_risky_extension = skipped_risky_extension.saturating_add(1);
            continue;
        }
        if is_onedrive_excluded_attributes(file.file_attributes).is_some() {
            skipped_encrypted_or_system = skipped_encrypted_or_system.saturating_add(1);
            continue;
        }

        let is_pinned = is_onedrive_pinned_attribute(file.file_attributes);
        if is_pinned {
            pinned_files = pinned_files.saturating_add(1);
            pinned_bytes = pinned_bytes.saturating_add(file.own_allocated_bytes);
            if !options.include_pinned {
                continue;
            }
        }

        let age_days = if file.modified_time_ms > 0 {
            let delta = now_unix_ms.saturating_sub(file.modified_time_ms).max(0);
            Some(u32::try_from(delta / MILLIS_PER_DAY_I64).unwrap_or(u32::MAX))
        } else {
            None
        };

        // Pinned files are NEVER default-selected (even when `include_pinned == true`),
        // because unpinning always requires explicit `confirm_unpin_onedrive_files`.
        let default_selected = if is_pinned {
            false
        } else if options.min_age_days == 0 {
            true
        } else {
            age_days.is_some_and(|days| days >= options.min_age_days)
        };

        total_candidate_files = total_candidate_files.saturating_add(1);
        total_candidate_bytes = total_candidate_bytes.saturating_add(file.own_allocated_bytes);
        if default_selected {
            default_selected_files = default_selected_files.saturating_add(1);
            default_selected_bytes =
                default_selected_bytes.saturating_add(file.own_allocated_bytes);
        }

        let folder_key = canonicalize_action_path(&file.parent_dir)
            .unwrap_or_else(|_| file.parent_dir.to_ascii_lowercase());
        let group = grouped
            .entry(folder_key)
            .or_insert_with(|| OneDriveCandidateFolderGroup {
                folder_path: file.parent_dir.clone(),
                sync_root_path: root.path.clone(),
                file_count: 0,
                allocated_bytes: 0,
                default_selected_file_count: 0,
                default_selected_bytes: 0,
                pinned_file_count: 0,
                pinned_bytes: 0,
                oldest_mtime_ms: None,
                newest_mtime_ms: None,
                files: Vec::new(),
            });

        group.file_count = group.file_count.saturating_add(1);
        group.allocated_bytes = group
            .allocated_bytes
            .saturating_add(file.own_allocated_bytes);
        if default_selected {
            group.default_selected_file_count = group.default_selected_file_count.saturating_add(1);
            group.default_selected_bytes = group
                .default_selected_bytes
                .saturating_add(file.own_allocated_bytes);
        }
        if is_pinned {
            group.pinned_file_count = group.pinned_file_count.saturating_add(1);
            group.pinned_bytes = group.pinned_bytes.saturating_add(file.own_allocated_bytes);
        }
        if file.modified_time_ms > 0 {
            group.oldest_mtime_ms = Some(
                group
                    .oldest_mtime_ms
                    .map_or(file.modified_time_ms, |v| v.min(file.modified_time_ms)),
            );
            group.newest_mtime_ms = Some(
                group
                    .newest_mtime_ms
                    .map_or(file.modified_time_ms, |v| v.max(file.modified_time_ms)),
            );
        }
        group.files.push(OneDriveCandidateFile {
            path: file.path.clone(),
            parent_dir: file.parent_dir.clone(),
            sync_root_path: root.path.clone(),
            own_allocated_bytes: file.own_allocated_bytes,
            logical_bytes: file.logical_bytes,
            modified_time_ms: file.modified_time_ms,
            age_days,
            is_pinned,
            default_selected,
        });
    }

    let mut folder_groups: Vec<OneDriveCandidateFolderGroup> = grouped.into_values().collect();
    for group in &mut folder_groups {
        group.files.sort_by(|a, b| {
            b.own_allocated_bytes
                .cmp(&a.own_allocated_bytes)
                .then_with(|| a.path.cmp(&b.path))
        });
    }
    folder_groups.sort_by(|a, b| {
        b.allocated_bytes
            .cmp(&a.allocated_bytes)
            .then_with(|| a.folder_path.cmp(&b.folder_path))
    });

    OneDriveDiscoverySummary {
        now_unix_ms,
        min_file_bytes: options.min_file_bytes,
        min_age_days: options.min_age_days,
        include_pinned: options.include_pinned,
        sync_roots: sync_roots.to_vec(),
        folder_groups,
        total_candidate_files,
        total_candidate_bytes,
        default_selected_files,
        default_selected_bytes,
        pinned_files,
        pinned_bytes,
        skipped_below_min_bytes,
        skipped_cloud_placeholder,
        skipped_risky_extension,
        skipped_encrypted_or_system,
        skipped_reparse_surrogate,
        skipped_not_in_active_sync_root,
        skipped_hardlink_duplicate,
    }
}

/// Request payload for executing official OneDrive dehydration over explicit files.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneDriveDehydrateRequest {
    pub file_paths: Vec<PathBuf>,
    /// Expert option to allow unpinning files marked "Always keep on this device" (`default = false`).
    #[serde(default)]
    pub include_pinned: bool,
    /// Mandatory explicit second confirmation when `include_pinned == true`.
    #[serde(default)]
    pub confirm_unpin_onedrive_files: bool,
}

/// Per-file outcome status from OneDrive dehydration execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OneDriveFileOutcomeStatus {
    /// Physical on-disk footprint was immediately reduced to `0`.
    Dehydrated,
    /// `CF_PIN_STATE_UNPINNED` was written, but physical clusters remain on disk for background dehydration.
    PendingAsync,
    /// Skipped because the file is not a confirmed `IN_SYNC` cloud placeholder.
    SkippedNotInSync,
    /// Skipped because the file is pinned (`Always keep on this device`) and unpin confirmation was not given.
    SkippedPinnedProtected,
    /// Skipped due to risky extension or system metadata filename (`.pst`/`.db`/`.sqlite*`/`.vhdx`/`desktop.ini`...).
    SkippedRiskyExtension,
    /// Skipped because the file has encrypted or system attributes.
    SkippedEncryptedOrSystem,
    /// Skipped because `CfOpenFileWithOplock(CF_OPEN_FILE_FLAG_EXCLUSIVE)` reported the file is in use.
    SkippedInUse,
    /// Skipped because the file is already dehydrated (`0` physical bytes & cloud placeholder attributes).
    SkippedAlreadyDehydrated,
    /// Skipped because `PathGuard` (`ActionKind::Dehydrate`) or `CfGetSyncRootInfoByPath` blocked the path.
    SkippedGuardBlocked,
    /// Skipped because the target is a directory or unsupported reparse point.
    SkippedUnsupportedTarget,
    /// Unexpected API or I/O error on this file.
    Failed,
}

/// Detailed execution receipt for a single file processed by OneDrive dehydration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneDriveFileOutcome {
    pub path: String,
    pub status: OneDriveFileOutcomeStatus,
    pub physical_bytes_before: u64,
    pub physical_bytes_after: u64,
    /// Immediately reclaimed physical bytes (`physical_bytes_before - physical_bytes_after`).
    pub reclaimed_bytes: u64,
    /// Remaining physical bytes awaiting OneDrive background dehydration (`0` when fully dehydrated or skipped).
    pub pending_async_bytes: u64,
    pub was_pinned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Aggregate execution report returned by [`execute_onedrive_dehydrate_with`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneDriveDehydrateReport {
    pub requested_files: usize,
    pub dehydrated_files: usize,
    pub pending_async_files: usize,
    pub skipped_not_in_sync: usize,
    pub skipped_pinned_protected: usize,
    pub skipped_risky_extension: usize,
    pub skipped_encrypted_or_system: usize,
    pub skipped_in_use: usize,
    pub skipped_already_dehydrated: usize,
    pub skipped_guard_blocked: usize,
    pub skipped_unsupported: usize,
    pub failed_files: usize,
    pub cancelled: bool,
    /// Authoritative immediately reclaimed physical bytes (`target_physical_delta = -(reclaimed_bytes as i64)`).
    /// NEVER includes `pending_async_bytes`.
    pub reclaimed_bytes: u64,
    /// Physical bytes on files whose `UNPINNED` state was persisted but whose clusters await OneDrive
    /// background sync-engine dehydration.
    pub pending_async_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_notice: Option<String>,
    pub outcomes: Vec<OneDriveFileOutcome>,
}

/// Executes official OneDrive dehydration using the native Windows Cloud Filters runtime.
pub fn execute_onedrive_dehydrate(
    guard: &PathGuard,
    req: &OneDriveDehydrateRequest,
    audit: Option<&mut AuditLogStore>,
    cancel: Option<&CancelToken>,
    on_progress: &mut dyn FnMut(ActionProgress),
) -> Result<OneDriveDehydrateReport, ActionError> {
    let runtime = WindowsCloudFilterRuntime;
    execute_onedrive_dehydrate_with(guard, &runtime, req, audit, cancel, on_progress)
}

/// Testable entry point executing official OneDrive dehydration against an injected
/// [`CloudFilterRuntime`].
pub fn execute_onedrive_dehydrate_with<R: CloudFilterRuntime>(
    guard: &PathGuard,
    runtime: &R,
    req: &OneDriveDehydrateRequest,
    audit: Option<&mut AuditLogStore>,
    cancel: Option<&CancelToken>,
    on_progress: &mut dyn FnMut(ActionProgress),
) -> Result<OneDriveDehydrateReport, ActionError> {
    // Hard gate: unpinning "Always keep on this device" files requires explicit second confirmation.
    if req.include_pinned && !req.confirm_unpin_onedrive_files {
        return Err(ActionError::InvalidCommandParameter {
            template_id: "onedrive_dehydrate",
            parameter: "confirm_unpin_onedrive_files",
            reason: "unpinning pinned OneDrive files requires explicit confirm_unpin_onedrive_files=true confirmation".to_string(),
        });
    }
    let allow_unpin = req.include_pinned && req.confirm_unpin_onedrive_files;

    let total_files = req.file_paths.len();
    let mut report = OneDriveDehydrateReport {
        requested_files: total_files,
        dehydrated_files: 0,
        pending_async_files: 0,
        skipped_not_in_sync: 0,
        skipped_pinned_protected: 0,
        skipped_risky_extension: 0,
        skipped_encrypted_or_system: 0,
        skipped_in_use: 0,
        skipped_already_dehydrated: 0,
        skipped_guard_blocked: 0,
        skipped_unsupported: 0,
        failed_files: 0,
        cancelled: false,
        reclaimed_bytes: 0,
        pending_async_bytes: 0,
        user_notice: None,
        outcomes: Vec::with_capacity(total_files),
    };

    for (idx, file_path) in req.file_paths.iter().enumerate() {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            report.cancelled = true;
            break;
        }

        let display_path = file_path.display().to_string();
        let percent = if total_files > 0 {
            Some(((idx as u64).saturating_mul(100) / (total_files as u64)).min(99) as u8)
        } else {
            Some(100)
        };
        on_progress(ActionProgress {
            phase: "onedrive_dehydrate".to_string(),
            phase_label: "正在通过 OneDrive 官方接口释放本地副本".to_string(),
            files_done: idx as u64,
            files_total: Some(total_files as u64),
            bytes_done: report.reclaimed_bytes,
            bytes_total: None,
            percent,
            cancellable: true,
            current_item: Some(display_path.clone()),
        });

        let outcome = dehydrate_single_file(guard, runtime, file_path, allow_unpin);
        accumulate_outcome(&mut report, outcome);
    }

    if report.pending_async_bytes > 0 {
        report.user_notice = Some(ONEDRIVE_PENDING_ASYNC_NOTICE.to_string());
    }

    on_progress(ActionProgress {
        phase: if report.cancelled {
            "cancelled".to_string()
        } else {
            "completed".to_string()
        },
        phase_label: if report.cancelled {
            "已安全中止 OneDrive 脱水".to_string()
        } else {
            "OneDrive 官方脱水完成".to_string()
        },
        files_done: report.outcomes.len() as u64,
        files_total: Some(total_files as u64),
        bytes_done: report.reclaimed_bytes,
        bytes_total: Some(
            report
                .reclaimed_bytes
                .saturating_add(report.pending_async_bytes),
        ),
        percent: Some(100),
        cancellable: false,
        current_item: None,
    });

    if let Some(store) = audit {
        let target = req
            .file_paths
            .first()
            .map(|p| p.display().to_string())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "onedrive_dehydrate".to_string());
        let detail = format!(
            "requested={}, dehydrated={}, pending_async={}, skipped_not_in_sync={}, skipped_pinned={}, skipped_in_use={}, skipped_guard={}, reclaimed_bytes={}, pending_async_bytes={}, cancelled={}",
            report.requested_files,
            report.dehydrated_files,
            report.pending_async_files,
            report.skipped_not_in_sync,
            report.skipped_pinned_protected,
            report.skipped_in_use,
            report.skipped_guard_blocked,
            report.reclaimed_bytes,
            report.pending_async_bytes,
            report.cancelled
        );
        let entry = if report.failed_files > 0
            && report.dehydrated_files == 0
            && report.pending_async_files == 0
        {
            NewAuditLog::failure(AuditActionType::OneDriveDehydrate, target, detail)
        } else {
            NewAuditLog::success(
                AuditActionType::OneDriveDehydrate,
                target,
                detail,
                report.reclaimed_bytes,
            )
        };
        let _ = store.append(&entry);
    }

    Ok(report)
}

fn dehydrate_single_file<R: CloudFilterRuntime>(
    guard: &PathGuard,
    runtime: &R,
    path: &Path,
    allow_unpin: bool,
) -> OneDriveFileOutcome {
    let display = path.display().to_string();

    // Gate 0: PathGuard ActionKind::Dehydrate (lexical + real ancestor path + CfGetSyncRootInfoByPath).
    if let Err(err) =
        guard.ensure_dehydrate_allowed_on_disk_with(path, |p| runtime.get_sync_root_info(p).is_ok())
    {
        let status = match err {
            ActionError::PathNotFound { .. } => OneDriveFileOutcomeStatus::Failed,
            _ => OneDriveFileOutcomeStatus::SkippedGuardBlocked,
        };
        return OneDriveFileOutcome {
            path: display,
            status,
            physical_bytes_before: 0,
            physical_bytes_after: 0,
            reclaimed_bytes: 0,
            pending_async_bytes: 0,
            was_pinned: false,
            note: Some(err.to_string()),
        };
    }

    // Gate 1: Risky extension & system metadata filename check.
    if let Some(reason) = is_onedrive_excluded_filename_or_ext(path) {
        return OneDriveFileOutcome {
            path: display,
            status: OneDriveFileOutcomeStatus::SkippedRiskyExtension,
            physical_bytes_before: 0,
            physical_bytes_after: 0,
            reclaimed_bytes: 0,
            pending_async_bytes: 0,
            was_pinned: false,
            note: Some(reason.to_string()),
        };
    }

    // Gate 2: Inspect attributes + reparse tag + CfGetPlaceholderStateFromAttributeTag + before size.
    let attr_snap = match runtime.inspect_file(path) {
        Ok(snap) => snap,
        Err(err) => {
            let status = match err {
                CfRuntimeError::InUse(_) => OneDriveFileOutcomeStatus::SkippedInUse,
                CfRuntimeError::NotSyncRoot(_) => OneDriveFileOutcomeStatus::SkippedGuardBlocked,
                _ => OneDriveFileOutcomeStatus::Failed,
            };
            return OneDriveFileOutcome {
                path: display,
                status,
                physical_bytes_before: 0,
                physical_bytes_after: 0,
                reclaimed_bytes: 0,
                pending_async_bytes: 0,
                was_pinned: false,
                note: Some(err.to_string()),
            };
        }
    };

    let before = attr_snap.physical_bytes;
    let attr_pinned = is_onedrive_pinned_attribute(attr_snap.file_attributes);

    if attr_snap.is_dir || (attr_snap.file_attributes & ONEDRIVE_WIN_ATTR_DIRECTORY) != 0 {
        return OneDriveFileOutcome {
            path: display,
            status: OneDriveFileOutcomeStatus::SkippedUnsupportedTarget,
            physical_bytes_before: before,
            physical_bytes_after: before,
            reclaimed_bytes: 0,
            pending_async_bytes: 0,
            was_pinned: attr_pinned,
            note: Some("directories cannot be dehydrated individually".to_string()),
        };
    }
    if (attr_snap.file_attributes & ONEDRIVE_WIN_ATTR_REPARSE_POINT) != 0
        && (attr_snap.reparse_tag & REPARSE_TAG_NAME_SURROGATE_BIT) != 0
    {
        return OneDriveFileOutcome {
            path: display,
            status: OneDriveFileOutcomeStatus::SkippedGuardBlocked,
            physical_bytes_before: before,
            physical_bytes_after: before,
            reclaimed_bytes: 0,
            pending_async_bytes: 0,
            was_pinned: attr_pinned,
            note: Some("refused name-surrogate reparse point".to_string()),
        };
    }
    if let Some(reason) = is_onedrive_excluded_attributes(attr_snap.file_attributes) {
        return OneDriveFileOutcome {
            path: display,
            status: OneDriveFileOutcomeStatus::SkippedEncryptedOrSystem,
            physical_bytes_before: before,
            physical_bytes_after: before,
            reclaimed_bytes: 0,
            pending_async_bytes: 0,
            was_pinned: attr_pinned,
            note: Some(reason.to_string()),
        };
    }
    if before == 0 && is_onedrive_already_dehydrated_attributes(attr_snap.file_attributes) {
        return OneDriveFileOutcome {
            path: display,
            status: OneDriveFileOutcomeStatus::SkippedAlreadyDehydrated,
            physical_bytes_before: 0,
            physical_bytes_after: 0,
            reclaimed_bytes: 0,
            pending_async_bytes: 0,
            was_pinned: attr_pinned,
            note: Some("already online-only placeholder".to_string()),
        };
    }

    // Hard IN_SYNC gate #1: CfGetPlaceholderStateFromAttributeTag MUST report PLACEHOLDER + IN_SYNC.
    if !attr_snap.placeholder_state.is_in_sync_placeholder() {
        return OneDriveFileOutcome {
            path: display,
            status: OneDriveFileOutcomeStatus::SkippedNotInSync,
            physical_bytes_before: before,
            physical_bytes_after: before,
            reclaimed_bytes: 0,
            pending_async_bytes: 0,
            was_pinned: attr_pinned,
            note: Some(format!(
                "attribute placeholder state is not confirmed IN_SYNC (placeholder={}, in_sync={}, raw=0x{:08X})",
                attr_snap.placeholder_state.is_placeholder,
                attr_snap.placeholder_state.is_in_sync,
                attr_snap.placeholder_state.raw_bits
            )),
        };
    }

    // Pinned protection gate #1 (attribute-level).
    if attr_pinned && !allow_unpin {
        return OneDriveFileOutcome {
            path: display,
            status: OneDriveFileOutcomeStatus::SkippedPinnedProtected,
            physical_bytes_before: before,
            physical_bytes_after: before,
            reclaimed_bytes: 0,
            pending_async_bytes: 0,
            was_pinned: true,
            note: Some(
                "file is pinned (Always keep on this device); requires include_pinned + confirm_unpin_onedrive_files"
                    .to_string(),
            ),
        };
    }

    // Gate 3: Exclusive oplock acquisition (CfOpenFileWithOplock(..., CF_OPEN_FILE_FLAG_EXCLUSIVE)).
    let handle = match runtime.open_exclusive_oplock(path) {
        Ok(h) => h,
        Err(CfRuntimeError::InUse(msg)) => {
            return OneDriveFileOutcome {
                path: display,
                status: OneDriveFileOutcomeStatus::SkippedInUse,
                physical_bytes_before: before,
                physical_bytes_after: before,
                reclaimed_bytes: 0,
                pending_async_bytes: 0,
                was_pinned: attr_pinned,
                note: Some(msg),
            };
        }
        Err(err) => {
            return OneDriveFileOutcome {
                path: display,
                status: OneDriveFileOutcomeStatus::Failed,
                physical_bytes_before: before,
                physical_bytes_after: before,
                reclaimed_bytes: 0,
                pending_async_bytes: 0,
                was_pinned: attr_pinned,
                note: Some(err.to_string()),
            };
        }
    };

    // Gate 4: Handle-based CfGetPlaceholderInfo(CF_PLACEHOLDER_INFO_BASIC) double check.
    let basic = match runtime.get_placeholder_basic_info(&handle) {
        Ok(info) => info,
        Err(err) => {
            drop(handle);
            let status = match err {
                CfRuntimeError::NotSyncRoot(_) => OneDriveFileOutcomeStatus::SkippedNotInSync,
                CfRuntimeError::InUse(_) => OneDriveFileOutcomeStatus::SkippedInUse,
                _ => OneDriveFileOutcomeStatus::Failed,
            };
            return OneDriveFileOutcome {
                path: display,
                status,
                physical_bytes_before: before,
                physical_bytes_after: before,
                reclaimed_bytes: 0,
                pending_async_bytes: 0,
                was_pinned: attr_pinned,
                note: Some(err.to_string()),
            };
        }
    };

    let was_pinned = attr_pinned || basic.pin_state == CfPinState::Pinned;
    if !basic.in_sync {
        drop(handle);
        return OneDriveFileOutcome {
            path: display,
            status: OneDriveFileOutcomeStatus::SkippedNotInSync,
            physical_bytes_before: before,
            physical_bytes_after: before,
            reclaimed_bytes: 0,
            pending_async_bytes: 0,
            was_pinned,
            note: Some(
                "handle-based CfGetPlaceholderInfo reported CF_IN_SYNC_STATE_NOT_IN_SYNC"
                    .to_string(),
            ),
        };
    }

    if was_pinned && !allow_unpin {
        drop(handle);
        return OneDriveFileOutcome {
            path: display,
            status: OneDriveFileOutcomeStatus::SkippedPinnedProtected,
            physical_bytes_before: before,
            physical_bytes_after: before,
            reclaimed_bytes: 0,
            pending_async_bytes: 0,
            was_pinned: true,
            note: Some(
                "handle-based CfGetPlaceholderInfo reported CF_PIN_STATE_PINNED; unpin confirmation required"
                    .to_string(),
            ),
        };
    }

    // Step A: Mark UNPINNED on the exclusively held oplock handle.
    if let Err(err) = runtime.set_pin_state_unpinned(&handle) {
        drop(handle);
        let status = match err {
            CfRuntimeError::InUse(_) => OneDriveFileOutcomeStatus::SkippedInUse,
            _ => OneDriveFileOutcomeStatus::Failed,
        };
        return OneDriveFileOutcome {
            path: display,
            status,
            physical_bytes_before: before,
            physical_bytes_after: before,
            reclaimed_bytes: 0,
            pending_async_bytes: 0,
            was_pinned,
            note: Some(err.to_string()),
        };
    }

    // Step B: Request synchronous dehydration on the same oplock handle.
    let dehydrate_note = match runtime.dehydrate_placeholder(&handle) {
        Ok(()) => None,
        Err(CfRuntimeError::DehydrationDisallowed(msg)) => Some(format!(
            "UNPINNED written; sync provider deferred immediate dehydration to background: {msg}"
        )),
        Err(CfRuntimeError::InUse(msg)) => Some(format!(
            "UNPINNED written; immediate dehydration deferred while handle contested: {msg}"
        )),
        Err(err) => {
            // UNPINNED was already persisted on the file; drop handle and honestly measure disk size.
            drop(handle);
            let after = runtime.measure_physical_size(path).unwrap_or(before);
            let reclaimed = before.saturating_sub(after);
            let pending = after;
            return OneDriveFileOutcome {
                path: display,
                status: if pending > 0 {
                    OneDriveFileOutcomeStatus::PendingAsync
                } else {
                    OneDriveFileOutcomeStatus::Dehydrated
                },
                physical_bytes_before: before,
                physical_bytes_after: after,
                reclaimed_bytes: reclaimed,
                pending_async_bytes: pending,
                was_pinned,
                note: Some(format!(
                    "UNPINNED written; CfDehydratePlaceholder returned error: {err}"
                )),
            };
        }
    };

    // Release oplock handle before measuring post-dehydration physical on-disk footprint.
    drop(handle);

    // Conservative fallback: if measuring fails after dehydration, do NOT invent reclaimed bytes.
    let after = runtime.measure_physical_size(path).unwrap_or(before);
    let reclaimed = before.saturating_sub(after);
    let pending_async = after;

    if pending_async == 0 {
        OneDriveFileOutcome {
            path: display,
            status: OneDriveFileOutcomeStatus::Dehydrated,
            physical_bytes_before: before,
            physical_bytes_after: 0,
            reclaimed_bytes: reclaimed,
            pending_async_bytes: 0,
            was_pinned,
            note: dehydrate_note,
        }
    } else {
        OneDriveFileOutcome {
            path: display,
            status: OneDriveFileOutcomeStatus::PendingAsync,
            physical_bytes_before: before,
            physical_bytes_after: after,
            reclaimed_bytes: reclaimed,
            pending_async_bytes: pending_async,
            was_pinned,
            note: Some(dehydrate_note.unwrap_or_else(|| ONEDRIVE_PENDING_ASYNC_NOTICE.to_string())),
        }
    }
}

fn accumulate_outcome(report: &mut OneDriveDehydrateReport, outcome: OneDriveFileOutcome) {
    match outcome.status {
        OneDriveFileOutcomeStatus::Dehydrated => {
            report.dehydrated_files = report.dehydrated_files.saturating_add(1);
        }
        OneDriveFileOutcomeStatus::PendingAsync => {
            report.pending_async_files = report.pending_async_files.saturating_add(1);
        }
        OneDriveFileOutcomeStatus::SkippedNotInSync => {
            report.skipped_not_in_sync = report.skipped_not_in_sync.saturating_add(1);
        }
        OneDriveFileOutcomeStatus::SkippedPinnedProtected => {
            report.skipped_pinned_protected = report.skipped_pinned_protected.saturating_add(1);
        }
        OneDriveFileOutcomeStatus::SkippedRiskyExtension => {
            report.skipped_risky_extension = report.skipped_risky_extension.saturating_add(1);
        }
        OneDriveFileOutcomeStatus::SkippedEncryptedOrSystem => {
            report.skipped_encrypted_or_system =
                report.skipped_encrypted_or_system.saturating_add(1);
        }
        OneDriveFileOutcomeStatus::SkippedInUse => {
            report.skipped_in_use = report.skipped_in_use.saturating_add(1);
        }
        OneDriveFileOutcomeStatus::SkippedAlreadyDehydrated => {
            report.skipped_already_dehydrated = report.skipped_already_dehydrated.saturating_add(1);
        }
        OneDriveFileOutcomeStatus::SkippedGuardBlocked => {
            report.skipped_guard_blocked = report.skipped_guard_blocked.saturating_add(1);
        }
        OneDriveFileOutcomeStatus::SkippedUnsupportedTarget => {
            report.skipped_unsupported = report.skipped_unsupported.saturating_add(1);
        }
        OneDriveFileOutcomeStatus::Failed => {
            report.failed_files = report.failed_files.saturating_add(1);
        }
    }
    report.reclaimed_bytes = report
        .reclaimed_bytes
        .saturating_add(outcome.reclaimed_bytes);
    report.pending_async_bytes = report
        .pending_async_bytes
        .saturating_add(outcome.pending_async_bytes);
    report.outcomes.push(outcome);
}

/// Discovers OneDrive sync roots from the current interactive user's HKCU registry and environment
/// variables, verifying each root against `CfGetSyncRootInfoByPath`.
pub fn discover_onedrive_sync_roots() -> Vec<OneDriveSyncRootInfo> {
    let runtime = WindowsCloudFilterRuntime;
    let reg_roots = read_hkcu_onedrive_account_folders();
    let mut env_roots = Vec::new();
    for key in ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"] {
        if let Ok(val) = std::env::var(key) {
            if !val.trim().is_empty() {
                env_roots.push((key, val));
            }
        }
    }
    discover_onedrive_sync_roots_with(&env_roots, &reg_roots, &runtime)
}

/// Testable OneDrive sync-root discovery accepting explicit environment/registry inputs and an
/// injected [`CloudFilterRuntime`].
pub fn discover_onedrive_sync_roots_with<R: CloudFilterRuntime>(
    env_roots: &[(&str, String)],
    registry_roots: &[(String, OneDriveAccountKind, String)],
    runtime: &R,
) -> Vec<OneDriveSyncRootInfo> {
    let mut seen: HashMap<String, OneDriveSyncRootInfo> = HashMap::new();

    for (raw_path, account_kind, label) in registry_roots {
        insert_sync_root_candidate(
            &mut seen,
            raw_path,
            *account_kind,
            label,
            "registry_hkcu",
            runtime,
        );
    }

    for (env_key, raw_path) in env_roots {
        let kind = if env_key.eq_ignore_ascii_case("OneDriveCommercial") {
            OneDriveAccountKind::Business
        } else if env_key.eq_ignore_ascii_case("OneDriveConsumer") {
            OneDriveAccountKind::Personal
        } else {
            infer_account_kind_from_path(raw_path)
        };
        let label = folder_display_label(raw_path, kind);
        insert_sync_root_candidate(&mut seen, raw_path, kind, &label, "env_var", runtime);
    }

    let mut out: Vec<OneDriveSyncRootInfo> = seen.into_values().collect();
    out.sort_by(|a, b| {
        b.is_active_cloud_sync_root
            .cmp(&a.is_active_cloud_sync_root)
            .then_with(|| a.canonical_path.cmp(&b.canonical_path))
    });
    out
}

fn insert_sync_root_candidate<R: CloudFilterRuntime>(
    seen: &mut HashMap<String, OneDriveSyncRootInfo>,
    raw_path: &str,
    account_kind: OneDriveAccountKind,
    label: &str,
    source: &str,
    runtime: &R,
) {
    let trimmed = raw_path.trim().trim_end_matches(['\\', '/']);
    if trimmed.is_empty() {
        return;
    }
    let Ok(canonical) = canonicalize_action_path(trimmed) else {
        return;
    };
    if seen.contains_key(&canonical) {
        return;
    }
    let probe = runtime.get_sync_root_info(Path::new(trimmed)).ok();
    seen.insert(
        canonical.clone(),
        OneDriveSyncRootInfo {
            path: trimmed.to_string(),
            canonical_path: canonical,
            account_kind,
            label: label.to_string(),
            source: source.to_string(),
            is_active_cloud_sync_root: probe.is_some(),
            sync_root_file_id: probe.as_ref().map(|p| p.sync_root_file_id),
            provider_name: probe.and_then(|p| p.provider_name),
        },
    );
}

fn infer_account_kind_from_path(path: &str) -> OneDriveAccountKind {
    let leaf = Path::new(path)
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if leaf.starts_with("onedrive - ") {
        OneDriveAccountKind::Business
    } else if leaf == "onedrive" {
        OneDriveAccountKind::Personal
    } else {
        OneDriveAccountKind::Unknown
    }
}

fn folder_display_label(path: &str, kind: OneDriveAccountKind) -> String {
    if let Some(leaf) = Path::new(path).file_name() {
        let s = leaf.to_string_lossy().trim().to_string();
        if !s.is_empty() {
            return s;
        }
    }
    match kind {
        OneDriveAccountKind::Personal => "OneDrive (Personal)".to_string(),
        OneDriveAccountKind::Business => "OneDrive (Business)".to_string(),
        OneDriveAccountKind::Unknown => "OneDrive".to_string(),
    }
}

/// Checks via Win32 `CfGetSyncRootInfoByPath` whether `path` currently resides inside an active
/// Windows Cloud Filter sync root.
///
/// Reused by `PathGuard::ensure_dehydrate_allowed_on_disk` and Known Folder KFM mutual exclusion.
pub fn is_path_in_active_cloud_sync_root(path: &Path) -> bool {
    WindowsCloudFilterRuntime.get_sync_root_info(path).is_ok()
}

/// Reads configured OneDrive `UserFolder` entries from `HKCU\Software\Microsoft\OneDrive\Accounts\*`.
///
/// Never reads email addresses or personal credentials; returns `(UserFolder, AccountKind, label)`.
pub fn read_hkcu_onedrive_account_folders() -> Vec<(String, OneDriveAccountKind, String)> {
    #[cfg(windows)]
    {
        win_cf::read_hkcu_onedrive_accounts()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Production Windows Cloud Filters runtime backed by `cldapi.dll` and `kernel32.dll`.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsCloudFilterRuntime;

#[cfg(windows)]
pub struct OwnedCfHandle(windows::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for OwnedCfHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` was returned by `CfOpenFileWithOplock` and is owned exclusively here.
            unsafe {
                windows::Win32::Storage::CloudFilters::CfCloseHandle(self.0);
            }
        }
    }
}

#[cfg(not(windows))]
pub struct OwnedCfHandle;

#[cfg(windows)]
impl CloudFilterRuntime for WindowsCloudFilterRuntime {
    type Handle = OwnedCfHandle;

    fn get_sync_root_info(&self, path: &Path) -> Result<CfSyncRootProbe, CfRuntimeError> {
        win_cf::get_sync_root_info(path)
    }

    fn inspect_file(&self, path: &Path) -> Result<CfFileAttrSnapshot, CfRuntimeError> {
        win_cf::inspect_file(path)
    }

    fn open_exclusive_oplock(&self, path: &Path) -> Result<Self::Handle, CfRuntimeError> {
        win_cf::open_exclusive_oplock(path)
    }

    fn get_placeholder_basic_info(
        &self,
        handle: &Self::Handle,
    ) -> Result<CfPlaceholderBasicSnapshot, CfRuntimeError> {
        win_cf::get_placeholder_basic_info(handle.0)
    }

    fn set_pin_state_unpinned(&self, handle: &Self::Handle) -> Result<(), CfRuntimeError> {
        win_cf::set_pin_state_unpinned(handle.0)
    }

    fn dehydrate_placeholder(&self, handle: &Self::Handle) -> Result<(), CfRuntimeError> {
        win_cf::dehydrate_placeholder(handle.0)
    }

    fn measure_physical_size(&self, path: &Path) -> Result<u64, CfRuntimeError> {
        win_cf::measure_physical_size(path)
    }
}

#[cfg(not(windows))]
impl CloudFilterRuntime for WindowsCloudFilterRuntime {
    type Handle = OwnedCfHandle;

    fn get_sync_root_info(&self, _path: &Path) -> Result<CfSyncRootProbe, CfRuntimeError> {
        Err(CfRuntimeError::NotSyncRoot(
            "Windows Cloud Filters API is only available on Windows".to_string(),
        ))
    }

    fn inspect_file(&self, _path: &Path) -> Result<CfFileAttrSnapshot, CfRuntimeError> {
        Err(CfRuntimeError::ApiError {
            operation: "inspect_file",
            code: 0,
            message: "Windows Cloud Filters API is only available on Windows".to_string(),
        })
    }

    fn open_exclusive_oplock(&self, _path: &Path) -> Result<Self::Handle, CfRuntimeError> {
        Err(CfRuntimeError::ApiError {
            operation: "CfOpenFileWithOplock",
            code: 0,
            message: "Windows Cloud Filters API is only available on Windows".to_string(),
        })
    }

    fn get_placeholder_basic_info(
        &self,
        _handle: &Self::Handle,
    ) -> Result<CfPlaceholderBasicSnapshot, CfRuntimeError> {
        Err(CfRuntimeError::ApiError {
            operation: "CfGetPlaceholderInfo",
            code: 0,
            message: "Windows Cloud Filters API is only available on Windows".to_string(),
        })
    }

    fn set_pin_state_unpinned(&self, _handle: &Self::Handle) -> Result<(), CfRuntimeError> {
        Err(CfRuntimeError::ApiError {
            operation: "CfSetPinState",
            code: 0,
            message: "Windows Cloud Filters API is only available on Windows".to_string(),
        })
    }

    fn dehydrate_placeholder(&self, _handle: &Self::Handle) -> Result<(), CfRuntimeError> {
        Err(CfRuntimeError::ApiError {
            operation: "CfDehydratePlaceholder",
            code: 0,
            message: "Windows Cloud Filters API is only available on Windows".to_string(),
        })
    }

    fn measure_physical_size(&self, _path: &Path) -> Result<u64, CfRuntimeError> {
        Err(CfRuntimeError::ApiError {
            operation: "GetCompressedFileSizeW",
            code: 0,
            message: "Windows Cloud Filters API is only available on Windows".to_string(),
        })
    }
}

#[cfg(windows)]
mod win_cf {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        GetLastError, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER,
        ERROR_INVALID_HANDLE, ERROR_LOCK_VIOLATION, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS,
        ERROR_PATH_NOT_FOUND, ERROR_SHARING_VIOLATION, ERROR_SUCCESS, HANDLE, NO_ERROR,
    };
    use windows::Win32::Storage::CloudFilters::{
        CfDehydratePlaceholder, CfGetPlaceholderInfo, CfGetPlaceholderStateFromAttributeTag,
        CfGetSyncRootInfoByPath, CfOpenFileWithOplock, CfSetPinState, CF_DEHYDRATE_FLAG_NONE,
        CF_IN_SYNC_STATE_IN_SYNC, CF_OPEN_FILE_FLAG_EXCLUSIVE, CF_PIN_STATE_EXCLUDED,
        CF_PIN_STATE_INHERIT, CF_PIN_STATE_PINNED, CF_PIN_STATE_UNPINNED, CF_PIN_STATE_UNSPECIFIED,
        CF_PLACEHOLDER_BASIC_INFO, CF_PLACEHOLDER_INFO_BASIC, CF_PLACEHOLDER_STATE,
        CF_PLACEHOLDER_STATE_INVALID, CF_PLACEHOLDER_STATE_IN_SYNC, CF_PLACEHOLDER_STATE_PARTIAL,
        CF_PLACEHOLDER_STATE_PARTIALLY_ON_DISK, CF_PLACEHOLDER_STATE_PLACEHOLDER,
        CF_PLACEHOLDER_STATE_SYNC_ROOT, CF_SET_PIN_FLAG_NONE, CF_SYNC_ROOT_BASIC_INFO,
        CF_SYNC_ROOT_INFO_BASIC, CF_SYNC_ROOT_INFO_PROVIDER, CF_SYNC_ROOT_PROVIDER_INFO,
    };
    use windows::Win32::Storage::FileSystem::{
        FindClose, FindFirstFileW, GetCompressedFileSizeW, INVALID_FILE_SIZE, WIN32_FIND_DATAW,
    };
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
    };

    use super::{
        folder_display_label, CfFileAttrSnapshot, CfPinState, CfPlaceholderBasicSnapshot,
        CfPlaceholderStateFlags, CfRuntimeError, CfSyncRootProbe, OneDriveAccountKind,
        OwnedCfHandle, ONEDRIVE_WIN_ATTR_DIRECTORY, ONEDRIVE_WIN_ATTR_REPARSE_POINT,
    };

    const ERROR_OPLOCK_NOT_GRANTED_U32: u32 = 300;
    const ERROR_CLOUD_FILE_NOT_SUPPORTED_U32: u32 = 375;
    const ERROR_CLOUD_FILE_IN_USE_U32: u32 = 380;
    const ERROR_CLOUD_FILE_DEHYDRATION_DISALLOWED_U32: u32 = 408;
    const ERROR_CANNOT_BREAK_OPLOCK_U32: u32 = 802;
    const MAX_PLACEHOLDER_INFO_BYTES: usize = 64 * 1024;
    const ONEDRIVE_ACCOUNTS_SUBKEY: &str = r"Software\Microsoft\OneDrive\Accounts";

    struct OwnedHkey(HKEY);

    impl Drop for OwnedHkey {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: `self.0` was opened via `RegOpenKeyExW` and is exclusively owned here.
                let _ = unsafe { RegCloseKey(self.0) };
            }
        }
    }

    struct OwnedFindHandle(HANDLE);

    impl Drop for OwnedFindHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: `self.0` was returned by `FindFirstFileW` and is exclusively owned here.
                let _ = unsafe { FindClose(self.0) };
            }
        }
    }

    fn path_to_wide_null(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn str_to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn extract_win32_code(hr_u32: u32) -> Option<u32> {
        if (hr_u32 & 0xFFFF_0000) == 0x8007_0000 {
            Some(hr_u32 & 0x0000_FFFF)
        } else {
            None
        }
    }

    fn map_hresult_error(operation: &'static str, err: windows::core::Error) -> CfRuntimeError {
        let code = err.code().0 as u32;
        let msg = err.to_string();
        if let Some(win32) = extract_win32_code(code) {
            if win32 == ERROR_FILE_NOT_FOUND.0 || win32 == ERROR_PATH_NOT_FOUND.0 {
                return CfRuntimeError::NotFound(msg);
            }
            if win32 == ERROR_ACCESS_DENIED.0 {
                return CfRuntimeError::PermissionDenied(msg);
            }
            if win32 == ERROR_SHARING_VIOLATION.0
                || win32 == ERROR_LOCK_VIOLATION.0
                || win32 == ERROR_OPLOCK_NOT_GRANTED_U32
                || win32 == ERROR_CLOUD_FILE_IN_USE_U32
                || win32 == ERROR_CANNOT_BREAK_OPLOCK_U32
            {
                return CfRuntimeError::InUse(msg);
            }
            if win32 == ERROR_CLOUD_FILE_DEHYDRATION_DISALLOWED_U32
                || win32 == ERROR_CLOUD_FILE_NOT_SUPPORTED_U32
            {
                return CfRuntimeError::DehydrationDisallowed(msg);
            }
        }
        CfRuntimeError::ApiError {
            operation,
            code,
            message: msg,
        }
    }

    pub(super) fn decode_placeholder_state(state: CF_PLACEHOLDER_STATE) -> CfPlaceholderStateFlags {
        if state == CF_PLACEHOLDER_STATE_INVALID {
            return CfPlaceholderStateFlags {
                is_placeholder: false,
                is_in_sync: false,
                is_sync_root: false,
                is_partial: false,
                is_partially_on_disk: false,
                raw_bits: state.0,
            };
        }
        CfPlaceholderStateFlags {
            is_placeholder: (state.0 & CF_PLACEHOLDER_STATE_PLACEHOLDER.0) != 0,
            is_in_sync: (state.0 & CF_PLACEHOLDER_STATE_IN_SYNC.0) != 0,
            is_sync_root: (state.0 & CF_PLACEHOLDER_STATE_SYNC_ROOT.0) != 0,
            is_partial: (state.0 & CF_PLACEHOLDER_STATE_PARTIAL.0) != 0,
            is_partially_on_disk: (state.0 & CF_PLACEHOLDER_STATE_PARTIALLY_ON_DISK.0) != 0,
            raw_bits: state.0,
        }
    }

    pub(super) fn get_sync_root_info(path: &Path) -> Result<CfSyncRootProbe, CfRuntimeError> {
        let wide = path_to_wide_null(path);
        let mut basic = CF_SYNC_ROOT_BASIC_INFO::default();
        let mut returned = 0u32;

        // SAFETY: `wide` is NUL-terminated UTF-16 and `basic` is valid writable storage of exact size.
        let basic_res = unsafe {
            CfGetSyncRootInfoByPath(
                PCWSTR(wide.as_ptr()),
                CF_SYNC_ROOT_INFO_BASIC,
                (&mut basic as *mut CF_SYNC_ROOT_BASIC_INFO).cast::<c_void>(),
                size_of::<CF_SYNC_ROOT_BASIC_INFO>() as u32,
                Some(&mut returned),
            )
        };
        if let Err(err) = basic_res {
            return Err(CfRuntimeError::NotSyncRoot(err.to_string()));
        }

        let mut provider = CF_SYNC_ROOT_PROVIDER_INFO::default();
        let mut provider_returned = 0u32;
        // SAFETY: Optional provider metadata lookup with fixed-size writable struct.
        let provider_name = unsafe {
            CfGetSyncRootInfoByPath(
                PCWSTR(wide.as_ptr()),
                CF_SYNC_ROOT_INFO_PROVIDER,
                (&mut provider as *mut CF_SYNC_ROOT_PROVIDER_INFO).cast::<c_void>(),
                size_of::<CF_SYNC_ROOT_PROVIDER_INFO>() as u32,
                Some(&mut provider_returned),
            )
        }
        .ok()
        .and_then(|()| {
            let nul_pos = provider
                .ProviderName
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(provider.ProviderName.len());
            let s = String::from_utf16_lossy(&provider.ProviderName[..nul_pos])
                .trim()
                .to_string();
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        });

        Ok(CfSyncRootProbe {
            sync_root_file_id: basic.SyncRootFileId,
            provider_name,
        })
    }

    pub(super) fn inspect_file(path: &Path) -> Result<CfFileAttrSnapshot, CfRuntimeError> {
        let wide = path_to_wide_null(path);
        let mut find_data = WIN32_FIND_DATAW::default();

        // SAFETY: `FindFirstFileW` inspects the directory entry without following reparse points
        // or hydrating cloud placeholders, returning both `dwFileAttributes` and `dwReserved0` (reparse tag).
        let handle = unsafe { FindFirstFileW(PCWSTR(wide.as_ptr()), &mut find_data) }
            .map_err(|err| map_hresult_error("FindFirstFileW", err))?;
        let _guard = OwnedFindHandle(handle);

        let attrs = find_data.dwFileAttributes;
        let reparse_tag = if (attrs & ONEDRIVE_WIN_ATTR_REPARSE_POINT) != 0 {
            find_data.dwReserved0
        } else {
            0
        };
        let is_dir = (attrs & ONEDRIVE_WIN_ATTR_DIRECTORY) != 0;

        // SAFETY: Pure attribute+reparse-tag decoding in `cldapi.dll`.
        let raw_state = unsafe { CfGetPlaceholderStateFromAttributeTag(attrs, reparse_tag) };
        let placeholder_state = decode_placeholder_state(raw_state);

        let physical_bytes = if is_dir {
            0
        } else {
            measure_physical_size(path)?
        };

        Ok(CfFileAttrSnapshot {
            file_attributes: attrs,
            reparse_tag,
            placeholder_state,
            physical_bytes,
            is_dir,
        })
    }

    pub(super) fn open_exclusive_oplock(path: &Path) -> Result<OwnedCfHandle, CfRuntimeError> {
        let wide = path_to_wide_null(path);
        // SAFETY: `wide` is NUL-terminated UTF-16; returned handle is owned by `OwnedCfHandle` (`CfCloseHandle`).
        let handle =
            unsafe { CfOpenFileWithOplock(PCWSTR(wide.as_ptr()), CF_OPEN_FILE_FLAG_EXCLUSIVE) }
                .map_err(|err| map_hresult_error("CfOpenFileWithOplock", err))?;
        Ok(OwnedCfHandle(handle))
    }

    pub(super) fn get_placeholder_basic_info(
        handle: HANDLE,
    ) -> Result<CfPlaceholderBasicSnapshot, CfRuntimeError> {
        let mut word_len = 512usize; // 4096 bytes, 8-byte aligned
        loop {
            let mut buf = vec![0u64; word_len];
            let byte_cap = (buf.len() * size_of::<u64>()) as u32;
            let mut returned = 0u32;

            // SAFETY: `buf` is 8-byte aligned writable storage of `byte_cap` bytes and `handle` is valid.
            let res = unsafe {
                CfGetPlaceholderInfo(
                    handle,
                    CF_PLACEHOLDER_INFO_BASIC,
                    buf.as_mut_ptr().cast::<c_void>(),
                    byte_cap,
                    Some(&mut returned),
                )
            };

            match res {
                Ok(()) => {
                    if (returned as usize) < size_of::<CF_PLACEHOLDER_BASIC_INFO>() {
                        return Err(CfRuntimeError::ApiError {
                            operation: "CfGetPlaceholderInfo",
                            code: 0,
                            message: format!(
                                "returned buffer too short ({returned} bytes < {})",
                                size_of::<CF_PLACEHOLDER_BASIC_INFO>()
                            ),
                        });
                    }
                    // SAFETY: Buffer length was verified >= `size_of::<CF_PLACEHOLDER_BASIC_INFO>()`.
                    let info = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().cast::<CF_PLACEHOLDER_BASIC_INFO>())
                    };
                    let pin_state = match info.PinState {
                        CF_PIN_STATE_UNSPECIFIED => CfPinState::Unspecified,
                        CF_PIN_STATE_PINNED => CfPinState::Pinned,
                        CF_PIN_STATE_UNPINNED => CfPinState::Unpinned,
                        CF_PIN_STATE_EXCLUDED => CfPinState::Excluded,
                        CF_PIN_STATE_INHERIT => CfPinState::Inherit,
                        other => CfPinState::Unknown(other.0),
                    };
                    return Ok(CfPlaceholderBasicSnapshot {
                        pin_state,
                        in_sync: info.InSyncState == CF_IN_SYNC_STATE_IN_SYNC,
                        file_id: info.FileId,
                        sync_root_file_id: info.SyncRootFileId,
                    });
                }
                Err(err) => {
                    let hr = err.code().0 as u32;
                    let needs_more = extract_win32_code(hr).is_some_and(|w| {
                        w == ERROR_MORE_DATA.0 || w == ERROR_INSUFFICIENT_BUFFER.0
                    });
                    if needs_more && (word_len * size_of::<u64>()) < MAX_PLACEHOLDER_INFO_BYTES {
                        word_len =
                            (word_len * 2).min(MAX_PLACEHOLDER_INFO_BYTES / size_of::<u64>());
                        continue;
                    }
                    return Err(map_hresult_error("CfGetPlaceholderInfo", err));
                }
            }
        }
    }

    pub(super) fn set_pin_state_unpinned(handle: HANDLE) -> Result<(), CfRuntimeError> {
        // SAFETY: `handle` is an open Cloud Filter handle owned by caller.
        unsafe { CfSetPinState(handle, CF_PIN_STATE_UNPINNED, CF_SET_PIN_FLAG_NONE, None) }
            .map_err(|err| map_hresult_error("CfSetPinState", err))
    }

    pub(super) fn dehydrate_placeholder(handle: HANDLE) -> Result<(), CfRuntimeError> {
        // SAFETY: `handle` holds an exclusive oplock; `length = -1` dehydrates the entire file.
        unsafe { CfDehydratePlaceholder(handle, 0, -1, CF_DEHYDRATE_FLAG_NONE, None) }
            .map_err(|err| map_hresult_error("CfDehydratePlaceholder", err))
    }

    pub(super) fn measure_physical_size(path: &Path) -> Result<u64, CfRuntimeError> {
        let wide = path_to_wide_null(path);
        let mut high = 0u32;
        // SAFETY: `wide` is NUL-terminated UTF-16 and `high` is valid output storage.
        let low = unsafe { GetCompressedFileSizeW(PCWSTR(wide.as_ptr()), Some(&mut high)) };
        if low == INVALID_FILE_SIZE {
            // SAFETY: Immediately inspecting thread-local last error after `GetCompressedFileSizeW`.
            let err = unsafe { GetLastError() };
            if err != NO_ERROR {
                if err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND {
                    return Err(CfRuntimeError::NotFound(format!(
                        "GetCompressedFileSizeW error {}",
                        err.0
                    )));
                }
                if err == ERROR_ACCESS_DENIED {
                    return Err(CfRuntimeError::PermissionDenied(format!(
                        "GetCompressedFileSizeW error {}",
                        err.0
                    )));
                }
                return Err(CfRuntimeError::ApiError {
                    operation: "GetCompressedFileSizeW",
                    code: err.0,
                    message: format!("Win32 error {}", err.0),
                });
            }
        }
        Ok(((u64::from(high)) << 32) | u64::from(low))
    }

    pub(super) fn read_hkcu_onedrive_accounts() -> Vec<(String, OneDriveAccountKind, String)> {
        let wide_root = str_to_wide_null(ONEDRIVE_ACCOUNTS_SUBKEY);
        let mut root_hkey = HKEY::default();
        // SAFETY: Read-only lookup under `HKCU\Software\Microsoft\OneDrive\Accounts`.
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(wide_root.as_ptr()),
                Some(0),
                KEY_READ,
                &mut root_hkey,
            )
        };
        if status != ERROR_SUCCESS {
            return Vec::new();
        }
        let root_key = OwnedHkey(root_hkey);

        let mut results = Vec::new();
        for subkey_name in enum_subkeys(root_key.0) {
            let subkey_w = str_to_wide_null(&subkey_name);
            let mut acc_hkey = HKEY::default();
            // SAFETY: Opening enumerated account subkey read-only.
            let st = unsafe {
                RegOpenKeyExW(
                    root_key.0,
                    PCWSTR(subkey_w.as_ptr()),
                    Some(0),
                    KEY_READ,
                    &mut acc_hkey,
                )
            };
            if st != ERROR_SUCCESS {
                continue;
            }
            let acc_key = OwnedHkey(acc_hkey);
            let Some(user_folder) = query_string_value(acc_key.0, "UserFolder") else {
                continue;
            };
            let trimmed = user_folder.trim().to_string();
            if trimmed.is_empty() {
                continue;
            }
            let is_business = query_dword_value(acc_key.0, "Business").unwrap_or(0) != 0
                || subkey_name.to_ascii_lowercase().starts_with("business");
            let kind = if is_business {
                OneDriveAccountKind::Business
            } else if subkey_name.eq_ignore_ascii_case("personal") {
                OneDriveAccountKind::Personal
            } else {
                OneDriveAccountKind::Unknown
            };
            let label = folder_display_label(&trimmed, kind);
            results.push((trimmed, kind, label));
        }
        results
    }

    fn enum_subkeys(parent: HKEY) -> Vec<String> {
        let mut names = Vec::new();
        let mut buf = vec![0u16; 256];
        let mut index = 0u32;
        let mut consecutive_errors = 0u32;

        loop {
            let mut len = buf.len() as u32;
            // SAFETY: `buf` is writable UTF-16 storage of length `len`.
            let status = unsafe {
                RegEnumKeyExW(
                    parent,
                    index,
                    Some(PWSTR(buf.as_mut_ptr())),
                    &mut len,
                    None,
                    None,
                    None,
                    None,
                )
            };
            if status == ERROR_SUCCESS {
                let actual = (len as usize).min(buf.len());
                names.push(String::from_utf16_lossy(&buf[..actual]));
                index = index.saturating_add(1);
                consecutive_errors = 0;
            } else if status == ERROR_NO_MORE_ITEMS
                || status == ERROR_ACCESS_DENIED
                || status == ERROR_INVALID_HANDLE
            {
                break;
            } else if status == ERROR_MORE_DATA && buf.len() < 4096 {
                buf.resize(buf.len() * 2, 0);
            } else {
                index = index.saturating_add(1);
                consecutive_errors += 1;
                if consecutive_errors >= 16 || index > 256 {
                    break;
                }
            }
        }
        names
    }

    fn query_string_value(key: HKEY, value_name: &str) -> Option<String> {
        let wide_name = str_to_wide_null(value_name);
        let mut reg_type = REG_VALUE_TYPE(0);
        let mut byte_len = 0u32;
        // SAFETY: Querying required byte length with null data buffer.
        let status = unsafe {
            RegQueryValueExW(
                key,
                PCWSTR(wide_name.as_ptr()),
                None,
                Some(&mut reg_type),
                None,
                Some(&mut byte_len),
            )
        };
        if status != ERROR_SUCCESS || byte_len == 0 || byte_len > 65_536 {
            return None;
        }
        if reg_type != REG_SZ && reg_type != REG_EXPAND_SZ {
            return None;
        }
        let u16_len = (byte_len as usize).div_ceil(2);
        let mut buf = vec![0u16; u16_len];
        let mut actual_bytes = (buf.len() * 2) as u32;
        // SAFETY: `buf` has sufficient byte capacity for the queried string value.
        let status2 = unsafe {
            RegQueryValueExW(
                key,
                PCWSTR(wide_name.as_ptr()),
                None,
                Some(&mut reg_type),
                Some(buf.as_mut_ptr().cast::<u8>()),
                Some(&mut actual_bytes),
            )
        };
        if status2 != ERROR_SUCCESS {
            return None;
        }
        let words = ((actual_bytes as usize) / 2).min(buf.len());
        let nul_pos = buf[..words].iter().position(|&c| c == 0).unwrap_or(words);
        Some(String::from_utf16_lossy(&buf[..nul_pos]))
    }

    fn query_dword_value(key: HKEY, value_name: &str) -> Option<u32> {
        let wide_name = str_to_wide_null(value_name);
        let mut reg_type = REG_VALUE_TYPE(0);
        let mut value = 0u32;
        let mut byte_len = size_of::<u32>() as u32;
        // SAFETY: `value` is valid 4-byte output storage for `REG_DWORD`.
        let status = unsafe {
            RegQueryValueExW(
                key,
                PCWSTR(wide_name.as_ptr()),
                None,
                Some(&mut reg_type),
                Some((&mut value as *mut u32).cast::<u8>()),
                Some(&mut byte_len),
            )
        };
        if status == ERROR_SUCCESS && reg_type == REG_DWORD && byte_len == 4 {
            Some(value)
        } else {
            None
        }
    }
}

/// Deterministic mock [`CloudFilterRuntime`] for unit and integration testing of all OneDrive
/// safety gates, pinned-file unpin confirmation, oplock contention, and `pending_async_bytes`
/// honest attribution without modifying real cloud files.
#[derive(Debug, Default)]
pub struct MockCloudFilterRuntime {
    sync_roots: Vec<(String, CfSyncRootProbe)>,
    files: Mutex<HashMap<String, MockCfFileBehavior>>,
    call_log: Mutex<Vec<String>>,
}

/// Scripted per-file behavior in [`MockCloudFilterRuntime`].
#[derive(Debug, Clone)]
pub struct MockCfFileBehavior {
    pub file_attributes: u32,
    pub reparse_tag: u32,
    pub placeholder_state: CfPlaceholderStateFlags,
    pub basic_info: CfPlaceholderBasicSnapshot,
    pub physical_bytes_before: u64,
    /// Physical bytes observed by `measure_physical_size` after `CfSetPinState(UNPINNED)` +
    /// `CfDehydratePlaceholder`. Set to `0` for immediate dehydration, or `> 0` to simulate
    /// background asynchronous dehydration (`pending_async_bytes`).
    pub physical_bytes_after: u64,
    pub is_dir: bool,
    pub open_oplock_error: Option<CfRuntimeError>,
    pub set_pin_error: Option<CfRuntimeError>,
    pub dehydrate_error: Option<CfRuntimeError>,
}

impl MockCfFileBehavior {
    /// Creates a standard hydrated, `IN_SYNC`, unpinned file that dehydrates immediately to `0` bytes.
    pub fn hydrated_in_sync(physical_bytes: u64) -> Self {
        Self {
            file_attributes: ONEDRIVE_WIN_ATTR_REPARSE_POINT,
            reparse_tag: crate::guardrails::IO_REPARSE_TAG_CLOUD,
            placeholder_state: CfPlaceholderStateFlags::in_sync_placeholder(),
            basic_info: CfPlaceholderBasicSnapshot {
                pin_state: CfPinState::Unspecified,
                in_sync: true,
                file_id: 1001,
                sync_root_file_id: 42,
            },
            physical_bytes_before: physical_bytes,
            physical_bytes_after: 0,
            is_dir: false,
            open_oplock_error: None,
            set_pin_error: None,
            dehydrate_error: None,
        }
    }
}

impl MockCloudFilterRuntime {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_sync_root(mut self, root_path: impl AsRef<str>, sync_root_file_id: i64) -> Self {
        if let Ok(canon) = canonicalize_action_path(root_path.as_ref()) {
            self.sync_roots.push((
                canon,
                CfSyncRootProbe {
                    sync_root_file_id,
                    provider_name: Some("OneDrive".to_string()),
                },
            ));
        }
        self
    }

    pub fn insert_file(&self, path: impl AsRef<Path>, behavior: MockCfFileBehavior) {
        let key = canonicalize_action_path(&path.as_ref().to_string_lossy())
            .unwrap_or_else(|_| path.as_ref().to_string_lossy().to_ascii_lowercase());
        self.files.lock().unwrap().insert(key, behavior);
    }

    pub fn recorded_calls(&self) -> Vec<String> {
        self.call_log.lock().unwrap().clone()
    }

    fn key_for(path: &Path) -> String {
        canonicalize_action_path(&path.to_string_lossy())
            .unwrap_or_else(|_| path.to_string_lossy().to_ascii_lowercase())
    }
}

#[derive(Debug, Clone)]
pub struct MockCfHandle {
    key: String,
}

impl CloudFilterRuntime for MockCloudFilterRuntime {
    type Handle = MockCfHandle;

    fn get_sync_root_info(&self, path: &Path) -> Result<CfSyncRootProbe, CfRuntimeError> {
        let key = Self::key_for(path);
        for (root, probe) in &self.sync_roots {
            if is_exact_or_under(&key, root) {
                return Ok(probe.clone());
            }
        }
        Err(CfRuntimeError::NotSyncRoot(format!(
            "'{key}' is not registered in MockCloudFilterRuntime"
        )))
    }

    fn inspect_file(&self, path: &Path) -> Result<CfFileAttrSnapshot, CfRuntimeError> {
        let key = Self::key_for(path);
        let guard = self.files.lock().unwrap();
        let entry = guard
            .get(&key)
            .ok_or_else(|| CfRuntimeError::NotFound(key.clone()))?;
        Ok(CfFileAttrSnapshot {
            file_attributes: entry.file_attributes,
            reparse_tag: entry.reparse_tag,
            placeholder_state: entry.placeholder_state,
            physical_bytes: entry.physical_bytes_before,
            is_dir: entry.is_dir,
        })
    }

    fn open_exclusive_oplock(&self, path: &Path) -> Result<Self::Handle, CfRuntimeError> {
        let key = Self::key_for(path);
        self.call_log
            .lock()
            .unwrap()
            .push(format!("open_oplock:{key}"));
        let guard = self.files.lock().unwrap();
        let entry = guard
            .get(&key)
            .ok_or_else(|| CfRuntimeError::NotFound(key.clone()))?;
        if let Some(err) = &entry.open_oplock_error {
            return Err(err.clone());
        }
        Ok(MockCfHandle { key })
    }

    fn get_placeholder_basic_info(
        &self,
        handle: &Self::Handle,
    ) -> Result<CfPlaceholderBasicSnapshot, CfRuntimeError> {
        self.call_log
            .lock()
            .unwrap()
            .push(format!("get_basic_info:{}", handle.key));
        let guard = self.files.lock().unwrap();
        let entry = guard
            .get(&handle.key)
            .ok_or_else(|| CfRuntimeError::NotFound(handle.key.clone()))?;
        Ok(entry.basic_info.clone())
    }

    fn set_pin_state_unpinned(&self, handle: &Self::Handle) -> Result<(), CfRuntimeError> {
        self.call_log
            .lock()
            .unwrap()
            .push(format!("set_unpinned:{}", handle.key));
        let mut guard = self.files.lock().unwrap();
        let entry = guard
            .get_mut(&handle.key)
            .ok_or_else(|| CfRuntimeError::NotFound(handle.key.clone()))?;
        if let Some(err) = &entry.set_pin_error {
            return Err(err.clone());
        }
        entry.basic_info.pin_state = CfPinState::Unpinned;
        Ok(())
    }

    fn dehydrate_placeholder(&self, handle: &Self::Handle) -> Result<(), CfRuntimeError> {
        self.call_log
            .lock()
            .unwrap()
            .push(format!("dehydrate:{}", handle.key));
        let mut guard = self.files.lock().unwrap();
        let entry = guard
            .get_mut(&handle.key)
            .ok_or_else(|| CfRuntimeError::NotFound(handle.key.clone()))?;
        if let Some(err) = &entry.dehydrate_error {
            return Err(err.clone());
        }
        entry.physical_bytes_before = entry.physical_bytes_after;
        Ok(())
    }

    fn measure_physical_size(&self, path: &Path) -> Result<u64, CfRuntimeError> {
        let key = Self::key_for(path);
        let guard = self.files.lock().unwrap();
        let entry = guard
            .get(&key)
            .ok_or_else(|| CfRuntimeError::NotFound(key.clone()))?;
        Ok(entry.physical_bytes_after)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guardrails::{ActionKind, ProtectedCategory, IO_REPARSE_TAG_CLOUD};

    fn make_temp_onedrive_sandbox(label: &str) -> (PathBuf, PathBuf, PathGuard) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let raw_base = std::env::temp_dir().join(format!("dp_e52a_{label}_{nanos}"));
        std::fs::create_dir_all(&raw_base).unwrap();
        let base = std::fs::canonicalize(&raw_base)
            .ok()
            .and_then(|p| {
                p.to_str()
                    .map(|s| PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(s)))
            })
            .unwrap_or(raw_base);
        let profile = base.join("UserAlice");
        let onedrive = profile.join("OneDrive");
        std::fs::create_dir_all(onedrive.join("Docs")).unwrap();
        std::fs::create_dir_all(profile.join("Dropbox")).unwrap();

        let guard = PathGuard::from_user_profile(profile.to_string_lossy())
            .with_onedrive_root(onedrive.to_string_lossy());
        (base, onedrive, guard)
    }

    #[test]
    fn action_kind_dehydrate_does_not_relax_delete_junction_compress_and_enforces_reverse_allowlist(
    ) {
        let (base, onedrive, guard) = make_temp_onedrive_sandbox("guard_isolation");
        let file = onedrive.join("Docs").join("deck.pptx");
        std::fs::write(&file, b"presentation").unwrap();
        let dropbox_file = base.join("UserAlice").join("Dropbox").join("sync.pdf");
        std::fs::write(&dropbox_file, b"dropbox").unwrap();
        let outside_file = base.join("outside.bin");
        std::fs::write(&outside_file, b"outside").unwrap();

        let file_str = file.to_string_lossy().to_string();
        let onedrive_str = onedrive.to_string_lossy().to_string();

        // 1. Delete / Junction / Compress MUST remain hard-blocked on OneDriveRoot!
        assert_eq!(
            guard
                .check_delete_violation(&file_str)
                .unwrap()
                .unwrap()
                .category,
            ProtectedCategory::OneDriveRoot
        );
        assert_eq!(
            guard
                .check_junction_violation(&file_str)
                .unwrap()
                .unwrap()
                .category,
            ProtectedCategory::OneDriveRoot
        );
        assert_eq!(
            guard
                .check_compress_violation(&file_str)
                .unwrap()
                .unwrap()
                .category,
            ProtectedCategory::OneDriveRoot
        );

        // 2. ActionKind::Dehydrate allows files strictly inside OneDrive ONLY when sync root is verified.
        assert!(guard
            .check_dehydrate_violation(&file_str)
            .unwrap()
            .is_none());
        assert!(guard
            .ensure_dehydrate_allowed_on_disk_with(&file, |_| true)
            .is_ok());

        // 3. When CfGetSyncRootInfoByPath returns false, Dehydrate MUST fail closed!
        let cf_err = guard
            .ensure_dehydrate_allowed_on_disk_with(&file, |_| false)
            .unwrap_err();
        assert!(matches!(
            cf_err,
            ActionError::BlacklistBlocked {
                action: ActionKind::Dehydrate,
                category: ProtectedCategory::OneDriveRoot,
                ..
            }
        ));

        // 4. OneDrive sync root directory itself is blocked (must be strictly inside).
        let root_v = guard
            .check_dehydrate_violation(&onedrive_str)
            .unwrap()
            .unwrap();
        assert_eq!(root_v.action, ActionKind::Dehydrate);
        assert_eq!(root_v.category, ProtectedCategory::OneDriveRoot);

        // 5. Non-OneDrive cloud sync roots (Dropbox / Google Drive / iCloud), C:\Windows, volume roots,
        //    and ordinary paths outside OneDrive MUST all be blocked.
        let dropbox_v = guard
            .check_dehydrate_violation(&dropbox_file.to_string_lossy())
            .unwrap()
            .unwrap();
        assert_eq!(dropbox_v.action, ActionKind::Dehydrate);
        assert_eq!(dropbox_v.category, ProtectedCategory::OneDriveRoot);

        let outside_v = guard
            .check_dehydrate_violation(&outside_file.to_string_lossy())
            .unwrap()
            .unwrap();
        assert_eq!(outside_v.action, ActionKind::Dehydrate);
        assert_eq!(outside_v.category, ProtectedCategory::OneDriveRoot);

        let win_v = guard
            .check_dehydrate_violation(r"C:\Windows\System32\cmd.exe")
            .unwrap()
            .unwrap();
        assert_eq!(win_v.action, ActionKind::Dehydrate);
        assert_eq!(win_v.category, ProtectedCategory::WindowsCoreSubtree);

        let vol_v = guard.check_dehydrate_violation(r"C:\").unwrap().unwrap();
        assert_eq!(vol_v.action, ActionKind::Dehydrate);
        assert_eq!(vol_v.category, ProtectedCategory::VolumeRoot);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn evaluate_candidates_filters_placeholders_risky_exts_age_and_pinned_files() {
        let now_ms = 1_750_000_000_000i64;
        let twenty_days_ago = now_ms - 20 * MILLIS_PER_DAY_I64;
        let two_days_ago = now_ms - 2 * MILLIS_PER_DAY_I64;

        let sync_roots = vec![OneDriveSyncRootInfo {
            path: r"C:\Users\Alice\OneDrive".to_string(),
            canonical_path: r"c:\users\alice\onedrive".to_string(),
            account_kind: OneDriveAccountKind::Personal,
            label: "OneDrive".to_string(),
            source: "registry_hkcu".to_string(),
            is_active_cloud_sync_root: true,
            sync_root_file_id: Some(77),
            provider_name: Some("OneDrive".to_string()),
        }];

        let files = vec![
            // Cold hydrated file -> included & default_selected = true
            OneDriveTreeFileInput {
                path: r"C:\Users\Alice\OneDrive\Videos\demo.mp4".to_string(),
                parent_dir: r"C:\Users\Alice\OneDrive\Videos".to_string(),
                own_allocated_bytes: 50 * 1024 * 1024,
                logical_bytes: 50 * 1024 * 1024,
                modified_time_ms: twenty_days_ago,
                file_attributes: ONEDRIVE_WIN_ATTR_REPARSE_POINT,
                is_cloud_placeholder: false,
                is_reparse_point: true,
                reparse_tag: Some(IO_REPARSE_TAG_CLOUD),
                is_hardlink_duplicate: false,
            },
            // Recent hydrated file (2 days) -> included, default_selected = false (min_age_days=14)
            OneDriveTreeFileInput {
                path: r"C:\Users\Alice\OneDrive\Videos\recent.mp4".to_string(),
                parent_dir: r"C:\Users\Alice\OneDrive\Videos".to_string(),
                own_allocated_bytes: 10 * 1024 * 1024,
                logical_bytes: 10 * 1024 * 1024,
                modified_time_ms: two_days_ago,
                file_attributes: ONEDRIVE_WIN_ATTR_REPARSE_POINT,
                is_cloud_placeholder: false,
                is_reparse_point: true,
                reparse_tag: Some(IO_REPARSE_TAG_CLOUD),
                is_hardlink_duplicate: false,
            },
            // Pinned file -> excluded when include_pinned=false, counted in pinned_files/pinned_bytes
            OneDriveTreeFileInput {
                path: r"C:\Users\Alice\OneDrive\Docs\pinned.iso".to_string(),
                parent_dir: r"C:\Users\Alice\OneDrive\Docs".to_string(),
                own_allocated_bytes: 25 * 1024 * 1024,
                logical_bytes: 25 * 1024 * 1024,
                modified_time_ms: twenty_days_ago,
                file_attributes: ONEDRIVE_WIN_ATTR_REPARSE_POINT | ONEDRIVE_WIN_ATTR_PINNED,
                is_cloud_placeholder: false,
                is_reparse_point: true,
                reparse_tag: Some(IO_REPARSE_TAG_CLOUD),
                is_hardlink_duplicate: false,
            },
            // Already online-only placeholder -> skipped
            OneDriveTreeFileInput {
                path: r"C:\Users\Alice\OneDrive\Docs\cloud.zip".to_string(),
                parent_dir: r"C:\Users\Alice\OneDrive\Docs".to_string(),
                own_allocated_bytes: 0,
                logical_bytes: 99 * 1024 * 1024,
                modified_time_ms: twenty_days_ago,
                file_attributes: ONEDRIVE_WIN_ATTR_RECALL_ON_DATA_ACCESS,
                is_cloud_placeholder: true,
                is_reparse_point: true,
                reparse_tag: Some(IO_REPARSE_TAG_CLOUD),
                is_hardlink_duplicate: false,
            },
            // Risky extension (.sqlite-wal, .pst, .vhdx, desktop.ini) -> skipped
            OneDriveTreeFileInput {
                path: r"C:\Users\Alice\OneDrive\Docs\notes.sqlite-wal".to_string(),
                parent_dir: r"C:\Users\Alice\OneDrive\Docs".to_string(),
                own_allocated_bytes: 8 * 1024 * 1024,
                logical_bytes: 8 * 1024 * 1024,
                modified_time_ms: twenty_days_ago,
                file_attributes: 0,
                is_cloud_placeholder: false,
                is_reparse_point: false,
                reparse_tag: None,
                is_hardlink_duplicate: false,
            },
            // Encrypted file -> skipped
            OneDriveTreeFileInput {
                path: r"C:\Users\Alice\OneDrive\Docs\secret.bin".to_string(),
                parent_dir: r"C:\Users\Alice\OneDrive\Docs".to_string(),
                own_allocated_bytes: 4 * 1024 * 1024,
                logical_bytes: 4 * 1024 * 1024,
                modified_time_ms: twenty_days_ago,
                file_attributes: ONEDRIVE_WIN_ATTR_ENCRYPTED,
                is_cloud_placeholder: false,
                is_reparse_point: false,
                reparse_tag: None,
                is_hardlink_duplicate: false,
            },
        ];

        let default_summary = evaluate_onedrive_tree_candidates(
            &sync_roots,
            &files,
            &OneDriveDiscoveryOptions {
                now_unix_ms: Some(now_ms),
                ..OneDriveDiscoveryOptions::default()
            },
        );
        assert_eq!(default_summary.total_candidate_files, 2);
        assert_eq!(default_summary.total_candidate_bytes, 60 * 1024 * 1024);
        assert_eq!(default_summary.default_selected_files, 1);
        assert_eq!(default_summary.default_selected_bytes, 50 * 1024 * 1024);
        assert_eq!(default_summary.pinned_files, 1);
        assert_eq!(default_summary.pinned_bytes, 25 * 1024 * 1024);
        assert_eq!(default_summary.skipped_cloud_placeholder, 1);
        assert_eq!(default_summary.skipped_risky_extension, 1);
        assert_eq!(default_summary.skipped_encrypted_or_system, 1);

        // Including pinned files exposes them in folder groups, still default_selected=false.
        let with_pinned = evaluate_onedrive_tree_candidates(
            &sync_roots,
            &files,
            &OneDriveDiscoveryOptions {
                include_pinned: true,
                now_unix_ms: Some(now_ms),
                ..OneDriveDiscoveryOptions::default()
            },
        );
        assert_eq!(with_pinned.total_candidate_files, 3);
        assert_eq!(with_pinned.default_selected_files, 1);
        let pinned_item = with_pinned
            .folder_groups
            .iter()
            .flat_map(|g| g.files.iter())
            .find(|f| f.path.ends_with("pinned.iso"))
            .unwrap();
        assert!(pinned_item.is_pinned);
        assert!(!pinned_item.default_selected);
    }

    #[test]
    fn executor_enforces_in_sync_pinned_oplock_gates_and_honest_pending_async_bytes() {
        let (base, onedrive, guard) = make_temp_onedrive_sandbox("exec_gates");
        let docs = onedrive.join("Docs");

        let f_immediate = docs.join("immediate.mp4");
        let f_async = docs.join("async_bg.mp4");
        let f_not_in_sync_attr = docs.join("uploading_attr.mp4");
        let f_not_in_sync_handle = docs.join("uploading_handle.mp4");
        let f_pinned = docs.join("pinned.pdf");
        let f_in_use = docs.join("open.docx");
        let f_risky = docs.join("outlook.pst");
        for p in [
            &f_immediate,
            &f_async,
            &f_not_in_sync_attr,
            &f_not_in_sync_handle,
            &f_pinned,
            &f_in_use,
            &f_risky,
        ] {
            std::fs::write(p, b"fixture").unwrap();
        }

        let runtime = MockCloudFilterRuntime::new().add_sync_root(onedrive.to_string_lossy(), 42);

        // 1. Immediate full dehydration: 100 MiB -> 0
        runtime.insert_file(
            &f_immediate,
            MockCfFileBehavior::hydrated_in_sync(100 * 1024 * 1024),
        );

        // 2. Background async dehydration: UNPINNED persisted, only 20 MiB dropped now, 80 MiB pending
        let mut async_beh = MockCfFileBehavior::hydrated_in_sync(100 * 1024 * 1024);
        async_beh.physical_bytes_after = 80 * 1024 * 1024;
        async_beh.dehydrate_error = Some(CfRuntimeError::DehydrationDisallowed(
            "deferred by policy".to_string(),
        ));
        runtime.insert_file(&f_async, async_beh);

        // 3. Attribute-level NOT IN SYNC -> must skip before opening oplock
        let mut attr_unsync = MockCfFileBehavior::hydrated_in_sync(40 * 1024 * 1024);
        attr_unsync.placeholder_state = CfPlaceholderStateFlags::not_in_sync_placeholder();
        runtime.insert_file(&f_not_in_sync_attr, attr_unsync);

        // 4. Handle-level NOT IN SYNC (TOCTOU modification) -> must skip after CfGetPlaceholderInfo
        let mut handle_unsync = MockCfFileBehavior::hydrated_in_sync(30 * 1024 * 1024);
        handle_unsync.basic_info.in_sync = false;
        runtime.insert_file(&f_not_in_sync_handle, handle_unsync);

        // 5. Pinned file -> must skip when include_pinned=false
        let mut pinned_beh = MockCfFileBehavior::hydrated_in_sync(50 * 1024 * 1024);
        pinned_beh.file_attributes |= ONEDRIVE_WIN_ATTR_PINNED;
        pinned_beh.basic_info.pin_state = CfPinState::Pinned;
        runtime.insert_file(&f_pinned, pinned_beh);

        // 6. Locked / in-use file -> CfOpenFileWithOplock returns InUse -> skipped_in_use
        let mut in_use_beh = MockCfFileBehavior::hydrated_in_sync(15 * 1024 * 1024);
        in_use_beh.open_oplock_error =
            Some(CfRuntimeError::InUse("held by winword.exe".to_string()));
        runtime.insert_file(&f_in_use, in_use_beh);

        // 7. Risky extension (.pst) -> skipped_risky_extension before touching CFAPI
        runtime.insert_file(
            &f_risky,
            MockCfFileBehavior::hydrated_in_sync(60 * 1024 * 1024),
        );

        // 0. Guard check: include_pinned=true WITHOUT confirm_unpin_onedrive_files=true MUST error!
        let unconfirmed_err = execute_onedrive_dehydrate_with(
            &guard,
            &runtime,
            &OneDriveDehydrateRequest {
                file_paths: vec![f_pinned.clone()],
                include_pinned: true,
                confirm_unpin_onedrive_files: false,
            },
            None,
            None,
            &mut |_| {},
        )
        .unwrap_err();
        assert_eq!(unconfirmed_err.code(), "invalid_command_parameter");

        // Run main batch with include_pinned=false
        let mut audit = AuditLogStore::open_in_memory().unwrap();
        let req = OneDriveDehydrateRequest {
            file_paths: vec![
                f_immediate.clone(),
                f_async.clone(),
                f_not_in_sync_attr.clone(),
                f_not_in_sync_handle.clone(),
                f_pinned.clone(),
                f_in_use.clone(),
                f_risky.clone(),
            ],
            include_pinned: false,
            confirm_unpin_onedrive_files: false,
        };

        let report = execute_onedrive_dehydrate_with(
            &guard,
            &runtime,
            &req,
            Some(&mut audit),
            None,
            &mut |_| {},
        )
        .unwrap();

        assert_eq!(report.requested_files, 7);
        assert_eq!(report.dehydrated_files, 1);
        assert_eq!(report.pending_async_files, 1);
        assert_eq!(report.skipped_not_in_sync, 2);
        assert_eq!(report.skipped_pinned_protected, 1);
        assert_eq!(report.skipped_in_use, 1);
        assert_eq!(report.skipped_risky_extension, 1);
        assert_eq!(report.failed_files, 0);
        // Honest attribution: 100 MiB (immediate) + 20 MiB (partial immediate drop on async file) = 120 MiB;
        // remaining 80 MiB MUST stay in pending_async_bytes and NEVER enter reclaimed_bytes!
        assert_eq!(report.reclaimed_bytes, 120 * 1024 * 1024);
        assert_eq!(report.pending_async_bytes, 80 * 1024 * 1024);
        assert_eq!(
            report.user_notice.as_deref(),
            Some(ONEDRIVE_PENDING_ASYNC_NOTICE)
        );

        // Verify un-synced files NEVER had set_unpinned or dehydrate called!
        let calls = runtime.recorded_calls();
        let unsync_attr_key = MockCloudFilterRuntime::key_for(&f_not_in_sync_attr);
        let unsync_handle_key = MockCloudFilterRuntime::key_for(&f_not_in_sync_handle);
        assert!(!calls.iter().any(|c| c.contains(&unsync_attr_key)));
        assert!(!calls
            .iter()
            .any(|c| c == &format!("set_unpinned:{unsync_handle_key}")
                || c == &format!("dehydrate:{unsync_handle_key}")));

        // Verify audit log persisted AuditActionType::OneDriveDehydrate with honest reclaimed_bytes.
        let logs = audit.list(&Default::default()).unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].action_type, AuditActionType::OneDriveDehydrate);
        assert_eq!(logs[0].reclaimed, 120 * 1024 * 1024);

        // Now confirm unpinning the pinned file explicitly -> succeeds and reclaims 50 MiB!
        let pinned_report = execute_onedrive_dehydrate_with(
            &guard,
            &runtime,
            &OneDriveDehydrateRequest {
                file_paths: vec![f_pinned.clone()],
                include_pinned: true,
                confirm_unpin_onedrive_files: true,
            },
            None,
            None,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(pinned_report.dehydrated_files, 1);
        assert_eq!(pinned_report.reclaimed_bytes, 50 * 1024 * 1024);
        assert_eq!(pinned_report.pending_async_bytes, 0);
        assert!(pinned_report.outcomes[0].was_pinned);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn cancel_token_stops_safely_at_file_boundary() {
        let (base, onedrive, guard) = make_temp_onedrive_sandbox("cancel");
        let docs = onedrive.join("Docs");
        let f1 = docs.join("a.bin");
        let f2 = docs.join("b.bin");
        std::fs::write(&f1, b"1").unwrap();
        std::fs::write(&f2, b"2").unwrap();

        let runtime = MockCloudFilterRuntime::new().add_sync_root(onedrive.to_string_lossy(), 9);
        runtime.insert_file(&f1, MockCfFileBehavior::hydrated_in_sync(10 * 1024 * 1024));
        runtime.insert_file(&f2, MockCfFileBehavior::hydrated_in_sync(20 * 1024 * 1024));

        let cancel = CancelToken::new();
        let cancel_clone = cancel.clone();
        let report = execute_onedrive_dehydrate_with(
            &guard,
            &runtime,
            &OneDriveDehydrateRequest {
                file_paths: vec![f1, f2],
                include_pinned: false,
                confirm_unpin_onedrive_files: false,
            },
            None,
            Some(&cancel),
            &mut |p| {
                if p.phase == "onedrive_dehydrate" && p.files_done == 0 {
                    cancel_clone.cancel();
                }
            },
        )
        .unwrap();

        assert!(report.cancelled);
        assert_eq!(report.dehydrated_files, 1);
        assert_eq!(report.reclaimed_bytes, 10 * 1024 * 1024);
        assert_eq!(report.outcomes.len(), 1);

        let _ = std::fs::remove_dir_all(&base);
    }
}
