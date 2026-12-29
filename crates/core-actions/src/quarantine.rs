use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use core_protocol::{CancelToken, DataDirResolution};
use rusqlite::{params, types::Value, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
#[cfg(test)]
use sha2::{Digest, Sha256};

use crate::audit::{append_audit_log_on_conn, init_audit_schema, AuditActionType, NewAuditLog};
use crate::error::ActionError;
use crate::guardrails::{
    canonicalize_action_path, is_exact_or_under, is_metadata_reparse_point,
    is_reparse_entry_allowed, resolve_real_path_if_exists, PathGuard, ReparseOperation,
};
use crate::restart_manager::{
    collect_files_for_lock_check, LockCheckOptions, LockInspector, LockingProcess,
};
use crate::ActionProgress;

/// Default observation window (7 days) before UI reminds the user to manually review/purge.
pub const DEFAULT_QUARANTINE_RETENTION_DAYS: u64 = 7;
/// Milliseconds in one day (`86_400_000`).
pub const MILLIS_PER_DAY: i64 = 24 * 60 * 60 * 1000;
/// Default retention duration in milliseconds (7 days).
pub const DEFAULT_QUARANTINE_RETENTION_MS: i64 =
    (DEFAULT_QUARANTINE_RETENTION_DAYS as i64) * MILLIS_PER_DAY;
/// Default safety margin percentage added to required free space for cross-drive transfers (`10%` => 1.1x).
pub const DEFAULT_FREE_SPACE_MARGIN_PERCENT: u64 = 10;
/// Standard hidden directory name created at the root of a secondary drive (e.g. `D:\.DiskPulseQuarantine`).
pub const CROSS_DRIVE_QUARANTINE_DIR_NAME: &str = ".DiskPulseQuarantine";
/// Standard same-drive quarantine subdirectory on the system volume (`C:\ProgramData\DiskPulse\Quarantine`).
pub const SAME_DRIVE_SYSTEM_QUARANTINE_SUBDIR: &str = r"ProgramData\DiskPulse\Quarantine";
/// User-writable same-drive quarantine subdirectory under `%LOCALAPPDATA%`
/// (`<SystemDrive>:\Users\<User>\AppData\Local\DiskPulse\.DiskPulseQuarantine`), used when
/// `<SystemDrive>:\ProgramData\DiskPulse` is restricted by service ACLs for normal-privilege
/// processes (e.g. `DiskPulseSvc` locks `ProgramData\DiskPulse` to SYSTEM/Administrators).
pub const USER_LOCAL_SAME_DRIVE_QUARANTINE_SUBDIR: &str = r"DiskPulse\.DiskPulseQuarantine";

/// Marker file placed inside a quarantine item wrapper directory when only direct children
/// of `orig_path` were quarantined (e.g. `%TEMP%` or `%WINDIR%\Temp`), preserving `orig_path`.
const CHILDREN_ONLY_MARKER_NAME: &str = ".diskpulse_children_only";

static QUARANTINE_ID_SEQ: AtomicU64 = AtomicU64::new(0);

/// Exact V1 SQLite schema for `quarantine_items` (`docs/specs/02-V1核心规格与规则契约.md §2`).
///
/// NOTE: `expire_at` is strictly a **UI reminder timestamp** — DiskPulse MUST NEVER silently
/// auto-delete expired quarantine items in the background.
pub const QUARANTINE_ITEMS_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS quarantine_items (
  id              TEXT PRIMARY KEY,
  orig_path       TEXT NOT NULL,
  staged_path     TEXT NOT NULL,
  location_mode   TEXT NOT NULL,
  size_bytes      INTEGER NOT NULL,
  moved_at        INTEGER NOT NULL,
  expire_at       INTEGER NOT NULL,
  status          TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_quarantine_items_status_moved
  ON quarantine_items (status, moved_at DESC);

CREATE INDEX IF NOT EXISTS idx_quarantine_items_status_expire
  ON quarantine_items (status, expire_at ASC);
"#;

/// Physical placement mode of a quarantined item — enforces DiskPulse's "honest quarantine" invariant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineLocationMode {
    /// Moved to a different local volume (e.g. `C:` -> `D:\.DiskPulseQuarantine`).
    /// Source volume space is **genuinely reclaimed immediately**.
    CrossDrive,
    /// Atomically staged on the same volume (e.g. `C:\ProgramData\DiskPulse\Quarantine`).
    /// Source volume space is **NOT yet reclaimed** until explicit manual purge.
    SameDrive,
}

impl QuarantineLocationMode {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::CrossDrive => "cross_drive",
            Self::SameDrive => "same_drive",
        }
    }

    /// Returns `true` iff moving an item in this mode immediately frees space on the source volume.
    #[inline]
    pub const fn reclaims_source_volume_immediately(&self) -> bool {
        matches!(self, Self::CrossDrive)
    }
}

impl fmt::Display for QuarantineLocationMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for QuarantineLocationMode {
    type Err = ActionError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "cross_drive" => Ok(Self::CrossDrive),
            "same_drive" => Ok(Self::SameDrive),
            other => Err(ActionError::CorruptedData {
                message: format!("unknown quarantine location_mode '{other}'"),
            }),
        }
    }
}

/// Lifecycle state persisted in `quarantine_items.status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineItemStatus {
    /// Currently staged inside quarantine; eligible for in-place restore or manual purge.
    Active,
    /// Restored back to `orig_path`.
    Restored,
    /// Permanently deleted after explicit user confirmation.
    Purged,
}

impl QuarantineItemStatus {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Restored => "restored",
            Self::Purged => "purged",
        }
    }
}

impl fmt::Display for QuarantineItemStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for QuarantineItemStatus {
    type Err = ActionError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "active" => Ok(Self::Active),
            "restored" => Ok(Self::Restored),
            "purged" => Ok(Self::Purged),
            other => Err(ActionError::CorruptedData {
                message: format!("unknown quarantine status '{other}'"),
            }),
        }
    }
}

/// Strategy controlling how [`QuarantineManager`] selects cross-drive vs same-drive staging.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineModePolicy {
    /// Prefer cross-drive (`D:\.DiskPulseQuarantine` or largest eligible fixed volume) when
    /// sufficient free space exists; automatically fall back to honest same-drive staging otherwise.
    #[default]
    Auto,
    /// Require cross-drive placement; fail with [`ActionError::InsufficientSpace`] if no eligible
    /// secondary fixed volume has enough free space.
    ForceCrossDrive,
    /// Always use same-drive atomic staging (reporting `0` immediate reclaim bytes).
    ForceSameDrive,
}

/// Persisted row in `quarantine_items`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub id: String,
    pub orig_path: String,
    pub staged_path: String,
    pub location_mode: QuarantineLocationMode,
    pub size_bytes: u64,
    pub moved_at: i64,
    /// UI reminder timestamp (Unix epoch ms); NEVER triggers silent background deletion.
    pub expire_at: i64,
    pub status: QuarantineItemStatus,
}

impl QuarantineItem {
    /// Returns `true` if the item is still `Active` and has reached its expiry reminder timestamp.
    #[inline]
    pub const fn is_expired_at(&self, now_ms: i64) -> bool {
        matches!(self.status, QuarantineItemStatus::Active) && now_ms >= self.expire_at
    }

    /// Bytes genuinely reclaimed on the source volume at move time (`size_bytes` for `CrossDrive`,
    /// always `0` for `SameDrive`).
    #[inline]
    pub const fn immediate_reclaim_bytes(&self) -> u64 {
        match self.location_mode {
            QuarantineLocationMode::CrossDrive => self.size_bytes,
            QuarantineLocationMode::SameDrive => 0,
        }
    }

    /// Bytes still occupying the source volume awaiting explicit manual purge (`size_bytes` for
    /// active `SameDrive` items, `0` otherwise).
    #[inline]
    pub const fn staged_pending_bytes(&self) -> u64 {
        match (self.status, self.location_mode) {
            (QuarantineItemStatus::Active, QuarantineLocationMode::SameDrive) => self.size_bytes,
            _ => 0,
        }
    }
}

/// Filter options for querying `quarantine_items` (ordered newest-first: `moved_at DESC, id DESC`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineFilter {
    pub status: Option<QuarantineItemStatus>,
    pub location_mode: Option<QuarantineLocationMode>,
    /// Case-insensitive source volume prefix filter (e.g. `"C:"` or `"c:"`).
    pub orig_volume: Option<String>,
    /// When `Some(now_ms)`, returns only active items with `expire_at <= now_ms`.
    pub expired_only_at_ms: Option<i64>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

/// Honest aggregate ledger metrics separating genuine cross-drive reclamation from same-drive staging.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineSummary {
    /// Total currently `Active` items across both modes.
    pub active_count: u64,
    /// Active items moved to a different volume (source volume already reclaimed).
    pub cross_drive_active_count: u64,
    pub cross_drive_reclaimed_bytes: u64,
    /// Active items staged on the same volume (source volume NOT yet reclaimed until manual purge).
    pub same_drive_active_count: u64,
    pub same_drive_staged_bytes: u64,
    /// Active items past `expire_at` awaiting explicit user manual confirmation (reminder only).
    pub expired_reminder_count: u64,
    pub expired_reminder_bytes: u64,
    /// Historical counts for restored and manually purged items.
    pub restored_count: u64,
    pub purged_count: u64,
    pub total_purged_bytes: u64,
}

/// Read-only reminder payload listing active quarantine items past their 7-day observation window.
///
/// Producing this report NEVER modifies disk files or SQLite state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpiredQuarantineReminder {
    pub checked_at_ms: i64,
    pub total_expired_count: usize,
    pub total_expired_bytes: u64,
    /// Bytes that will be newly reclaimed on the source volume if the expired same-drive items are purged.
    pub same_drive_reclaimable_bytes: u64,
    /// Bytes that will be freed on the secondary quarantine volume if expired cross-drive items are purged.
    pub cross_drive_quarantine_bytes: u64,
    pub items: Vec<QuarantineItem>,
}

/// Local volume candidate discovered by [`VolumeProbe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeCandidate {
    /// Uppercase drive identifier (e.g. `"C:"`, `"D:"`).
    pub drive: String,
    /// Caller-available free bytes on this volume.
    pub available_bytes: u64,
    /// Whether this volume is a local fixed disk (`DRIVE_FIXED`).
    pub is_fixed: bool,
    /// Optional quarantine root path override for this volume (primarily for deterministic testing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_root_override: Option<PathBuf>,
}

impl VolumeCandidate {
    pub fn fixed(drive: impl Into<String>, available_bytes: u64) -> Self {
        Self {
            drive: normalize_drive_upper(&drive.into()).unwrap_or_else(|| "C:".to_string()),
            available_bytes,
            is_fixed: true,
            quarantine_root_override: None,
        }
    }

    pub fn with_root_override(mut self, root: impl Into<PathBuf>) -> Self {
        self.quarantine_root_override = Some(root.into());
        self
    }
}

/// Abstraction over local volume enumeration and free-space checks (Win32 vs deterministic mock).
pub trait VolumeProbe: Send + Sync {
    /// Enumerates local fixed volumes along with their available free bytes.
    fn list_fixed_volumes(&self) -> Result<Vec<VolumeCandidate>, ActionError>;

    /// Queries available free bytes on the volume hosting `path`.
    fn available_space(&self, path: &Path) -> Result<u64, ActionError>;
}

/// Deterministic mock [`VolumeProbe`] for offline unit tests and simulation.
#[derive(Debug, Clone, Default)]
pub struct MockVolumeProbe {
    volumes: Vec<VolumeCandidate>,
}

impl MockVolumeProbe {
    pub fn new(volumes: Vec<VolumeCandidate>) -> Self {
        Self { volumes }
    }

    /// Creates a single-drive (`C:`) mock environment.
    pub fn single_drive(drive: &str, available_bytes: u64) -> Self {
        Self {
            volumes: vec![VolumeCandidate::fixed(drive, available_bytes)],
        }
    }

    /// Creates a two-drive (`C:` + `D:`) mock environment.
    pub fn dual_drive(c_free: u64, d_free: u64) -> Self {
        Self {
            volumes: vec![
                VolumeCandidate::fixed("C:", c_free),
                VolumeCandidate::fixed("D:", d_free),
            ],
        }
    }
}

impl VolumeProbe for MockVolumeProbe {
    fn list_fixed_volumes(&self) -> Result<Vec<VolumeCandidate>, ActionError> {
        Ok(self
            .volumes
            .iter()
            .filter(|v| v.is_fixed)
            .cloned()
            .collect())
    }

    fn available_space(&self, path: &Path) -> Result<u64, ActionError> {
        let drive =
            extract_drive_upper_from_path(path).ok_or_else(|| ActionError::InvalidPath {
                path: path.display().to_string(),
                reason: "cannot determine drive letter for free-space query".to_string(),
            })?;
        self.volumes
            .iter()
            .find(|v| v.drive.eq_ignore_ascii_case(&drive))
            .map(|v| v.available_bytes)
            .ok_or_else(|| ActionError::PathNotFound {
                path: PathBuf::from(format!(r"{drive}\")),
            })
    }
}

/// Real Windows [`VolumeProbe`] powered by `GetLogicalDrives`, `GetDriveTypeW`, and `GetDiskFreeSpaceExW`.
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsVolumeProbe;

impl WindowsVolumeProbe {
    pub const fn new() -> Self {
        Self
    }
}

impl VolumeProbe for WindowsVolumeProbe {
    fn list_fixed_volumes(&self) -> Result<Vec<VolumeCandidate>, ActionError> {
        #[cfg(windows)]
        {
            win_fs::list_fixed_volumes_windows()
        }
        #[cfg(not(windows))]
        {
            Ok(Vec::new())
        }
    }

    fn available_space(&self, path: &Path) -> Result<u64, ActionError> {
        #[cfg(windows)]
        {
            win_fs::available_space_windows(path)
        }
        #[cfg(not(windows))]
        {
            let _ = path;
            Ok(u64::MAX)
        }
    }
}

/// Configuration for [`QuarantineManager`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineConfig {
    /// OS system volume (defaults to `%SYSTEMDRIVE%` or `"C:"`). Used to pick `ProgramData\DiskPulse\Quarantine`
    /// for same-drive fallback and to avoid dumping secondary-volume junk onto the system drive.
    pub system_drive: String,
    /// Optional preferred secondary drive (e.g. `"D:"`). Defaults to `"D:"` when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_cross_drive: Option<String>,
    /// Explicit cross-drive quarantine root override (e.g. `D:\.DiskPulseQuarantine` or test sandbox).
    /// Note: if this path sits on the SAME drive as the source path, honest mode classification
    /// automatically treats it as `SameDrive` (never falsely claiming cross-drive reclamation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cross_drive_root_override: Option<PathBuf>,
    /// Explicit same-drive quarantine root override (useful for sandbox testing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub same_drive_root_override: Option<PathBuf>,
    /// Number of days before an active item triggers a UI expiry reminder (default: 7).
    pub retention_days: u64,
    /// Extra free-space safety headroom percentage required on cross-drive targets (default: 10%).
    pub free_space_margin_percent: u64,
    /// Destination placement policy (`Auto`, `ForceCrossDrive`, `ForceSameDrive`).
    pub mode_policy: QuarantineModePolicy,
}

impl Default for QuarantineConfig {
    fn default() -> Self {
        let system_drive = std::env::var("SYSTEMDRIVE")
            .ok()
            .and_then(|v| normalize_drive_upper(&v))
            .unwrap_or_else(|| "C:".to_string());
        Self {
            system_drive,
            preferred_cross_drive: Some("D:".to_string()),
            cross_drive_root_override: None,
            same_drive_root_override: None,
            retention_days: DEFAULT_QUARANTINE_RETENTION_DAYS,
            free_space_margin_percent: DEFAULT_FREE_SPACE_MARGIN_PERCENT,
            mode_policy: QuarantineModePolicy::Auto,
        }
    }
}

impl QuarantineConfig {
    pub fn retention_ms(&self) -> i64 {
        let days = i64::try_from(self.retention_days).unwrap_or(i64::MAX / MILLIS_PER_DAY);
        days.saturating_mul(MILLIS_PER_DAY)
    }

    pub fn required_space_with_margin(&self, bytes: u64) -> u64 {
        if bytes == 0 {
            return 0;
        }
        let extra = (bytes as u128)
            .saturating_mul(self.free_space_margin_percent as u128)
            .div_ceil(100);
        let total = (bytes as u128).saturating_add(extra);
        u64::try_from(total).unwrap_or(u64::MAX)
    }
}

/// Destination resolved by dual-mode quarantine placement logic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedQuarantineDestination {
    pub source_volume: String,
    pub destination_volume: String,
    pub quarantine_root: PathBuf,
    pub location_mode: QuarantineLocationMode,
    pub destination_available_bytes: u64,
    pub selection_reason: String,
}

/// Dry-run preview plan produced before executing a quarantine move.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinePlan {
    pub orig_path: String,
    pub canonical_orig_path: String,
    pub destination: ResolvedQuarantineDestination,
    /// Honest physical on-disk bytes (`GetCompressedFileSizeW` on Windows).
    pub size_bytes: u64,
    /// Logical byte sum (used for cross-drive free-space safety check).
    pub logical_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    /// Bytes genuinely reclaimed on the source volume IMMEDIATELY upon moving (`size_bytes` for
    /// `CrossDrive`, strictly `0` for `SameDrive`).
    pub immediate_reclaim_bytes: u64,
    /// Bytes staged on the same volume pending explicit manual purge (`0` for `CrossDrive`,
    /// `size_bytes` for `SameDrive`).
    pub staged_pending_bytes: u64,
    pub retention_days: u64,
    /// When `true`, only unlocked non-reparse direct children of `orig_path` are quarantined.
    #[serde(default)]
    pub children_only: bool,
    /// Number of direct children skipped (e.g. locked by active process or reparse point) in `children_only` mode.
    #[serde(default)]
    pub skipped_children_count: u64,
    /// Non-fatal preflight warnings (e.g. skipped active temp files or truncated lock scan).
    #[serde(default)]
    pub warnings: Vec<String>,
    /// Processes reported by Restart Manager as holding locks on skipped children in `children_only` mode.
    #[serde(default)]
    pub locking_processes: Vec<LockingProcess>,
}

/// Progress phase reported during direct deletion or cross-drive quarantine transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferPhase {
    Copying,
    Deleting,
}

/// Best-effort live transfer/deletion progress snapshot emitted to UI callbacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferProgress {
    pub phase: TransferPhase,
    pub files_done: u64,
    pub bytes_done: u64,
}

/// Dry-run preview plan produced before executing a controlled direct permanent deletion
/// of verified 🟢 Safe rebuildable caches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectDeletePlan {
    pub orig_path: String,
    pub canonical_orig_path: String,
    /// Honest physical on-disk bytes (`GetCompressedFileSizeW` on Windows).
    pub size_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    /// When `true`, only unlocked non-reparse direct children of `orig_path` are deleted.
    #[serde(default)]
    pub children_only: bool,
    /// Number of direct children skipped (e.g. locked or reparse point) in `children_only` mode.
    #[serde(default)]
    pub skipped_children_count: u64,
    #[serde(default)]
    pub warnings: Vec<String>,
    /// Processes reported by Restart Manager as holding locks on skipped children in `children_only` mode.
    #[serde(default)]
    pub locking_processes: Vec<LockingProcess>,
}

/// Result returned after directly and permanently deleting a verified 🟢 Safe cache target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectDeleteReport {
    pub orig_path: String,
    /// Honest physical bytes reclaimed on the source volume.
    pub reclaimed_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub audit_log_id: i64,
    #[serde(default)]
    pub children_only: bool,
    #[serde(default)]
    pub skipped_children_count: u64,
    #[serde(default)]
    pub warnings: Vec<String>,
    /// True when deletion encountered locked/unremovable leftovers and did not complete cleanly.
    #[serde(default)]
    pub partial_failure: bool,
    /// Count of files still left behind on disk when `partial_failure` is true.
    #[serde(default)]
    pub remaining_files: u64,
    /// Physical bytes still left behind on disk when `partial_failure` is true.
    #[serde(default)]
    pub remaining_bytes: u64,
    /// Leftover staging directory path retained on disk when `partial_failure` is true.
    #[serde(default)]
    pub leftover_path: Option<String>,
}

/// Snapshot of a single candidate cross-drive quarantine volume returned by
/// [`QuarantineManager::list_quarantine_volume_snapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineVolumeCandidateSnapshot {
    pub drive: String,
    pub quarantine_root: String,
    pub available_bytes: u64,
}

/// Ordered snapshot of cross-drive quarantine volume candidates plus the same-drive fallback root
/// for a source volume, enabling zero-latency client-side mode/policy projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineVolumeSnapshot {
    pub source_volume: String,
    pub same_drive_root: String,
    pub free_space_margin_percent: u64,
    pub cross_drive_candidates: Vec<QuarantineVolumeCandidateSnapshot>,
}

/// Controls how process lock detection is performed during quarantine / direct delete execution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockCheckMode {
    /// Full upfront Restart Manager scan before touching disk (default for single-target
    /// remediation and deterministic mock tests).
    #[default]
    StrictPreflight,
    /// Fast execution path (CCleaner-style): skips upfront tree-wide Restart Manager scans and
    /// `children_only` bisection storms. Relies on atomic OS rename / exclusive handle probing,
    /// invoking Restart Manager lazily only when an actual lock/access error occurs.
    FastTryAndLazyDiagnose,
}

/// Options controlling [`QuarantineManager::plan_quarantine`] and [`QuarantineManager::quarantine`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineMoveOptions {
    /// Optional explicit Unix epoch ms timestamp (deterministic testing).
    pub now_ms: Option<i64>,
    pub lock_options: LockCheckOptions,
    /// When `true`, only unlocked non-reparse direct children inside `source` are quarantined;
    /// the directory itself (e.g. `%TEMP%` / `%WINDIR%\Temp`) is preserved intact.
    #[serde(default)]
    pub children_only: bool,
    /// Process lock detection strategy (`StrictPreflight` vs `FastTryAndLazyDiagnose`).
    #[serde(default)]
    pub lock_check_mode: LockCheckMode,
}

/// Result returned after successfully moving a target into quarantine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineMoveReport {
    pub item: QuarantineItem,
    pub destination: ResolvedQuarantineDestination,
    /// Honest bytes immediately reclaimed on the source volume (`size_bytes` if CrossDrive, `0` if SameDrive).
    pub immediate_reclaim_bytes: u64,
    /// Honest bytes held in same-drive staging NOT yet reclaimed (`0` if CrossDrive, `size_bytes` if SameDrive).
    pub staged_pending_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub audit_log_id: i64,
    #[serde(default)]
    pub children_only: bool,
    #[serde(default)]
    pub skipped_children_count: u64,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Options controlling [`QuarantineManager::restore`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineRestoreOptions {
    pub now_ms: Option<i64>,
    pub lock_options: LockCheckOptions,
}

/// Result returned after restoring a quarantined item back to its original path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineRestoreReport {
    pub item: QuarantineItem,
    pub restored_at_ms: i64,
    pub audit_log_id: i64,
}

/// Explicit interactive user confirmation token required for permanent quarantine purge.
///
/// Guarantees that no background timer or reminder check can silently delete expired items.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManualPurgeConfirmation {
    pub user_confirmed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_by: Option<String>,
}

impl ManualPurgeConfirmation {
    /// Constructs an explicitly user-confirmed purge approval token.
    pub fn confirmed(confirmed_by: impl Into<String>) -> Self {
        Self {
            user_confirmed: true,
            confirmed_by: Some(confirmed_by.into()),
        }
    }

    /// Constructs an unconfirmed token (always rejected by purge APIs).
    pub fn unconfirmed() -> Self {
        Self {
            user_confirmed: false,
            confirmed_by: None,
        }
    }

    fn ensure_confirmed(&self) -> Result<(), ActionError> {
        if !self.user_confirmed {
            return Err(ActionError::PurgeConfirmationRequired {
                reason: "permanent quarantine purge requires user_confirmed = true (auto-delete is forbidden)".to_string(),
            });
        }
        Ok(())
    }
}

/// Options controlling [`QuarantineManager::purge_item`] and [`QuarantineManager::purge_expired_confirmed`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinePurgeOptions {
    pub now_ms: Option<i64>,
    pub lock_options: LockCheckOptions,
}

/// Result returned after permanently purging a single quarantine item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeItemReport {
    pub item: QuarantineItem,
    pub purged_at_ms: i64,
    /// Bytes newly reclaimed on the **source volume** by this purge (`size_bytes` for `SameDrive`,
    /// `0` for `CrossDrive` because the source volume was already reclaimed at move time, and `0`
    /// if the staged path was already absent on disk).
    pub source_volume_reclaimed_bytes: u64,
    /// Bytes freed on the **quarantine volume** by deleting `staged_path` (`0` if already absent).
    pub quarantine_volume_freed_bytes: u64,
    /// `true` if `staged_path` was already deleted externally before manual purge.
    pub already_missing_on_disk: bool,
    pub audit_log_id: i64,
}

/// Per-item error entry recorded during batch manual purge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeFailure {
    pub id: String,
    pub orig_path: String,
    pub error_code: String,
    pub message: String,
}

/// Aggregate result returned by [`QuarantineManager::purge_expired_confirmed`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchPurgeReport {
    pub checked_at_ms: i64,
    pub purged: Vec<PurgeItemReport>,
    pub failed: Vec<PurgeFailure>,
    pub total_source_volume_reclaimed_bytes: u64,
    pub total_quarantine_volume_freed_bytes: u64,
}

/// Initializes the `quarantine_items` table and indexes on an existing SQLite connection.
pub fn init_quarantine_schema(conn: &Connection) -> Result<(), ActionError> {
    conn.execute_batch(QUARANTINE_ITEMS_SCHEMA_SQL)?;
    Ok(())
}

/// Inserts a new [`QuarantineItem`] row on an existing SQLite connection or transaction.
pub fn insert_quarantine_item_on_conn(
    conn: &Connection,
    item: &QuarantineItem,
) -> Result<(), ActionError> {
    conn.execute(
        "INSERT INTO quarantine_items
         (id, orig_path, staged_path, location_mode, size_bytes, moved_at, expire_at, status)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            &item.id,
            &item.orig_path,
            &item.staged_path,
            item.location_mode.as_str(),
            u64_to_sqlite_nonneg(item.size_bytes),
            item.moved_at,
            item.expire_at,
            item.status.as_str(),
        ],
    )?;
    Ok(())
}

/// Transitions a `quarantine_items` row from `expected_status` to `new_status` atomically.
pub fn transition_quarantine_status_on_conn(
    conn: &Connection,
    id: &str,
    expected_status: QuarantineItemStatus,
    new_status: QuarantineItemStatus,
) -> Result<(), ActionError> {
    let changed = conn.execute(
        "UPDATE quarantine_items SET status = ?1 WHERE id = ?2 AND status = ?3",
        params![new_status.as_str(), id, expected_status.as_str()],
    )?;
    if changed == 0 {
        let current = get_quarantine_item_on_conn(conn, id)?;
        return match current {
            None => Err(ActionError::QuarantineItemNotFound { id: id.to_string() }),
            Some(row) => Err(ActionError::InvalidQuarantineState {
                id: id.to_string(),
                current_status: row.status.as_str().to_string(),
                expected: expected_status.as_str(),
            }),
        };
    }
    Ok(())
}

/// Reads a single [`QuarantineItem`] by ID on an existing SQLite connection.
pub fn get_quarantine_item_on_conn(
    conn: &Connection,
    id: &str,
) -> Result<Option<QuarantineItem>, ActionError> {
    let row = conn
        .query_row(
            "SELECT id, orig_path, staged_path, location_mode, size_bytes, moved_at, expire_at, status
             FROM quarantine_items
             WHERE id = ?1",
            params![id],
            row_to_quarantine_item,
        )
        .optional()?;
    row.transpose()
}

/// SQLite-backed ledger store for `quarantine_items` (co-located with immutable `audit_logs` in `diskpulse.db`).
pub struct QuarantineStore {
    conn: Connection,
}

impl QuarantineStore {
    /// Opens (or creates) `db_path` and initializes both `quarantine_items` and `audit_logs`.
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self, ActionError> {
        let path = db_path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        let store = Self { conn };
        store.configure_and_init(false)?;
        Ok(store)
    }

    /// Opens `diskpulse.db` inside a resolved portable/fallback [`DataDirResolution`].
    pub fn open_in_data_dir(data_dir: &DataDirResolution) -> Result<Self, ActionError> {
        Self::open(data_dir.db_path())
    }

    /// Opens an existing SQLite database in strict read-only mode without creating directories,
    /// creating the database file, switching journal mode, or executing schema DDL.
    /// Returns `Ok(None)` when the database file or `quarantine_items` table does not exist.
    pub fn open_read_only(db_path: impl AsRef<Path>) -> Result<Option<Self>, ActionError> {
        let path = db_path.as_ref();
        if !path.is_file() {
            return Ok(None);
        }
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let has_table: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'quarantine_items' LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if has_table.is_none() {
            return Ok(None);
        }
        Ok(Some(Self { conn }))
    }

    /// Opens an existing `diskpulse.db` inside `data_dir` in strict read-only mode (no writes).
    pub fn open_read_only_in_data_dir(
        data_dir: &DataDirResolution,
    ) -> Result<Option<Self>, ActionError> {
        Self::open_read_only(data_dir.db_path())
    }

    /// Opens an ephemeral in-memory SQLite database initialized with `quarantine_items` & `audit_logs`.
    pub fn open_in_memory() -> Result<Self, ActionError> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.configure_and_init(true)?;
        Ok(store)
    }

    /// Exposes a shared reference to the underlying `rusqlite::Connection`.
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    fn configure_and_init(&self, in_memory: bool) -> Result<(), ActionError> {
        self.conn.busy_timeout(std::time::Duration::from_secs(5))?;
        if !in_memory {
            let _ = self.conn.pragma_update(None, "journal_mode", "WAL");
            self.conn.pragma_update(None, "synchronous", "NORMAL")?;
        }
        self.conn.pragma_update(None, "temp_store", "MEMORY")?;
        init_quarantine_schema(&self.conn)?;
        init_audit_schema(&self.conn)?;
        Ok(())
    }

    /// Fetches a single quarantine item by ID.
    pub fn get(&self, id: &str) -> Result<Option<QuarantineItem>, ActionError> {
        get_quarantine_item_on_conn(&self.conn, id)
    }

    /// Queries quarantine items matching `filter` (ordered newest-first: `moved_at DESC, id DESC`).
    pub fn list(&self, filter: &QuarantineFilter) -> Result<Vec<QuarantineItem>, ActionError> {
        let mut sql = String::from(
            "SELECT id, orig_path, staged_path, location_mode, size_bytes, moved_at, expire_at, status
             FROM quarantine_items",
        );
        let mut clauses: Vec<String> = Vec::new();
        let mut bind_values: Vec<Value> = Vec::new();

        if let Some(status) = filter.status {
            bind_values.push(Value::Text(status.as_str().to_string()));
            clauses.push(format!("status = ?{}", bind_values.len()));
        }
        if let Some(mode) = filter.location_mode {
            bind_values.push(Value::Text(mode.as_str().to_string()));
            clauses.push(format!("location_mode = ?{}", bind_values.len()));
        }
        if let Some(ref vol) = filter.orig_volume {
            if let Some(norm_vol) = normalize_drive_upper(vol) {
                bind_values.push(Value::Text(norm_vol.to_ascii_lowercase()));
                clauses.push(format!(
                    "LOWER(SUBSTR(orig_path, 1, 2)) = ?{}",
                    bind_values.len()
                ));
            }
        }
        if let Some(now_ms) = filter.expired_only_at_ms {
            bind_values.push(Value::Text(
                QuarantineItemStatus::Active.as_str().to_string(),
            ));
            clauses.push(format!("status = ?{}", bind_values.len()));
            bind_values.push(Value::Integer(now_ms));
            clauses.push(format!("expire_at <= ?{}", bind_values.len()));
        }

        if !clauses.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&clauses.join(" AND "));
        }
        sql.push_str(" ORDER BY moved_at DESC, id DESC");

        match (filter.limit, filter.offset) {
            (Some(limit), Some(offset)) => {
                bind_values.push(Value::Integer(i64::try_from(limit).unwrap_or(i64::MAX)));
                let lim_idx = bind_values.len();
                bind_values.push(Value::Integer(i64::try_from(offset).unwrap_or(i64::MAX)));
                let off_idx = bind_values.len();
                sql.push_str(&format!(" LIMIT ?{lim_idx} OFFSET ?{off_idx}"));
            }
            (Some(limit), None) => {
                bind_values.push(Value::Integer(i64::try_from(limit).unwrap_or(i64::MAX)));
                sql.push_str(&format!(" LIMIT ?{}", bind_values.len()));
            }
            (None, Some(offset)) => {
                bind_values.push(Value::Integer(i64::try_from(offset).unwrap_or(i64::MAX)));
                sql.push_str(&format!(" LIMIT -1 OFFSET ?{}", bind_values.len()));
            }
            (None, None) => {}
        }

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(
            rusqlite::params_from_iter(bind_values.iter()),
            row_to_quarantine_item,
        )?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    /// Computes honest dual-mode aggregate metrics across `quarantine_items`.
    pub fn summary(&self, now_ms: Option<i64>) -> Result<QuarantineSummary, ActionError> {
        let now = now_ms.unwrap_or_else(current_epoch_ms);
        let (
            active_count,
            cross_count,
            cross_bytes,
            same_count,
            same_bytes,
            expired_count,
            expired_bytes,
            restored_count,
            purged_count,
            purged_bytes,
        ): (i64, i64, i64, i64, i64, i64, i64, i64, i64, i64) = self.conn.query_row(
            "SELECT
                COALESCE(SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'active' AND location_mode = 'cross_drive' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'active' AND location_mode = 'cross_drive' THEN size_bytes ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'active' AND location_mode = 'same_drive' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'active' AND location_mode = 'same_drive' THEN size_bytes ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'active' AND expire_at <= ?1 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'active' AND expire_at <= ?1 THEN size_bytes ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'restored' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'purged' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'purged' THEN size_bytes ELSE 0 END), 0)
             FROM quarantine_items",
            params![now],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                ))
            },
        )?;

        Ok(QuarantineSummary {
            active_count: sqlite_nonneg_to_u64(active_count, "active_count")?,
            cross_drive_active_count: sqlite_nonneg_to_u64(
                cross_count,
                "cross_drive_active_count",
            )?,
            cross_drive_reclaimed_bytes: sqlite_nonneg_to_u64(
                cross_bytes,
                "cross_drive_reclaimed_bytes",
            )?,
            same_drive_active_count: sqlite_nonneg_to_u64(same_count, "same_drive_active_count")?,
            same_drive_staged_bytes: sqlite_nonneg_to_u64(same_bytes, "same_drive_staged_bytes")?,
            expired_reminder_count: sqlite_nonneg_to_u64(expired_count, "expired_reminder_count")?,
            expired_reminder_bytes: sqlite_nonneg_to_u64(expired_bytes, "expired_reminder_bytes")?,
            restored_count: sqlite_nonneg_to_u64(restored_count, "restored_count")?,
            purged_count: sqlite_nonneg_to_u64(purged_count, "purged_count")?,
            total_purged_bytes: sqlite_nonneg_to_u64(purged_bytes, "total_purged_bytes")?,
        })
    }

    /// Read-only reminder query returning active items whose 7-day observation window has expired.
    ///
    /// Strictly read-only (`&self`): NEVER deletes any files or mutates SQLite rows.
    pub fn list_expired_reminders(
        &self,
        now_ms: Option<i64>,
    ) -> Result<ExpiredQuarantineReminder, ActionError> {
        let checked_at_ms = now_ms.unwrap_or_else(current_epoch_ms);
        let mut stmt = self.conn.prepare(
            "SELECT id, orig_path, staged_path, location_mode, size_bytes, moved_at, expire_at, status
             FROM quarantine_items
             WHERE status = 'active' AND expire_at <= ?1
             ORDER BY expire_at ASC, moved_at ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![checked_at_ms], row_to_quarantine_item)?;
        let mut items = Vec::new();
        let mut total_expired_bytes = 0u64;
        let mut same_drive_reclaimable_bytes = 0u64;
        let mut cross_drive_quarantine_bytes = 0u64;

        for row in rows {
            let item = row??;
            total_expired_bytes = total_expired_bytes.saturating_add(item.size_bytes);
            match item.location_mode {
                QuarantineLocationMode::SameDrive => {
                    same_drive_reclaimable_bytes =
                        same_drive_reclaimable_bytes.saturating_add(item.size_bytes);
                }
                QuarantineLocationMode::CrossDrive => {
                    cross_drive_quarantine_bytes =
                        cross_drive_quarantine_bytes.saturating_add(item.size_bytes);
                }
            }
            items.push(item);
        }

        Ok(ExpiredQuarantineReminder {
            checked_at_ms,
            total_expired_count: items.len(),
            total_expired_bytes,
            same_drive_reclaimable_bytes,
            cross_drive_quarantine_bytes,
            items,
        })
    }

    fn append_audit_best_effort(&self, entry: &NewAuditLog) {
        let _ = append_audit_log_on_conn(&self.conn, entry);
    }
}

/// Dual-mode honest quarantine engine coordinating [`PathGuard`], [`LockInspector`],
/// [`VolumeProbe`], filesystem transfers, `quarantine_items` ledger, and immutable `audit_logs`.
pub struct QuarantineManager<'a, L: LockInspector, V: VolumeProbe> {
    guard: &'a PathGuard,
    lock_inspector: &'a L,
    volume_probe: &'a V,
    config: QuarantineConfig,
}

impl<'a, L: LockInspector, V: VolumeProbe> QuarantineManager<'a, L, V> {
    pub fn new(
        guard: &'a PathGuard,
        lock_inspector: &'a L,
        volume_probe: &'a V,
        config: QuarantineConfig,
    ) -> Self {
        Self {
            guard,
            lock_inspector,
            volume_probe,
            config,
        }
    }

    pub fn config(&self) -> &QuarantineConfig {
        &self.config
    }

    /// Resolves the dual-mode quarantine destination for `source_canonical` and `required_copy_bytes`.
    ///
    /// Invariants:
    /// - Never reports [`QuarantineLocationMode::CrossDrive`] when source and destination resolve
    ///   to the same drive letter.
    /// - Multi-drive machines default to `D:\.DiskPulseQuarantine` (or the largest non-system
    ///   fixed drive with `>= 1.1x` free space).
    /// - Single-drive machines (or when secondary drives lack space) fall back to honest
    ///   same-drive staging (`C:\ProgramData\DiskPulse\Quarantine` on system drive).
    pub fn resolve_destination(
        &self,
        source_canonical: &str,
        required_copy_bytes: u64,
    ) -> Result<ResolvedQuarantineDestination, ActionError> {
        let source_volume =
            extract_drive_upper_str(source_canonical).ok_or_else(|| ActionError::InvalidPath {
                path: source_canonical.to_string(),
                reason: "quarantine requires a local Windows drive path (e.g. C:\\...)".to_string(),
            })?;
        let system_drive =
            normalize_drive_upper(&self.config.system_drive).unwrap_or_else(|| "C:".to_string());
        let required_with_margin = self.config.required_space_with_margin(required_copy_bytes);

        // 1. ForceSameDrive policy: always stage on the same volume.
        if self.config.mode_policy == QuarantineModePolicy::ForceSameDrive {
            let root = self.same_drive_root_for(&source_volume, &system_drive)?;
            return Ok(ResolvedQuarantineDestination {
                source_volume: source_volume.clone(),
                destination_volume: source_volume,
                quarantine_root: root,
                location_mode: QuarantineLocationMode::SameDrive,
                destination_available_bytes: 0,
                selection_reason: "configured for same-drive atomic staging (0 bytes immediately reclaimed until manual purge)".to_string(),
            });
        }

        // 2. Explicit cross_drive_root_override configured.
        if let Some(ref override_root) = self.config.cross_drive_root_override {
            let override_drive = extract_drive_upper_from_path(override_root).ok_or_else(|| {
                ActionError::InvalidPath {
                    path: override_root.display().to_string(),
                    reason: "cross_drive_root_override must be an absolute local drive path"
                        .to_string(),
                }
            })?;

            if override_drive.eq_ignore_ascii_case(&source_volume) {
                if self.config.mode_policy == QuarantineModePolicy::ForceCrossDrive {
                    return Err(ActionError::UnsupportedQuarantineTarget {
                        path: override_root.clone(),
                        reason: format!(
                            "cross_drive_root_override is on the same volume ({source_volume}) as the source; cannot satisfy ForceCrossDrive honestly"
                        ),
                    });
                }
                return Ok(ResolvedQuarantineDestination {
                    source_volume: source_volume.clone(),
                    destination_volume: override_drive,
                    quarantine_root: override_root.clone(),
                    location_mode: QuarantineLocationMode::SameDrive,
                    destination_available_bytes: 0,
                    selection_reason: format!(
                        "quarantine root sits on source volume {source_volume}; honestly classified as same-drive staging"
                    ),
                });
            }

            let available = self.volume_probe.available_space(override_root)?;
            if available >= required_with_margin {
                return Ok(ResolvedQuarantineDestination {
                    source_volume,
                    destination_volume: override_drive.clone(),
                    quarantine_root: override_root.clone(),
                    location_mode: QuarantineLocationMode::CrossDrive,
                    destination_available_bytes: available,
                    selection_reason: format!(
                        "cross-drive quarantine on {override_drive} immediately reclaims source volume space"
                    ),
                });
            }

            if self.config.mode_policy == QuarantineModePolicy::ForceCrossDrive {
                return Err(ActionError::InsufficientSpace {
                    path: override_root.clone(),
                    required_bytes: required_with_margin,
                    available_bytes: available,
                });
            }

            let root = self.same_drive_root_for(&source_volume, &system_drive)?;
            return Ok(ResolvedQuarantineDestination {
                source_volume: source_volume.clone(),
                destination_volume: source_volume,
                quarantine_root: root,
                location_mode: QuarantineLocationMode::SameDrive,
                destination_available_bytes: available,
                selection_reason: format!(
                    "cross-drive target {override_drive} lacks required free space ({available} < {required_with_margin} bytes); fell back to same-drive staging"
                ),
            });
        }

        // 3. Automatic discovery across local fixed volumes.
        let fixed_volumes = self.volume_probe.list_fixed_volumes()?;
        let preferred_drive = self
            .config
            .preferred_cross_drive
            .as_deref()
            .and_then(normalize_drive_upper);

        let mut best_insufficient: Option<(String, u64)> = None;
        let mut eligible: Vec<VolumeCandidate> = Vec::new();

        for vol in fixed_volumes {
            if !vol.is_fixed {
                continue;
            }
            let Some(vol_drive) = normalize_drive_upper(&vol.drive) else {
                continue;
            };
            // Never pick the source volume itself as a cross-drive target.
            if vol_drive.eq_ignore_ascii_case(&source_volume) {
                continue;
            }
            // Never dump non-system volume quarantine data onto the OS system drive unless
            // explicitly requested via `preferred_cross_drive`.
            let explicitly_preferred = preferred_drive
                .as_deref()
                .is_some_and(|pref| pref.eq_ignore_ascii_case(&vol_drive));
            if vol_drive.eq_ignore_ascii_case(&system_drive) && !explicitly_preferred {
                continue;
            }

            if vol.available_bytes >= required_with_margin {
                let mut candidate = vol;
                candidate.drive = vol_drive;
                eligible.push(candidate);
            } else {
                match &best_insufficient {
                    Some((_, best_avail)) if *best_avail >= vol.available_bytes => {}
                    _ => best_insufficient = Some((vol_drive, vol.available_bytes)),
                }
            }
        }

        // Sort eligible candidates: preferred drive first, then D: first, then largest free space, then drive letter.
        eligible.sort_by(|a, b| {
            let a_pref = preferred_drive
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(&a.drive));
            let b_pref = preferred_drive
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(&b.drive));
            b_pref
                .cmp(&a_pref)
                .then_with(|| {
                    b.drive
                        .eq_ignore_ascii_case("D:")
                        .cmp(&a.drive.eq_ignore_ascii_case("D:"))
                })
                .then_with(|| b.available_bytes.cmp(&a.available_bytes))
                .then_with(|| a.drive.cmp(&b.drive))
        });

        if let Some(chosen) = eligible.into_iter().next() {
            let root = chosen.quarantine_root_override.unwrap_or_else(|| {
                PathBuf::from(format!(
                    r"{}\{CROSS_DRIVE_QUARANTINE_DIR_NAME}",
                    chosen.drive
                ))
            });
            // Double-check actual root drive letter in case `quarantine_root_override` points elsewhere.
            let actual_drive =
                extract_drive_upper_from_path(&root).unwrap_or_else(|| chosen.drive.clone());
            if !actual_drive.eq_ignore_ascii_case(&source_volume) {
                return Ok(ResolvedQuarantineDestination {
                    source_volume,
                    destination_volume: actual_drive.clone(),
                    quarantine_root: root,
                    location_mode: QuarantineLocationMode::CrossDrive,
                    destination_available_bytes: chosen.available_bytes,
                    selection_reason: format!(
                        "selected secondary fixed volume {actual_drive} for immediate source-volume space reclamation"
                    ),
                });
            }
        }

        if self.config.mode_policy == QuarantineModePolicy::ForceCrossDrive {
            let (vol, avail) = best_insufficient.unwrap_or_else(|| (source_volume.clone(), 0));
            return Err(ActionError::InsufficientSpace {
                path: PathBuf::from(format!(r"{vol}\{CROSS_DRIVE_QUARANTINE_DIR_NAME}")),
                required_bytes: required_with_margin,
                available_bytes: avail,
            });
        }

        // 4. Honest fallback to same-drive atomic staging.
        let root = self.same_drive_root_for(&source_volume, &system_drive)?;
        let reason = match best_insufficient {
            Some((vol, avail)) => format!(
                "secondary volume {vol} lacks free space ({avail} < {required_with_margin} bytes); fell back to honest same-drive staging on {source_volume}"
            ),
            None => format!(
                "no eligible secondary fixed drive detected; using honest same-drive atomic staging on {source_volume}"
            ),
        };
        Ok(ResolvedQuarantineDestination {
            source_volume: source_volume.clone(),
            destination_volume: source_volume,
            quarantine_root: root,
            location_mode: QuarantineLocationMode::SameDrive,
            destination_available_bytes: 0,
            selection_reason: reason,
        })
    }

    fn same_drive_root_for(
        &self,
        source_volume: &str,
        system_drive: &str,
    ) -> Result<PathBuf, ActionError> {
        if let Some(ref override_root) = self.config.same_drive_root_override {
            let override_drive = extract_drive_upper_from_path(override_root).ok_or_else(|| {
                ActionError::InvalidPath {
                    path: override_root.display().to_string(),
                    reason: "same_drive_root_override must be an absolute local drive path"
                        .to_string(),
                }
            })?;
            if override_drive.eq_ignore_ascii_case(source_volume) {
                return Ok(override_root.clone());
            }
        }

        if source_volume.eq_ignore_ascii_case(system_drive) {
            Ok(PathBuf::from(format!(
                r"{source_volume}\{SAME_DRIVE_SYSTEM_QUARANTINE_SUBDIR}"
            )))
        } else {
            Ok(PathBuf::from(format!(
                r"{source_volume}\{CROSS_DRIVE_QUARANTINE_DIR_NAME}"
            )))
        }
    }

    /// Returns an ordered snapshot of eligible secondary fixed volumes (`drive`, `available_bytes`,
    /// `quarantine_root`) plus the same-drive fallback root for `source_volume`, without walking
    /// any target directory on disk.
    pub fn list_quarantine_volume_snapshot(
        &self,
        source_volume_raw: &str,
    ) -> Result<QuarantineVolumeSnapshot, ActionError> {
        let source_volume =
            normalize_drive_upper(source_volume_raw).ok_or_else(|| ActionError::InvalidPath {
                path: source_volume_raw.to_string(),
                reason: "source volume must be a local drive letter such as 'C:'".to_string(),
            })?;
        let system_drive =
            normalize_drive_upper(&self.config.system_drive).unwrap_or_else(|| "C:".to_string());
        let same_drive_root = self
            .same_drive_root_for(&source_volume, &system_drive)?
            .display()
            .to_string();

        let mut cross_drive_candidates = Vec::new();
        if let Some(ref override_root) = self.config.cross_drive_root_override {
            let override_drive = extract_drive_upper_from_path(override_root).ok_or_else(|| {
                ActionError::InvalidPath {
                    path: override_root.display().to_string(),
                    reason: "cross_drive_root_override must be an absolute local drive path"
                        .to_string(),
                }
            })?;
            if !override_drive.eq_ignore_ascii_case(&source_volume) {
                if let Ok(available_bytes) = self.volume_probe.available_space(override_root) {
                    cross_drive_candidates.push(QuarantineVolumeCandidateSnapshot {
                        drive: override_drive,
                        quarantine_root: override_root.display().to_string(),
                        available_bytes,
                    });
                }
            }
        } else if let Ok(fixed_volumes) = self.volume_probe.list_fixed_volumes() {
            let preferred_drive = self
                .config
                .preferred_cross_drive
                .as_deref()
                .and_then(normalize_drive_upper);
            let mut eligible: Vec<VolumeCandidate> = Vec::new();
            for vol in fixed_volumes {
                if !vol.is_fixed {
                    continue;
                }
                let Some(vol_drive) = normalize_drive_upper(&vol.drive) else {
                    continue;
                };
                if vol_drive.eq_ignore_ascii_case(&source_volume) {
                    continue;
                }
                let explicitly_preferred = preferred_drive
                    .as_deref()
                    .is_some_and(|pref| pref.eq_ignore_ascii_case(&vol_drive));
                if vol_drive.eq_ignore_ascii_case(&system_drive) && !explicitly_preferred {
                    continue;
                }
                let mut candidate = vol;
                candidate.drive = vol_drive;
                eligible.push(candidate);
            }
            eligible.sort_by(|a, b| {
                let a_pref = preferred_drive
                    .as_deref()
                    .is_some_and(|p| p.eq_ignore_ascii_case(&a.drive));
                let b_pref = preferred_drive
                    .as_deref()
                    .is_some_and(|p| p.eq_ignore_ascii_case(&b.drive));
                b_pref
                    .cmp(&a_pref)
                    .then_with(|| {
                        b.drive
                            .eq_ignore_ascii_case("D:")
                            .cmp(&a.drive.eq_ignore_ascii_case("D:"))
                    })
                    .then_with(|| b.available_bytes.cmp(&a.available_bytes))
                    .then_with(|| a.drive.cmp(&b.drive))
            });
            for chosen in eligible {
                let root = chosen.quarantine_root_override.unwrap_or_else(|| {
                    PathBuf::from(format!(
                        r"{}\{CROSS_DRIVE_QUARANTINE_DIR_NAME}",
                        chosen.drive
                    ))
                });
                let actual_drive =
                    extract_drive_upper_from_path(&root).unwrap_or_else(|| chosen.drive.clone());
                if !actual_drive.eq_ignore_ascii_case(&source_volume) {
                    cross_drive_candidates.push(QuarantineVolumeCandidateSnapshot {
                        drive: actual_drive,
                        quarantine_root: root.display().to_string(),
                        available_bytes: chosen.available_bytes,
                    });
                }
            }
        }

        Ok(QuarantineVolumeSnapshot {
            source_volume,
            same_drive_root,
            free_space_margin_percent: self.config.free_space_margin_percent,
            cross_drive_candidates,
        })
    }

    fn try_fallback_to_user_local_same_drive(
        &self,
        canonical_source: &str,
        destination: &mut ResolvedQuarantineDestination,
    ) -> Result<bool, ActionError> {
        if destination.location_mode != QuarantineLocationMode::SameDrive
            || self.config.same_drive_root_override.is_some()
        {
            return Ok(false);
        }
        let system_drive =
            normalize_drive_upper(&self.config.system_drive).unwrap_or_else(|| "C:".to_string());
        let default_system_root = PathBuf::from(format!(
            r"{system_drive}\{SAME_DRIVE_SYSTEM_QUARANTINE_SUBDIR}"
        ));
        if !destination
            .quarantine_root
            .to_string_lossy()
            .eq_ignore_ascii_case(&default_system_root.to_string_lossy())
        {
            return Ok(false);
        }
        let Some(fallback_root) =
            resolve_user_local_same_drive_quarantine_root(&system_drive, None)
        else {
            return Ok(false);
        };
        let mut fallback_dest = destination.clone();
        fallback_dest.quarantine_root = fallback_root;
        fallback_dest.selection_reason = format!(
            "system same-drive quarantine root '{}' denied normal-privilege write; fell back to user-writable same-drive staging (0 bytes immediately reclaimed until manual purge)",
            default_system_root.display()
        );
        validate_not_overlapping_quarantine_root(canonical_source, &fallback_dest.quarantine_root)?;
        ensure_quarantine_root_safe(&fallback_dest)?;
        fs::create_dir_all(&fallback_dest.quarantine_root)?;
        ensure_quarantine_root_safe(&fallback_dest)?;
        *destination = fallback_dest;
        Ok(true)
    }

    fn prepare_quarantine_root_for_write(
        &self,
        canonical_source: &str,
        destination: &mut ResolvedQuarantineDestination,
    ) -> Result<(), ActionError> {
        validate_not_overlapping_quarantine_root(canonical_source, &destination.quarantine_root)?;
        ensure_quarantine_root_safe(destination)?;

        match fs::create_dir_all(&destination.quarantine_root) {
            Ok(()) => {
                // `create_dir_all` succeeds silently when the directory already exists with
                // read-only (RX) permissions for standard users (e.g. created by an admin/helper
                // under `C:\ProgramData`). Verify actual subdirectory-creation permission before
                // committing to this root.
                if matches!(
                    probe_dir_allows_subdir_creation(&destination.quarantine_root),
                    Ok(false)
                ) && self.try_fallback_to_user_local_same_drive(canonical_source, destination)?
                {
                    return Ok(());
                }
                ensure_quarantine_root_safe(destination)?;
                Ok(())
            }
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                if self.try_fallback_to_user_local_same_drive(canonical_source, destination)? {
                    return Ok(());
                }
                Err(ActionError::Io(err))
            }
            Err(err) => Err(ActionError::Io(err)),
        }
    }

    fn has_cross_drive_candidate(&self, canonical_source: &str) -> bool {
        if self.config.mode_policy == QuarantineModePolicy::ForceSameDrive {
            return false;
        }
        let Some(source_vol) = extract_drive_upper_str(canonical_source) else {
            return false;
        };
        self.list_quarantine_volume_snapshot(&source_vol)
            .map(|snap| !snap.cross_drive_candidates.is_empty())
            .unwrap_or(false)
    }

    fn diagnose_lock_on_io_error(
        &self,
        source: &Path,
        io_err: std::io::Error,
        lock_options: &LockCheckOptions,
    ) -> ActionError {
        if is_lock_or_access_io_error(&io_err) {
            if let Ok(report) = self.lock_inspector.inspect_path(source, lock_options) {
                if let Err(lock_err) = report.ensure_unlocked() {
                    return lock_err;
                }
            }
        }
        ActionError::Io(io_err)
    }

    fn diagnose_children_only_all_locked(
        &self,
        source: &Path,
        sample_failed: &[PathBuf],
        lock_options: &LockCheckOptions,
    ) -> Vec<LockingProcess> {
        let mut cap_opts = lock_options.clone();
        cap_opts.max_files = cap_opts.max_files.min(64);
        let mut sample_files = Vec::new();
        for child in sample_failed.iter().take(8) {
            if sample_files.len() >= cap_opts.max_files {
                break;
            }
            if let Ok((files, _)) = collect_files_for_lock_check(child, &cap_opts) {
                for f in files {
                    if sample_files.len() >= cap_opts.max_files {
                        break;
                    }
                    sample_files.push(f);
                }
            }
        }
        if sample_files.is_empty() {
            return Vec::new();
        }
        self.lock_inspector
            .inspect_files(source, &sample_files, &cap_opts)
            .map(|r| r.processes)
            .unwrap_or_default()
    }

    /// Runs full preflight (blacklist + reparse guard + Restart Manager + size measurement +
    /// dual-mode destination resolution) without touching disk or SQLite.
    pub fn plan_quarantine(
        &self,
        source: &Path,
        options: &QuarantineMoveOptions,
    ) -> Result<QuarantinePlan, ActionError> {
        let canonical = self
            .guard
            .ensure_delete_scope_allowed_on_disk(source, options.children_only)?;
        if options.children_only {
            return self.plan_quarantine_children(source, &canonical, options);
        }

        let stats = inspect_quarantine_source_light(source)?;

        let lock_report = self
            .lock_inspector
            .inspect_path(source, &options.lock_options)?;
        lock_report.ensure_unlocked()?;

        let mut warnings = Vec::new();
        if lock_report.truncated {
            warnings.push(format!(
                "占用检查已达到扫描上限（已核验 {} 个文件），更深或超出上限的子项未全量检测；若移动过程中遇到占用将自动中止并回滚。",
                lock_report.scanned_file_count
            ));
        }

        let copy_budget = stats.physical_bytes.max(stats.logical_bytes);
        let destination = self.resolve_destination(&canonical, copy_budget)?;
        validate_not_overlapping_quarantine_root(&canonical, &destination.quarantine_root)?;

        let (immediate_reclaim_bytes, staged_pending_bytes) =
            honest_reclaim_split(destination.location_mode, stats.physical_bytes);

        Ok(QuarantinePlan {
            orig_path: normalize_display_path(source),
            canonical_orig_path: canonical,
            destination,
            size_bytes: stats.physical_bytes,
            logical_bytes: stats.logical_bytes,
            file_count: stats.file_count,
            dir_count: stats.dir_count,
            immediate_reclaim_bytes,
            staged_pending_bytes,
            retention_days: self.config.retention_days,
            children_only: false,
            skipped_children_count: 0,
            warnings,
            locking_processes: Vec::new(),
        })
    }

    fn plan_quarantine_children(
        &self,
        source: &Path,
        canonical: &str,
        options: &QuarantineMoveOptions,
    ) -> Result<QuarantinePlan, ActionError> {
        let scan = self.inspect_children_only_candidates(source, &options.lock_options, false)?;
        let copy_budget = scan.total_physical_bytes.max(scan.total_logical_bytes);
        let destination = self.resolve_destination(canonical, copy_budget)?;
        validate_not_overlapping_quarantine_root(canonical, &destination.quarantine_root)?;
        ensure_quarantine_root_safe(&destination)?;

        let (immediate_reclaim_bytes, staged_pending_bytes) =
            honest_reclaim_split(destination.location_mode, scan.total_physical_bytes);

        Ok(QuarantinePlan {
            orig_path: normalize_display_path(source),
            canonical_orig_path: canonical.to_string(),
            destination,
            size_bytes: scan.total_physical_bytes,
            logical_bytes: scan.total_logical_bytes,
            file_count: scan.total_file_count,
            dir_count: scan.total_dir_count,
            immediate_reclaim_bytes,
            staged_pending_bytes,
            retention_days: self.config.retention_days,
            children_only: true,
            skipped_children_count: scan.skipped_count,
            warnings: scan.warnings,
            locking_processes: scan.locking_processes,
        })
    }

    fn inspect_children_only_candidates(
        &self,
        source: &Path,
        lock_options: &LockCheckOptions,
        collect_file_lengths: bool,
    ) -> Result<ChildrenOnlyScan, ActionError> {
        let root_meta = fs::symlink_metadata(source).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                ActionError::PathNotFound {
                    path: source.to_path_buf(),
                }
            } else {
                ActionError::Io(err)
            }
        })?;
        if is_metadata_reparse_point(&root_meta) {
            return Err(ActionError::UnsupportedQuarantineTarget {
                path: source.to_path_buf(),
                reason: "reparse points (Junctions, symbolic links, or cloud placeholders) cannot be cleaned via children_only quarantine".to_string(),
            });
        }
        if !root_meta.is_dir() {
            return Err(ActionError::UnsupportedQuarantineTarget {
                path: source.to_path_buf(),
                reason: "children_only quarantine requires an existing directory".to_string(),
            });
        }

        struct PendingChild {
            path: PathBuf,
            name: String,
            stats: TreeStats,
            file_range: (usize, usize),
        }

        let mut pending: Vec<PendingChild> = Vec::new();
        let mut all_files: Vec<PathBuf> = Vec::new();
        let mut skipped_locked = 0u64;
        let mut skipped_other = 0u64;
        let mut truncated_any = false;

        // Pass 1: enumerate direct children, enforce guardrails, gather sizes and concrete file
        // paths without opening per-child Restart Manager sessions (REV-R1-032).
        for entry_res in fs::read_dir(source)? {
            let entry = match entry_res {
                Ok(e) => e,
                Err(_) => {
                    skipped_other = skipped_other.saturating_add(1);
                    continue;
                }
            };
            let child_path = entry.path();
            let Some(child_name) = entry.file_name().to_str().map(str::to_string) else {
                skipped_other = skipped_other.saturating_add(1);
                continue;
            };
            if child_name.is_empty() {
                continue;
            }
            if self
                .guard
                .ensure_delete_allowed_on_disk(&child_path)
                .is_err()
            {
                skipped_other = skipped_other.saturating_add(1);
                continue;
            }
            let stats = match inspect_quarantine_source_inner(&child_path, collect_file_lengths) {
                Ok(s) => s,
                Err(_) => {
                    skipped_other = skipped_other.saturating_add(1);
                    continue;
                }
            };
            let start = all_files.len();
            match collect_files_for_lock_check(&child_path, lock_options) {
                Ok((files, truncated)) => {
                    if truncated {
                        truncated_any = true;
                    }
                    all_files.extend(files);
                }
                Err(_) => {
                    skipped_locked = skipped_locked.saturating_add(1);
                    continue;
                }
            }
            let end = all_files.len();
            pending.push(PendingChild {
                path: child_path,
                name: child_name,
                stats,
                file_range: (start, end),
            });
        }

        // Pass 2: run ONE batched Restart Manager session over all collected child files.
        // Fast path (no locks): 1 session total instead of O(N) sessions!
        // Slow path (some locks): binary bisection identifies exact locked children in O(K log N).
        let mut is_locked_child = vec![false; pending.len()];
        let mut locking_processes: Vec<LockingProcess> = Vec::new();
        if !all_files.is_empty() {
            match self
                .lock_inspector
                .inspect_files(source, &all_files, lock_options)
            {
                Ok(report) if !report.is_locked() => {}
                Ok(report) => {
                    merge_unique_locking_processes(&mut locking_processes, report.processes);
                    let ranges: Vec<(usize, usize)> =
                        pending.iter().map(|c| c.file_range).collect();
                    identify_locked_children_by_bisection(
                        self.lock_inspector,
                        source,
                        &all_files,
                        &ranges,
                        0,
                        pending.len(),
                        lock_options,
                        &mut is_locked_child,
                        &mut locking_processes,
                    );
                }
                Err(_) => {
                    let ranges: Vec<(usize, usize)> =
                        pending.iter().map(|c| c.file_range).collect();
                    identify_locked_children_by_bisection(
                        self.lock_inspector,
                        source,
                        &all_files,
                        &ranges,
                        0,
                        pending.len(),
                        lock_options,
                        &mut is_locked_child,
                        &mut locking_processes,
                    );
                }
            }
        }

        let mut candidates = Vec::with_capacity(pending.len());
        let mut total_physical_bytes = 0u64;
        let mut total_logical_bytes = 0u64;
        let mut total_file_count = 0u64;
        let mut total_dir_count = 0u64;

        for (idx, child) in pending.into_iter().enumerate() {
            if is_locked_child[idx] {
                skipped_locked = skipped_locked.saturating_add(1);
                continue;
            }
            total_physical_bytes = total_physical_bytes.saturating_add(child.stats.physical_bytes);
            total_logical_bytes = total_logical_bytes.saturating_add(child.stats.logical_bytes);
            total_file_count = total_file_count.saturating_add(child.stats.file_count);
            total_dir_count = total_dir_count.saturating_add(child.stats.dir_count);
            candidates.push(ChildQuarantineCandidate {
                path: child.path,
                name: child.name,
                stats: child.stats,
            });
        }

        let skipped_count = skipped_locked.saturating_add(skipped_other);
        let mut warnings = Vec::new();
        if skipped_locked > 0 {
            warnings.push(format!(
                "已自动跳过 {skipped_locked} 个正被进程占用的活跃临时子项，源目录本体将保持完整。"
            ));
        }
        if skipped_other > 0 {
            warnings.push(format!(
                "已自动跳过 {skipped_other} 个受保护、重解析点或无权访问的子项。"
            ));
        }
        if truncated_any {
            warnings.push(
                "部分子目录占用检查达到深度/数量上限；执行时如遇实时占用将自动跳过该子项。"
                    .to_string(),
            );
        }

        Ok(ChildrenOnlyScan {
            candidates,
            total_physical_bytes,
            total_logical_bytes,
            total_file_count,
            total_dir_count,
            skipped_count,
            warnings,
            locking_processes,
        })
    }
}

fn merge_unique_locking_processes(dst: &mut Vec<LockingProcess>, incoming: Vec<LockingProcess>) {
    for proc in incoming {
        let exists = dst.iter().any(|existing| {
            existing.pid == proc.pid
                && existing.process_start_time_100ns == proc.process_start_time_100ns
        });
        if !exists {
            dst.push(proc);
        }
    }
}

/// Binary-bisects a batch of candidate children to pinpoint which individual children contain
/// locked files in `O(K log N)` Restart Manager sessions instead of `O(N)` per-child sessions.
#[allow(clippy::too_many_arguments)]
fn identify_locked_children_by_bisection(
    lock_inspector: &dyn LockInspector,
    root_source: &Path,
    all_files: &[PathBuf],
    ranges: &[(usize, usize)],
    lo: usize,
    hi: usize,
    lock_options: &LockCheckOptions,
    locked_out: &mut [bool],
    locking_processes_out: &mut Vec<LockingProcess>,
) {
    if lo >= hi {
        return;
    }
    if hi - lo == 1 {
        let (start, end) = ranges[lo];
        if start < end {
            locked_out[lo] = true;
        }
        return;
    }

    let mid = lo + (hi - lo) / 2;
    let left_start = ranges[lo].0;
    let left_end = ranges[mid - 1].1;
    if left_start < left_end {
        let left_locked = match lock_inspector.inspect_files(
            root_source,
            &all_files[left_start..left_end],
            lock_options,
        ) {
            Ok(rep) => {
                let locked = rep.is_locked();
                if locked {
                    merge_unique_locking_processes(locking_processes_out, rep.processes);
                }
                locked
            }
            Err(_) => true,
        };
        if left_locked {
            identify_locked_children_by_bisection(
                lock_inspector,
                root_source,
                all_files,
                ranges,
                lo,
                mid,
                lock_options,
                locked_out,
                locking_processes_out,
            );
        }
    }

    let right_start = ranges[mid].0;
    let right_end = ranges[hi - 1].1;
    if right_start < right_end {
        let right_locked = match lock_inspector.inspect_files(
            root_source,
            &all_files[right_start..right_end],
            lock_options,
        ) {
            Ok(rep) => {
                let locked = rep.is_locked();
                if locked {
                    merge_unique_locking_processes(locking_processes_out, rep.processes);
                }
                locked
            }
            Err(_) => true,
        };
        if right_locked {
            identify_locked_children_by_bisection(
                lock_inspector,
                root_source,
                all_files,
                ranges,
                mid,
                hi,
                lock_options,
                locked_out,
                locking_processes_out,
            );
        }
    }
}

impl<'a, L: LockInspector, V: VolumeProbe> QuarantineManager<'a, L, V> {
    /// Runs full preflight for controlled direct permanent deletion of a verified safe cache target
    /// (blacklist + reparse guard + Restart Manager + exact size measurement) without touching disk,
    /// SQLite, or any secondary quarantine volume.
    pub fn plan_direct_delete(
        &self,
        source: &Path,
        options: &QuarantineMoveOptions,
    ) -> Result<DirectDeletePlan, ActionError> {
        let canonical = self
            .guard
            .ensure_delete_scope_allowed_on_disk(source, options.children_only)?;
        if options.children_only {
            let scan =
                self.inspect_children_only_candidates(source, &options.lock_options, false)?;
            return Ok(DirectDeletePlan {
                orig_path: normalize_display_path(source),
                canonical_orig_path: canonical,
                size_bytes: scan.total_physical_bytes,
                logical_bytes: scan.total_logical_bytes,
                file_count: scan.total_file_count,
                dir_count: scan.total_dir_count,
                children_only: true,
                skipped_children_count: scan.skipped_count,
                warnings: scan.warnings,
                locking_processes: scan.locking_processes,
            });
        }

        let stats = inspect_quarantine_source_light(source)?;
        let lock_report = self
            .lock_inspector
            .inspect_path(source, &options.lock_options)?;
        lock_report.ensure_unlocked()?;

        let mut warnings = Vec::new();
        if lock_report.truncated {
            warnings.push(format!(
                "占用检查已达到扫描上限（已核验 {} 个文件），更深或超出上限的子项未全量检测；若删除前遇到占用将自动中止。",
                lock_report.scanned_file_count
            ));
        }

        Ok(DirectDeletePlan {
            orig_path: normalize_display_path(source),
            canonical_orig_path: canonical,
            size_bytes: stats.physical_bytes,
            logical_bytes: stats.logical_bytes,
            file_count: stats.file_count,
            dir_count: stats.dir_count,
            children_only: false,
            skipped_children_count: 0,
            warnings,
            locking_processes: Vec::new(),
        })
    }

    /// Directly and permanently deletes a verified safe rebuildable cache target without copying
    /// into quarantine, while strictly enforcing [`PathGuard`], Restart Manager lock checks,
    /// `children_only` root preservation, and immutable `audit_logs` persistence.
    pub fn direct_delete(
        &self,
        store: &mut QuarantineStore,
        source: &Path,
        options: &QuarantineMoveOptions,
    ) -> Result<DirectDeleteReport, ActionError> {
        self.direct_delete_with_progress(store, source, options, |_| {})
    }

    /// Variant of [`Self::direct_delete`] that streams live deletion progress to `on_progress`.
    pub fn direct_delete_with_progress<F>(
        &self,
        store: &mut QuarantineStore,
        source: &Path,
        options: &QuarantineMoveOptions,
        on_progress: F,
    ) -> Result<DirectDeleteReport, ActionError>
    where
        F: Fn(TransferProgress) + Sync,
    {
        self.direct_delete_inner(store, source, options, None, &on_progress, None)
    }

    /// Variant of [`Self::direct_delete`] emitting rich [`ActionProgress`] events and honoring
    /// cooperative [`CancelToken`] (cancellable during `preflight`, and at child boundaries in
    /// `children_only` mode; whole-directory deletion becomes non-cancellable once `deleting` begins).
    pub fn direct_delete_with_action_progress_and_cancel<F>(
        &self,
        store: &mut QuarantineStore,
        source: &Path,
        options: &QuarantineMoveOptions,
        cancel: Option<&CancelToken>,
        on_action_progress: F,
    ) -> Result<DirectDeleteReport, ActionError>
    where
        F: Fn(ActionProgress) + Sync,
    {
        self.direct_delete_inner(
            store,
            source,
            options,
            cancel,
            &|_| {},
            Some(&on_action_progress),
        )
    }

    fn direct_delete_inner<F>(
        &self,
        store: &mut QuarantineStore,
        source: &Path,
        options: &QuarantineMoveOptions,
        cancel: Option<&CancelToken>,
        on_progress: &F,
        on_action_progress: Option<&(dyn Fn(ActionProgress) + Sync)>,
    ) -> Result<DirectDeleteReport, ActionError>
    where
        F: Fn(TransferProgress) + Sync,
    {
        let emit_action = |ev: ActionProgress| {
            if let Some(cb) = on_action_progress {
                cb(ev);
            }
        };
        if cancel.is_some_and(CancelToken::is_cancelled) {
            emit_action(ActionProgress {
                phase: "cancelled".to_string(),
                phase_label: "清理在预检前已取消，源目录保持完整".to_string(),
                files_done: 0,
                files_total: None,
                bytes_done: 0,
                bytes_total: None,
                percent: None,
                cancellable: false,
                current_item: None,
            });
            return Err(ActionError::Cancelled {
                phase: "preflight".to_string(),
                message: "清理在预检前已取消，源目录保持完整".to_string(),
            });
        }
        emit_action(ActionProgress {
            phase: "preflight".to_string(),
            phase_label: "正在执行安全预检与占用检查".to_string(),
            files_done: 0,
            files_total: None,
            bytes_done: 0,
            bytes_total: None,
            percent: None,
            cancellable: true,
            current_item: None,
        });

        let deleted_at = options.now_ms.unwrap_or_else(current_epoch_ms);

        // 1. Hardcoded OS blacklist, on-disk symlink/Junction alias check, and system-dir
        //    children_only scope enforcement (R2-006).
        if let Err(err) = self
            .guard
            .ensure_delete_scope_allowed_on_disk(source, options.children_only)
        {
            store.append_audit_best_effort(
                &NewAuditLog::failure(
                    AuditActionType::GuardBlocked,
                    source.display().to_string(),
                    err.to_string(),
                )
                .with_created_at(deleted_at),
            );
            return Err(err);
        }

        if options.children_only {
            return self.direct_delete_children_only(
                store,
                source,
                options,
                deleted_at,
                cancel,
                on_progress,
                on_action_progress,
            );
        }

        if options.lock_check_mode == LockCheckMode::FastTryAndLazyDiagnose {
            return self.direct_delete_fast_whole_dir(
                store,
                source,
                options,
                deleted_at,
                cancel,
                on_progress,
                on_action_progress,
            );
        }

        // 2. Existence, reparse-point safety, and exact physical/logical measurement.
        let stats = inspect_quarantine_source_light(source)?;
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "preflight".to_string(),
                message: "清理在预检阶段已取消，源目录保持完整".to_string(),
            });
        }

        // 3. Restart Manager process lock detection.
        let lock_report = self
            .lock_inspector
            .inspect_path(source, &options.lock_options)?;
        if let Err(err) = lock_report.ensure_unlocked() {
            store.append_audit_best_effort(
                &NewAuditLog::failure(
                    AuditActionType::LockCheckBlocked,
                    source.display().to_string(),
                    err.to_string(),
                )
                .with_created_at(deleted_at),
            );
            return Err(err);
        }
        let mut warnings = Vec::new();
        if lock_report.truncated {
            warnings.push(format!(
                "占用检查已达到扫描上限（已核验 {} 个文件）。",
                lock_report.scanned_file_count
            ));
        }

        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "preflight".to_string(),
                message: "清理在删除前已取消，源目录保持完整".to_string(),
            });
        }

        emit_action(ActionProgress {
            phase: "deleting".to_string(),
            phase_label: "正在安全清理目标文件（不可中断）".to_string(),
            files_done: 0,
            files_total: Some(stats.file_count),
            bytes_done: 0,
            bytes_total: Some(stats.physical_bytes),
            percent: Some(0),
            cancellable: false,
            current_item: None,
        });

        // 4. Atomically rename source to sibling `.diskpulse_deleting_<id>` first so a late lock
        // error fails fast without leaving the target half-deleted.
        let op_id = generate_quarantine_id(deleted_at);
        let deleting_sibling = build_sibling_temp_path(source, "diskpulse_deleting", &op_id)?;
        if let Err(err) = fs::rename(source, &deleting_sibling) {
            store.append_audit_best_effort(
                &NewAuditLog::failure(
                    AuditActionType::DirectDelete,
                    source.display().to_string(),
                    format!("direct delete rename failed: {err}"),
                )
                .with_created_at(deleted_at),
            );
            return Err(ActionError::Io(err));
        }

        let bridged_progress = |tp: TransferProgress| {
            on_progress(tp);
            if let Some(cb) = on_action_progress {
                let pct = tp
                    .bytes_done
                    .saturating_mul(100)
                    .checked_div(stats.physical_bytes)
                    .or_else(|| {
                        tp.files_done
                            .saturating_mul(100)
                            .checked_div(stats.file_count)
                    })
                    .map(|v| v.min(100) as u8);
                cb(ActionProgress {
                    phase: "deleting".to_string(),
                    phase_label: "正在安全清理目标文件（不可中断）".to_string(),
                    files_done: tp.files_done,
                    files_total: Some(stats.file_count),
                    bytes_done: tp.bytes_done,
                    bytes_total: Some(stats.physical_bytes),
                    percent: pct,
                    cancellable: false,
                    current_item: None,
                });
            }
        };

        let (reclaimed_bytes, partial_failure, remaining_files, remaining_bytes, leftover_path) =
            match remove_path_cleanly_parallel(&deleting_sibling, &bridged_progress) {
                Ok(()) => (stats.physical_bytes, false, 0, 0, None),
                Err(err) => {
                    let rem_stats = inspect_quarantine_source_light(&deleting_sibling).ok();
                    let rem_bytes = rem_stats
                        .as_ref()
                        .map(|s| s.physical_bytes)
                        .unwrap_or(stats.physical_bytes);
                    let rem_files = rem_stats
                        .as_ref()
                        .map(|s| s.file_count)
                        .unwrap_or(stats.file_count.max(1));
                    let partial_reclaimed = stats.physical_bytes.saturating_sub(rem_bytes);
                    let leftover_str = normalize_display_path(&deleting_sibling);
                    warnings.push(format!(
                        "仅完成部分清理，暂存目录 '{}' 中仍有 {} 个文件（{} 字节）被进程占用未完全删除（请关闭相关进程后清理残余）：{err}",
                        leftover_str, rem_files, rem_bytes
                    ));
                    (
                        partial_reclaimed,
                        true,
                        rem_files,
                        rem_bytes,
                        Some(leftover_str),
                    )
                }
            };

        let orig_path = normalize_display_path(source);
        let detail = if partial_failure {
            format!(
                "partially deleted safe cache '{}' ({} files scanned, {} remaining in '{}'); {} bytes immediately reclaimed",
                orig_path,
                stats.file_count,
                remaining_files,
                leftover_path.as_deref().unwrap_or(""),
                reclaimed_bytes
            )
        } else {
            format!(
                "directly deleted safe cache '{}' ({} files, {} dirs); {} bytes immediately reclaimed",
                orig_path, stats.file_count, stats.dir_count, reclaimed_bytes
            )
        };

        let audit_record = if partial_failure {
            NewAuditLog::failure(AuditActionType::DirectDelete, &orig_path, detail)
                .with_reclaimed_bytes(reclaimed_bytes)
                .with_created_at(deleted_at)
        } else {
            NewAuditLog::success(
                AuditActionType::DirectDelete,
                &orig_path,
                detail,
                reclaimed_bytes,
            )
            .with_created_at(deleted_at)
        };
        let audit_entry = append_audit_log_on_conn(&store.conn, &audit_record)?;

        emit_action(ActionProgress {
            phase: if partial_failure { "partial" } else { "done" }.to_string(),
            phase_label: if partial_failure {
                "部分缓存已清理，仍有占用残余未删除".to_string()
            } else {
                "直接清理已完成".to_string()
            },
            files_done: stats.file_count.saturating_sub(remaining_files),
            files_total: Some(stats.file_count),
            bytes_done: reclaimed_bytes,
            bytes_total: Some(stats.physical_bytes),
            percent: Some(100),
            cancellable: false,
            current_item: None,
        });

        Ok(DirectDeleteReport {
            orig_path,
            reclaimed_bytes,
            file_count: stats.file_count.saturating_sub(remaining_files),
            dir_count: stats.dir_count,
            audit_log_id: audit_entry.id,
            children_only: false,
            skipped_children_count: 0,
            warnings,
            partial_failure,
            remaining_files,
            remaining_bytes,
            leftover_path,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn direct_delete_fast_whole_dir<F>(
        &self,
        store: &mut QuarantineStore,
        source: &Path,
        options: &QuarantineMoveOptions,
        deleted_at: i64,
        cancel: Option<&CancelToken>,
        on_progress: &F,
        on_action_progress: Option<&(dyn Fn(ActionProgress) + Sync)>,
    ) -> Result<DirectDeleteReport, ActionError>
    where
        F: Fn(TransferProgress) + Sync,
    {
        let emit_action = |ev: ActionProgress| {
            if let Some(cb) = on_action_progress {
                cb(ev);
            }
        };
        let root_meta = fs::symlink_metadata(source).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                ActionError::PathNotFound {
                    path: source.to_path_buf(),
                }
            } else {
                ActionError::Io(err)
            }
        })?;
        if !is_reparse_entry_allowed(source, &root_meta, ReparseOperation::Quarantine) {
            return Err(ActionError::UnsupportedQuarantineTarget {
                path: source.to_path_buf(),
                reason: "reparse points (Junctions, symbolic links, or cloud placeholders) cannot be directly deleted"
                    .to_string(),
            });
        }
        if !root_meta.is_file() && !root_meta.is_dir() {
            return Err(ActionError::UnsupportedQuarantineTarget {
                path: source.to_path_buf(),
                reason: "direct delete target must be a regular file or directory".to_string(),
            });
        }
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "preflight".to_string(),
                message: "清理在删除前已取消，源目录保持完整".to_string(),
            });
        }

        if root_meta.is_file() {
            if let Err(io_err) = probe_file_unlocked_fast(source) {
                let err = self.diagnose_lock_on_io_error(source, io_err, &options.lock_options);
                let action_type = if matches!(err, ActionError::LockedByProcesses { .. }) {
                    AuditActionType::LockCheckBlocked
                } else {
                    AuditActionType::DirectDelete
                };
                store.append_audit_best_effort(
                    &NewAuditLog::failure(
                        action_type,
                        source.display().to_string(),
                        err.to_string(),
                    )
                    .with_created_at(deleted_at),
                );
                return Err(err);
            }
        }

        emit_action(ActionProgress {
            phase: "deleting".to_string(),
            phase_label: "正在安全清理目标文件（不可中断）".to_string(),
            files_done: 0,
            files_total: None,
            bytes_done: 0,
            bytes_total: None,
            percent: None,
            cancellable: false,
            current_item: None,
        });

        let op_id = generate_quarantine_id(deleted_at);
        let deleting_sibling = build_sibling_temp_path(source, "diskpulse_deleting", &op_id)?;
        if let Err(io_err) = fs::rename(source, &deleting_sibling) {
            let err = self.diagnose_lock_on_io_error(source, io_err, &options.lock_options);
            let action_type = if matches!(err, ActionError::LockedByProcesses { .. }) {
                AuditActionType::LockCheckBlocked
            } else {
                AuditActionType::DirectDelete
            };
            store.append_audit_best_effort(
                &NewAuditLog::failure(
                    action_type,
                    source.display().to_string(),
                    format!("direct delete rename failed: {err}"),
                )
                .with_created_at(deleted_at),
            );
            return Err(err);
        }

        let bridged_progress = |tp: TransferProgress| {
            on_progress(tp);
            if let Some(cb) = on_action_progress {
                cb(ActionProgress {
                    phase: "deleting".to_string(),
                    phase_label: "正在安全清理目标文件（不可中断）".to_string(),
                    files_done: tp.files_done,
                    files_total: None,
                    bytes_done: tp.bytes_done,
                    bytes_total: None,
                    percent: None,
                    cancellable: false,
                    current_item: None,
                });
            }
        };

        let mut warnings = Vec::new();
        let (
            reclaimed_bytes,
            file_count,
            dir_count,
            partial_failure,
            remaining_files,
            remaining_bytes,
            leftover_path,
        ) = match remove_path_cleanly_parallel_with_stats(&deleting_sibling, &bridged_progress) {
            Ok(del_stats) => (
                del_stats.bytes_deleted,
                del_stats.files_deleted,
                del_stats.dirs_deleted,
                false,
                0,
                0,
                None,
            ),
            Err((del_stats, err)) => {
                let rem_stats = inspect_quarantine_source_light(&deleting_sibling).ok();
                let rem_files = rem_stats.as_ref().map(|s| s.file_count).unwrap_or(1);
                let rem_bytes = rem_stats.as_ref().map(|s| s.physical_bytes).unwrap_or(0);
                let leftover_str = normalize_display_path(&deleting_sibling);
                warnings.push(format!(
                    "仅完成部分清理，暂存目录 '{}' 中仍有 {} 个文件（{} 字节）被进程占用未完全删除（请关闭相关进程后清理残余）：{err}",
                    leftover_str, rem_files, rem_bytes
                ));
                (
                    del_stats.bytes_deleted,
                    del_stats.files_deleted,
                    del_stats.dirs_deleted,
                    true,
                    rem_files,
                    rem_bytes,
                    Some(leftover_str),
                )
            }
        };

        let orig_path = normalize_display_path(source);
        let detail = if partial_failure {
            format!(
                "partially deleted safe cache '{}' ({} files deleted, {} remaining in '{}'); {} bytes immediately reclaimed",
                orig_path,
                file_count,
                remaining_files,
                leftover_path.as_deref().unwrap_or(""),
                reclaimed_bytes
            )
        } else {
            format!(
                "directly deleted safe cache '{}' ({} files, {} dirs); {} bytes immediately reclaimed",
                orig_path, file_count, dir_count, reclaimed_bytes
            )
        };

        let audit_record = if partial_failure {
            NewAuditLog::failure(AuditActionType::DirectDelete, &orig_path, detail)
                .with_reclaimed_bytes(reclaimed_bytes)
                .with_created_at(deleted_at)
        } else {
            NewAuditLog::success(
                AuditActionType::DirectDelete,
                &orig_path,
                detail,
                reclaimed_bytes,
            )
            .with_created_at(deleted_at)
        };
        let audit_entry = append_audit_log_on_conn(&store.conn, &audit_record)?;

        emit_action(ActionProgress {
            phase: if partial_failure { "partial" } else { "done" }.to_string(),
            phase_label: if partial_failure {
                "部分缓存已清理，仍有占用残余未删除".to_string()
            } else {
                "直接清理已完成".to_string()
            },
            files_done: file_count,
            files_total: Some(file_count.saturating_add(remaining_files)),
            bytes_done: reclaimed_bytes,
            bytes_total: Some(reclaimed_bytes.saturating_add(remaining_bytes)),
            percent: Some(100),
            cancellable: false,
            current_item: None,
        });

        Ok(DirectDeleteReport {
            orig_path,
            reclaimed_bytes,
            file_count,
            dir_count,
            audit_log_id: audit_entry.id,
            children_only: false,
            skipped_children_count: 0,
            warnings,
            partial_failure,
            remaining_files,
            remaining_bytes,
            leftover_path,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn direct_delete_children_only_fast<F>(
        &self,
        store: &mut QuarantineStore,
        source: &Path,
        options: &QuarantineMoveOptions,
        deleted_at: i64,
        cancel: Option<&CancelToken>,
        on_progress: &F,
        on_action_progress: Option<&(dyn Fn(ActionProgress) + Sync)>,
    ) -> Result<DirectDeleteReport, ActionError>
    where
        F: Fn(TransferProgress) + Sync,
    {
        let (children, initial_skipped) = self.enumerate_children_only_fast(source)?;
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "preflight".to_string(),
                message: "清理在预检阶段已取消，源目录保持完整".to_string(),
            });
        }
        if children.is_empty() {
            return Err(ActionError::UnsupportedQuarantineTarget {
                path: source.to_path_buf(),
                reason: if initial_skipped > 0 {
                    format!(
                        "目录内无可清理子项（已自动跳过 {} 个受保护或重解析点子项，源目录本体保持完整）",
                        initial_skipped
                    )
                } else {
                    "目标临时目录当前为空，无需清理（源目录本体保持完整）".to_string()
                },
            });
        }

        let op_id = generate_quarantine_id(deleted_at);
        let next_idx = AtomicUsize::new(0);
        let deleted_children = AtomicU64::new(0);
        let runtime_skipped = AtomicU64::new(0);
        let cancelled_mid_batch = AtomicBool::new(false);
        let reclaimed_physical_bytes = AtomicU64::new(0);
        let deleted_file_count = AtomicU64::new(0);
        let deleted_dir_count = AtomicU64::new(0);
        let progress_files = AtomicU64::new(0);
        let progress_bytes = AtomicU64::new(0);
        let progress_gate: Mutex<Option<Instant>> = Mutex::new(None);
        let extra_warnings: Mutex<Vec<String>> = Mutex::new(Vec::new());
        let sample_failed: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

        let record_sample_failure = |p: &Path| {
            if let Ok(mut list) = sample_failed.lock() {
                if list.len() < 8 {
                    list.push(p.to_path_buf());
                }
            }
        };

        let worker_count = if children.len() <= 16 || cancel.is_some() {
            1
        } else {
            parallel_worker_count(8).min(children.len())
        };

        let emit_throttled = |files: u64, bytes: u64| {
            if let Ok(mut last) = progress_gate.try_lock() {
                if last.is_none_or(|t| t.elapsed().as_millis() >= 60) {
                    *last = Some(Instant::now());
                    on_progress(TransferProgress {
                        phase: TransferPhase::Deleting,
                        files_done: files,
                        bytes_done: bytes,
                    });
                    if let Some(cb) = on_action_progress {
                        cb(ActionProgress {
                            phase: "deleting".to_string(),
                            phase_label: "正在逐项清理子目录（自动跳过活跃占用项）".to_string(),
                            files_done: files,
                            files_total: None,
                            bytes_done: bytes,
                            bytes_total: None,
                            percent: None,
                            cancellable: true,
                            current_item: None,
                        });
                    }
                }
            }
        };

        if let Some(cb) = on_action_progress {
            cb(ActionProgress {
                phase: "deleting".to_string(),
                phase_label: "正在逐项清理子目录（自动跳过活跃占用项）".to_string(),
                files_done: 0,
                files_total: None,
                bytes_done: 0,
                bytes_total: None,
                percent: None,
                cancellable: true,
                current_item: None,
            });
        }

        std::thread::scope(|s| {
            for _ in 0..worker_count {
                s.spawn(|| {
                    loop {
                        if cancel.is_some_and(CancelToken::is_cancelled) {
                            cancelled_mid_batch.store(true, Ordering::Relaxed);
                            break;
                        }
                        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                        if idx >= children.len() {
                            break;
                        }
                        let child = &children[idx];
                        let child_tag = format!("{op_id}_c{idx}");
                        if !child.is_dir {
                            if probe_file_unlocked_fast(&child.path).is_err() {
                                runtime_skipped.fetch_add(1, Ordering::Relaxed);
                                record_sample_failure(&child.path);
                                continue;
                            }
                            match remove_single_entry_cleanly(&child.path) {
                                Ok(()) => {
                                    deleted_children.fetch_add(1, Ordering::Relaxed);
                                    reclaimed_physical_bytes
                                        .fetch_add(child.file_bytes, Ordering::Relaxed);
                                    deleted_file_count.fetch_add(1, Ordering::Relaxed);
                                    let f = progress_files.fetch_add(1, Ordering::Relaxed) + 1;
                                    let b = progress_bytes
                                        .fetch_add(child.file_bytes, Ordering::Relaxed)
                                        + child.file_bytes;
                                    emit_throttled(f, b);
                                }
                                Err(_) => {
                                    runtime_skipped.fetch_add(1, Ordering::Relaxed);
                                    record_sample_failure(&child.path);
                                }
                            }
                            continue;
                        }

                        let sibling = match build_sibling_temp_path(
                            &child.path,
                            "diskpulse_deleting",
                            &child_tag,
                        ) {
                            Ok(p) => p,
                            Err(_) => {
                                runtime_skipped.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                        };
                        if fs::rename(&child.path, &sibling).is_err() {
                            runtime_skipped.fetch_add(1, Ordering::Relaxed);
                            record_sample_failure(&child.path);
                            continue;
                        }

                        let mut child_stats = DeleteTreeStats::default();
                        let child_res = remove_path_cleanly_with_stats(
                            &sibling,
                            &progress_files,
                            &progress_bytes,
                            &emit_throttled,
                            &mut child_stats,
                        );
                        deleted_children.fetch_add(1, Ordering::Relaxed);
                        deleted_file_count.fetch_add(child_stats.files_deleted, Ordering::Relaxed);
                        deleted_dir_count.fetch_add(child_stats.dirs_deleted, Ordering::Relaxed);
                        reclaimed_physical_bytes
                            .fetch_add(child_stats.bytes_deleted, Ordering::Relaxed);
                        if let Err(err) = child_res {
                            if let Ok(mut w) = extra_warnings.lock() {
                                w.push(format!(
                                    "子项 '{}' 删除期间有少量文件被占用，残余目录 '{}' 未完全清空：{err}",
                                    child.path.display(),
                                    sibling.display()
                                ));
                            }
                        }
                    }
                });
            }
        });

        on_progress(TransferProgress {
            phase: TransferPhase::Deleting,
            files_done: progress_files.load(Ordering::Relaxed),
            bytes_done: progress_bytes.load(Ordering::Relaxed),
        });

        let moved_children = deleted_children.load(Ordering::Relaxed);
        let rt_skipped = runtime_skipped.load(Ordering::Relaxed);
        let was_cancelled = cancelled_mid_batch.load(Ordering::Relaxed);
        let remaining_unprocessed = if was_cancelled {
            (children.len() as u64).saturating_sub(moved_children.saturating_add(rt_skipped))
        } else {
            0
        };
        let skipped_children_count = initial_skipped
            .saturating_add(rt_skipped)
            .saturating_add(remaining_unprocessed);

        let mut warnings = Vec::new();
        if let Ok(mut w) = extra_warnings.into_inner() {
            warnings.append(&mut w);
        }
        if rt_skipped > 0 {
            warnings.push(format!(
                "已自动跳过 {rt_skipped} 个正被进程占用或受限的活跃临时子项，源目录本体保持完整。"
            ));
        }

        if was_cancelled && moved_children == 0 {
            return Err(ActionError::Cancelled {
                phase: "deleting".to_string(),
                message: "已取消清理，源目录保持完整".to_string(),
            });
        }

        if moved_children == 0 {
            let samples = sample_failed.into_inner().unwrap_or_default();
            let processes =
                self.diagnose_children_only_all_locked(source, &samples, &options.lock_options);
            if !processes.is_empty() {
                return Err(ActionError::LockedByProcesses {
                    path: source.to_path_buf(),
                    processes,
                });
            }
            return Err(ActionError::UnsupportedQuarantineTarget {
                path: source.to_path_buf(),
                reason:
                    "目录内所有临时子项均被进程占用或受限，未删除任何文件（源目录本体保持完整）"
                        .to_string(),
            });
        }

        let reclaimed_bytes = reclaimed_physical_bytes.load(Ordering::Relaxed);
        let file_count = deleted_file_count.load(Ordering::Relaxed);
        let dir_count = deleted_dir_count.load(Ordering::Relaxed);
        let orig_path = normalize_display_path(source);
        let detail = format!(
            "directly deleted children_only ({moved_children} children, {skipped_children_count} skipped) inside '{}'; {} bytes immediately reclaimed (source root directory preserved)",
            orig_path, reclaimed_bytes
        );

        let audit_entry = append_audit_log_on_conn(
            &store.conn,
            &NewAuditLog::success(
                AuditActionType::DirectDelete,
                &orig_path,
                detail,
                reclaimed_bytes,
            )
            .with_created_at(deleted_at),
        )?;

        if let Some(cb) = on_action_progress {
            cb(ActionProgress {
                phase: if was_cancelled { "cancelled" } else { "done" }.to_string(),
                phase_label: if was_cancelled {
                    format!("已在子项边界停止（已清理 {moved_children} 项）")
                } else {
                    "子项清理已完成".to_string()
                },
                files_done: file_count,
                files_total: Some(file_count),
                bytes_done: reclaimed_bytes,
                bytes_total: Some(reclaimed_bytes),
                percent: Some(100),
                cancellable: false,
                current_item: None,
            });
        }

        Ok(DirectDeleteReport {
            orig_path,
            reclaimed_bytes,
            file_count,
            dir_count,
            audit_log_id: audit_entry.id,
            children_only: true,
            skipped_children_count,
            warnings,
            partial_failure: false,
            remaining_files: 0,
            remaining_bytes: 0,
            leftover_path: None,
        })
    }

    fn enumerate_children_only_fast(
        &self,
        source: &Path,
    ) -> Result<(Vec<FastChildEntry>, u64), ActionError> {
        let root_meta = fs::symlink_metadata(source).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                ActionError::PathNotFound {
                    path: source.to_path_buf(),
                }
            } else {
                ActionError::Io(err)
            }
        })?;
        if is_metadata_reparse_point(&root_meta) {
            return Err(ActionError::UnsupportedQuarantineTarget {
                path: source.to_path_buf(),
                reason: "reparse points (Junctions, symbolic links, or cloud placeholders) cannot be cleaned via children_only quarantine".to_string(),
            });
        }
        if !root_meta.is_dir() {
            return Err(ActionError::UnsupportedQuarantineTarget {
                path: source.to_path_buf(),
                reason: "children_only quarantine requires an existing directory".to_string(),
            });
        }

        let mut children = Vec::new();
        let mut skipped_other = 0u64;
        for entry_res in fs::read_dir(source)? {
            let entry = match entry_res {
                Ok(e) => e,
                Err(_) => {
                    skipped_other = skipped_other.saturating_add(1);
                    continue;
                }
            };
            let child_path = entry.path();
            let Some(child_name) = entry.file_name().to_str().map(str::to_string) else {
                skipped_other = skipped_other.saturating_add(1);
                continue;
            };
            if child_name.is_empty() {
                continue;
            }
            if self
                .guard
                .ensure_delete_allowed_on_disk(&child_path)
                .is_err()
            {
                skipped_other = skipped_other.saturating_add(1);
                continue;
            }
            let meta = match fs::symlink_metadata(&child_path) {
                Ok(m) => m,
                Err(_) => {
                    skipped_other = skipped_other.saturating_add(1);
                    continue;
                }
            };
            if !is_reparse_entry_allowed(&child_path, &meta, ReparseOperation::Quarantine) {
                skipped_other = skipped_other.saturating_add(1);
                continue;
            }
            let is_dir = meta.is_dir();
            if !is_dir && !meta.is_file() {
                skipped_other = skipped_other.saturating_add(1);
                continue;
            }
            let file_bytes = if is_dir {
                0
            } else {
                physical_file_size_with_meta(&child_path, &meta)
            };
            children.push(FastChildEntry {
                path: child_path,
                name: child_name,
                is_dir,
                file_bytes,
            });
        }
        Ok((children, skipped_other))
    }

    #[allow(clippy::too_many_arguments)]
    fn direct_delete_children_only<F>(
        &self,
        store: &mut QuarantineStore,
        source: &Path,
        options: &QuarantineMoveOptions,
        deleted_at: i64,
        cancel: Option<&CancelToken>,
        on_progress: &F,
        on_action_progress: Option<&(dyn Fn(ActionProgress) + Sync)>,
    ) -> Result<DirectDeleteReport, ActionError>
    where
        F: Fn(TransferProgress) + Sync,
    {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            if let Some(cb) = on_action_progress {
                cb(ActionProgress {
                    phase: "cancelled".to_string(),
                    phase_label: "清理在预检前已取消，源目录保持完整".to_string(),
                    files_done: 0,
                    files_total: None,
                    bytes_done: 0,
                    bytes_total: None,
                    percent: None,
                    cancellable: false,
                    current_item: None,
                });
            }
            return Err(ActionError::Cancelled {
                phase: "preflight".to_string(),
                message: "清理在预检前已取消，源目录保持完整".to_string(),
            });
        }
        if options.lock_check_mode == LockCheckMode::FastTryAndLazyDiagnose {
            return self.direct_delete_children_only_fast(
                store,
                source,
                options,
                deleted_at,
                cancel,
                on_progress,
                on_action_progress,
            );
        }
        let scan = self.inspect_children_only_candidates(source, &options.lock_options, false)?;
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "preflight".to_string(),
                message: "清理在预检阶段已取消，源目录保持完整".to_string(),
            });
        }
        if scan.candidates.is_empty() {
            return Err(ActionError::UnsupportedQuarantineTarget {
                path: source.to_path_buf(),
                reason: if scan.skipped_count > 0 {
                    format!(
                        "目录内无可清理子项（已自动跳过 {} 个被占用或受保护的活跃项，源目录本体保持完整）",
                        scan.skipped_count
                    )
                } else {
                    "目标临时目录当前为空，无需清理（源目录本体保持完整）".to_string()
                },
            });
        }

        let op_id = generate_quarantine_id(deleted_at);
        let candidates = &scan.candidates;
        let next_idx = AtomicUsize::new(0);
        let deleted_children = AtomicU64::new(0);
        let runtime_skipped = AtomicU64::new(0);
        let cancelled_mid_batch = AtomicBool::new(false);
        let reclaimed_physical_bytes = AtomicU64::new(0);
        let deleted_file_count = AtomicU64::new(0);
        let deleted_dir_count = AtomicU64::new(0);
        let progress_files = AtomicU64::new(0);
        let progress_bytes = AtomicU64::new(0);
        let progress_gate: Mutex<Option<Instant>> = Mutex::new(None);
        let extra_warnings: Mutex<Vec<String>> = Mutex::new(Vec::new());

        let worker_count = if candidates.len() <= 16 || cancel.is_some() {
            // When cooperative cancellation is enabled, sequential child processing ensures
            // clean, predictable stopping at the exact child boundary.
            1
        } else {
            parallel_worker_count(8).min(candidates.len())
        };

        let total_files = scan.total_file_count;
        let total_bytes = scan.total_physical_bytes;
        let emit_throttled = |files: u64, bytes: u64| {
            if let Ok(mut last) = progress_gate.try_lock() {
                if last.is_none_or(|t| t.elapsed().as_millis() >= 60) {
                    *last = Some(Instant::now());
                    on_progress(TransferProgress {
                        phase: TransferPhase::Deleting,
                        files_done: files,
                        bytes_done: bytes,
                    });
                    if let Some(cb) = on_action_progress {
                        let pct = bytes
                            .saturating_mul(100)
                            .checked_div(total_bytes)
                            .or_else(|| files.saturating_mul(100).checked_div(total_files))
                            .map(|v| v.min(100) as u8);
                        cb(ActionProgress {
                            phase: "deleting".to_string(),
                            phase_label: "正在逐项清理子目录（可在子项边界安全停止）".to_string(),
                            files_done: files,
                            files_total: Some(total_files),
                            bytes_done: bytes,
                            bytes_total: Some(total_bytes),
                            percent: pct,
                            cancellable: true,
                            current_item: None,
                        });
                    }
                }
            }
        };

        if let Some(cb) = on_action_progress {
            cb(ActionProgress {
                phase: "deleting".to_string(),
                phase_label: "正在逐项清理子目录（可在子项边界安全停止）".to_string(),
                files_done: 0,
                files_total: Some(total_files),
                bytes_done: 0,
                bytes_total: Some(total_bytes),
                percent: Some(0),
                cancellable: true,
                current_item: None,
            });
        }

        std::thread::scope(|s| {
            for _ in 0..worker_count {
                s.spawn(|| {
                    loop {
                        if cancel.is_some_and(CancelToken::is_cancelled) {
                            cancelled_mid_batch.store(true, Ordering::Relaxed);
                            break;
                        }
                        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                        if idx >= candidates.len() {
                            break;
                        }
                        let child = &candidates[idx];
                        let child_tag = format!("{op_id}_c{idx}");
                        if !child.stats.is_dir {
                            match remove_single_entry_cleanly(&child.path) {
                                Ok(()) => {
                                    deleted_children.fetch_add(1, Ordering::Relaxed);
                                    reclaimed_physical_bytes
                                        .fetch_add(child.stats.physical_bytes, Ordering::Relaxed);
                                    deleted_file_count
                                        .fetch_add(child.stats.file_count, Ordering::Relaxed);
                                    let f = progress_files
                                        .fetch_add(child.stats.file_count.max(1), Ordering::Relaxed)
                                        + child.stats.file_count.max(1);
                                    let b = progress_bytes
                                        .fetch_add(child.stats.physical_bytes, Ordering::Relaxed)
                                        + child.stats.physical_bytes;
                                    emit_throttled(f, b);
                                }
                                Err(_) => {
                                    runtime_skipped.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            continue;
                        }

                        // Directory child: rename to sibling first so active locks fail fast.
                        let sibling = match build_sibling_temp_path(
                            &child.path,
                            "diskpulse_deleting",
                            &child_tag,
                        ) {
                            Ok(p) => p,
                            Err(_) => {
                                runtime_skipped.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                        };
                        if fs::rename(&child.path, &sibling).is_err() {
                            runtime_skipped.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }

                        let child_res = remove_path_cleanly_with_counters(
                            &sibling,
                            &progress_files,
                            &progress_bytes,
                            &emit_throttled,
                        );
                        deleted_children.fetch_add(1, Ordering::Relaxed);
                        match child_res {
                            Ok(()) => {
                                deleted_file_count
                                    .fetch_add(child.stats.file_count, Ordering::Relaxed);
                                deleted_dir_count
                                    .fetch_add(child.stats.dir_count, Ordering::Relaxed);
                                reclaimed_physical_bytes
                                    .fetch_add(child.stats.physical_bytes, Ordering::Relaxed);
                            }
                            Err(err) => {
                                let remaining_stats = inspect_quarantine_source(&sibling).ok();
                                let remaining_bytes = remaining_stats
                                    .as_ref()
                                    .map(|st| st.physical_bytes)
                                    .unwrap_or(child.stats.physical_bytes);
                                let remaining_files = remaining_stats
                                    .as_ref()
                                    .map(|st| st.file_count)
                                    .unwrap_or(child.stats.file_count);
                                let remaining_dirs = remaining_stats
                                    .as_ref()
                                    .map(|st| st.dir_count)
                                    .unwrap_or(child.stats.dir_count);
                                deleted_file_count.fetch_add(
                                    child.stats.file_count.saturating_sub(remaining_files),
                                    Ordering::Relaxed,
                                );
                                deleted_dir_count.fetch_add(
                                    child.stats.dir_count.saturating_sub(remaining_dirs),
                                    Ordering::Relaxed,
                                );
                                let partial =
                                    child.stats.physical_bytes.saturating_sub(remaining_bytes);
                                reclaimed_physical_bytes.fetch_add(partial, Ordering::Relaxed);
                                if let Ok(mut w) = extra_warnings.lock() {
                                    w.push(format!(
                                        "子项 '{}' 删除期间有少量文件被占用，残余目录 '{}' 未完全清空：{err}",
                                        child.path.display(),
                                        sibling.display()
                                    ));
                                }
                            }
                        }
                    }
                });
            }
        });

        // Final progress flush
        on_progress(TransferProgress {
            phase: TransferPhase::Deleting,
            files_done: progress_files.load(Ordering::Relaxed),
            bytes_done: progress_bytes.load(Ordering::Relaxed),
        });

        let moved_children = deleted_children.load(Ordering::Relaxed);
        let rt_skipped = runtime_skipped.load(Ordering::Relaxed);
        let was_cancelled = cancelled_mid_batch.load(Ordering::Relaxed);
        let remaining_unprocessed = if was_cancelled {
            (candidates.len() as u64).saturating_sub(moved_children.saturating_add(rt_skipped))
        } else {
            0
        };
        let skipped_children_count = scan
            .skipped_count
            .saturating_add(rt_skipped)
            .saturating_add(remaining_unprocessed);
        let mut warnings = scan.warnings;
        if let Ok(mut w) = extra_warnings.into_inner() {
            warnings.append(&mut w);
        }
        if rt_skipped > 0 {
            warnings.push(format!(
                "执行期间有 {rt_skipped} 个临时子项被新占用或权限受限，已自动跳过且保留原位。"
            ));
        }

        if was_cancelled && moved_children == 0 {
            if let Some(cb) = on_action_progress {
                cb(ActionProgress {
                    phase: "cancelled".to_string(),
                    phase_label: "已取消清理，源目录保持完整".to_string(),
                    files_done: 0,
                    files_total: Some(total_files),
                    bytes_done: 0,
                    bytes_total: Some(total_bytes),
                    percent: None,
                    cancellable: false,
                    current_item: None,
                });
            }
            return Err(ActionError::Cancelled {
                phase: "deleting".to_string(),
                message: "已取消清理，源目录保持完整".to_string(),
            });
        }

        if was_cancelled && remaining_unprocessed > 0 {
            warnings.push(format!(
                "用户已在子项边界取消后续清理：已完成 {moved_children} 个子项，其余 {remaining_unprocessed} 个子项保持原位未动。"
            ));
        }

        if moved_children == 0 {
            return Err(ActionError::UnsupportedQuarantineTarget {
                path: source.to_path_buf(),
                reason:
                    "目录内所有临时子项均被进程占用或受限，未删除任何文件（源目录本体保持完整）"
                        .to_string(),
            });
        }

        let reclaimed_bytes = reclaimed_physical_bytes.load(Ordering::Relaxed);
        let file_count = deleted_file_count.load(Ordering::Relaxed);
        let dir_count = deleted_dir_count.load(Ordering::Relaxed);
        let orig_path = normalize_display_path(source);
        let detail = format!(
            "directly deleted children_only ({moved_children} children, {skipped_children_count} skipped) inside '{}'; {} bytes immediately reclaimed (source root directory preserved)",
            orig_path, reclaimed_bytes
        );

        let audit_entry = append_audit_log_on_conn(
            &store.conn,
            &NewAuditLog::success(
                AuditActionType::DirectDelete,
                &orig_path,
                detail,
                reclaimed_bytes,
            )
            .with_created_at(deleted_at),
        )?;

        if let Some(cb) = on_action_progress {
            cb(ActionProgress {
                phase: if was_cancelled { "cancelled" } else { "done" }.to_string(),
                phase_label: if was_cancelled {
                    format!("已在子项边界停止（已清理 {moved_children} 项）")
                } else {
                    "子项清理已完成".to_string()
                },
                files_done: file_count,
                files_total: Some(total_files),
                bytes_done: reclaimed_bytes,
                bytes_total: Some(total_bytes),
                percent: Some(if was_cancelled {
                    reclaimed_bytes
                        .saturating_mul(100)
                        .checked_div(total_bytes)
                        .map(|v| v.min(100) as u8)
                        .unwrap_or(100)
                } else {
                    100
                }),
                cancellable: false,
                current_item: None,
            });
        }

        Ok(DirectDeleteReport {
            orig_path,
            reclaimed_bytes,
            file_count,
            dir_count,
            audit_log_id: audit_entry.id,
            children_only: true,
            skipped_children_count,
            warnings,
            partial_failure: false,
            remaining_files: 0,
            remaining_bytes: 0,
            leftover_path: None,
        })
    }

    /// Moves a file or directory into the dual-mode honest quarantine, recording both
    /// `quarantine_items` and immutable `audit_logs` in a single atomic SQLite transaction.
    pub fn quarantine(
        &self,
        store: &mut QuarantineStore,
        source: &Path,
        options: &QuarantineMoveOptions,
    ) -> Result<QuarantineMoveReport, ActionError> {
        self.quarantine_with_progress(store, source, options, |_| {})
    }

    /// Variant of [`Self::quarantine`] that streams live copy/delete progress to `on_progress`.
    pub fn quarantine_with_progress<F>(
        &self,
        store: &mut QuarantineStore,
        source: &Path,
        options: &QuarantineMoveOptions,
        on_progress: F,
    ) -> Result<QuarantineMoveReport, ActionError>
    where
        F: Fn(TransferProgress) + Sync,
    {
        self.quarantine_inner(store, source, options, None, &on_progress, None)
    }

    /// Variant of [`Self::quarantine`] emitting rich [`ActionProgress`] events and honoring
    /// cooperative [`CancelToken`] (Spec 05 §5.4):
    /// - Cross-drive quarantine is cancellable during `preflight`, `copying` (checked per 64 KiB
    ///   chunk & file), and `verifying`; cancelling immediately deletes staging artifacts, leaves
    ///   source 100% intact, writes NO `active` quarantine row, and returns `ActionError::Cancelled`.
    /// - Entering `deleting` (source removal) sets `cancellable = false`.
    pub fn quarantine_with_action_progress_and_cancel<F>(
        &self,
        store: &mut QuarantineStore,
        source: &Path,
        options: &QuarantineMoveOptions,
        cancel: Option<&CancelToken>,
        on_action_progress: F,
    ) -> Result<QuarantineMoveReport, ActionError>
    where
        F: Fn(ActionProgress) + Sync,
    {
        self.quarantine_inner(
            store,
            source,
            options,
            cancel,
            &|_| {},
            Some(&on_action_progress),
        )
    }

    fn quarantine_inner<F>(
        &self,
        store: &mut QuarantineStore,
        source: &Path,
        options: &QuarantineMoveOptions,
        cancel: Option<&CancelToken>,
        on_progress: &F,
        on_action_progress: Option<&(dyn Fn(ActionProgress) + Sync)>,
    ) -> Result<QuarantineMoveReport, ActionError>
    where
        F: Fn(TransferProgress) + Sync,
    {
        let emit_action = |ev: ActionProgress| {
            if let Some(cb) = on_action_progress {
                cb(ev);
            }
        };
        if cancel.is_some_and(CancelToken::is_cancelled) {
            emit_action(ActionProgress {
                phase: "cancelled".to_string(),
                phase_label: "隔离在预检前已取消，源目录保持完整".to_string(),
                files_done: 0,
                files_total: None,
                bytes_done: 0,
                bytes_total: None,
                percent: None,
                cancellable: false,
                current_item: None,
            });
            return Err(ActionError::Cancelled {
                phase: "preflight".to_string(),
                message: "隔离在预检前已取消，源目录保持完整".to_string(),
            });
        }
        emit_action(ActionProgress {
            phase: "preflight".to_string(),
            phase_label: "正在执行安全预检与目标盘余量检查".to_string(),
            files_done: 0,
            files_total: None,
            bytes_done: 0,
            bytes_total: None,
            percent: None,
            cancellable: true,
            current_item: None,
        });

        let moved_at = options.now_ms.unwrap_or_else(current_epoch_ms);

        // 1. Hardcoded OS blacklist, on-disk symlink/Junction alias check, and system-dir
        //    children_only scope enforcement (R2-006).
        let canonical = match self
            .guard
            .ensure_delete_scope_allowed_on_disk(source, options.children_only)
        {
            Ok(c) => c,
            Err(err) => {
                store.append_audit_best_effort(
                    &NewAuditLog::failure(
                        AuditActionType::GuardBlocked,
                        source.display().to_string(),
                        err.to_string(),
                    )
                    .with_created_at(moved_at),
                );
                return Err(err);
            }
        };

        if options.children_only {
            return self.quarantine_children_only(
                store,
                source,
                &canonical,
                options,
                moved_at,
                cancel,
                on_progress,
                on_action_progress,
            );
        }

        // 2. Existence, reparse-point safety, and exact physical/logical measurement.
        let fast_lock = options.lock_check_mode == LockCheckMode::FastTryAndLazyDiagnose;
        let mut warnings = Vec::new();
        let stats = if fast_lock {
            let root_meta = fs::symlink_metadata(source).map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    ActionError::PathNotFound {
                        path: source.to_path_buf(),
                    }
                } else {
                    ActionError::Io(err)
                }
            })?;
            if !is_reparse_entry_allowed(source, &root_meta, ReparseOperation::Quarantine) {
                return Err(ActionError::UnsupportedQuarantineTarget {
                    path: source.to_path_buf(),
                    reason: "reparse points (Junctions, symbolic links, or cloud placeholders) cannot be moved into quarantine".to_string(),
                });
            }
            let probe_tag = generate_quarantine_id(moved_at);
            if let Err(io_err) = probe_path_unlocked_fast(source, root_meta.is_dir(), &probe_tag) {
                let err = self.diagnose_lock_on_io_error(source, io_err, &options.lock_options);
                let action_type = if matches!(err, ActionError::LockedByProcesses { .. }) {
                    AuditActionType::LockCheckBlocked
                } else {
                    AuditActionType::QuarantineMove
                };
                store.append_audit_best_effort(
                    &NewAuditLog::failure(
                        action_type,
                        source.display().to_string(),
                        err.to_string(),
                    )
                    .with_created_at(moved_at),
                );
                return Err(err);
            }
            let need_lengths = self.has_cross_drive_candidate(&canonical);
            inspect_quarantine_source_inner(source, need_lengths)?
        } else {
            let need_lengths = self.has_cross_drive_candidate(&canonical);
            let s = inspect_quarantine_source_inner(source, need_lengths)?;
            if cancel.is_some_and(CancelToken::is_cancelled) {
                return Err(ActionError::Cancelled {
                    phase: "preflight".to_string(),
                    message: "隔离在预检阶段已取消，源目录保持完整".to_string(),
                });
            }
            // 3. Restart Manager process lock detection.
            let lock_report = self
                .lock_inspector
                .inspect_path(source, &options.lock_options)?;
            if let Err(err) = lock_report.ensure_unlocked() {
                store.append_audit_best_effort(
                    &NewAuditLog::failure(
                        AuditActionType::LockCheckBlocked,
                        source.display().to_string(),
                        err.to_string(),
                    )
                    .with_created_at(moved_at),
                );
                return Err(err);
            }
            if lock_report.truncated {
                warnings.push(format!(
                    "占用检查已达到扫描上限（已核验 {} 个文件）。",
                    lock_report.scanned_file_count
                ));
            }
            s
        };
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "preflight".to_string(),
                message: "隔离在预检阶段已取消，源目录保持完整".to_string(),
            });
        }

        // 4. Dual-mode destination resolution, overlap check & quarantine root reparse safety.
        let copy_budget = stats.physical_bytes.max(stats.logical_bytes);
        let mut destination = self.resolve_destination(&canonical, copy_budget)?;
        validate_not_overlapping_quarantine_root(&canonical, &destination.quarantine_root)?;
        ensure_quarantine_root_safe(&destination)?;

        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "preflight".to_string(),
                message: "隔离在执行前已取消，源目录保持完整".to_string(),
            });
        }

        let leaf_name = source
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty())
            .ok_or_else(|| ActionError::InvalidPath {
                path: source.display().to_string(),
                reason: "quarantine source has no valid file/directory name".to_string(),
            })?;

        self.prepare_quarantine_root_for_write(&canonical, &mut destination)?;

        let item_id = generate_quarantine_id(moved_at);
        let item_dir = destination.quarantine_root.join(&item_id);
        let staged_path = item_dir.join(leaf_name);

        // 5. Execute filesystem move according to resolved mode.
        let move_res: Result<Option<String>, ActionError> = match destination.location_mode {
            QuarantineLocationMode::SameDrive => {
                emit_action(ActionProgress {
                    phase: "deleting".to_string(),
                    phase_label: "正在原子暂存至同盘隔离区（不可中断）".to_string(),
                    files_done: 0,
                    files_total: Some(stats.file_count),
                    bytes_done: 0,
                    bytes_total: Some(stats.physical_bytes),
                    percent: None,
                    cancellable: false,
                    current_item: None,
                });
                move_same_drive_atomic(source, &item_dir, &staged_path).map(|()| None)
            }
            QuarantineLocationMode::CrossDrive => {
                move_cross_drive_verified_outcome_with_hook_and_cancel(
                    source,
                    &destination.quarantine_root,
                    &item_id,
                    leaf_name,
                    &stats,
                    |_| {},
                    cancel,
                    on_progress,
                    on_action_progress,
                )
                .map(|o| o.cleanup_warning)
            }
        };

        let cleanup_warning = match move_res {
            Ok(warn) => warn,
            Err(err) => {
                if matches!(err, ActionError::Cancelled { .. }) {
                    emit_action(ActionProgress {
                        phase: "cancelled".to_string(),
                        phase_label: "已取消隔离并清理目标盘半成品，原目录保持完整".to_string(),
                        files_done: 0,
                        files_total: Some(stats.file_count),
                        bytes_done: 0,
                        bytes_total: Some(stats.logical_bytes),
                        percent: None,
                        cancellable: false,
                        current_item: None,
                    });
                } else {
                    store.append_audit_best_effort(
                        &NewAuditLog::failure(
                            AuditActionType::QuarantineMove,
                            source.display().to_string(),
                            format!(
                                "quarantine move failed ({}): {err}",
                                destination.location_mode
                            ),
                        )
                        .with_created_at(moved_at),
                    );
                }
                return Err(err);
            }
        };

        // 6. Atomically persist `quarantine_items` + immutable `audit_logs`.
        // Honest space accounting: if cross-drive copy succeeded and `source` was renamed to
        // `deleting_sibling`, we MUST still persist the `quarantine_items` record so the verified
        // backup is visible and restorable, while reporting 0 immediately reclaimed bytes until the
        // residual `deleting_sibling` is cleared.
        let expire_at = moved_at.saturating_add(self.config.retention_ms());
        let (immediate_reclaim_bytes, staged_pending_bytes) = if cleanup_warning.is_some() {
            (0, 0)
        } else {
            honest_reclaim_split(destination.location_mode, stats.physical_bytes)
        };
        if let Some(ref w) = cleanup_warning {
            warnings.push(w.clone());
        }

        let item = QuarantineItem {
            id: item_id.clone(),
            orig_path: normalize_display_path(source),
            staged_path: normalize_display_path(&staged_path),
            location_mode: destination.location_mode,
            size_bytes: stats.physical_bytes,
            moved_at,
            expire_at,
            status: QuarantineItemStatus::Active,
        };

        let detail = match destination.location_mode {
            QuarantineLocationMode::CrossDrive => format!(
                "quarantined cross_drive ({} -> {}) to '{}'; {} bytes immediately reclaimed on {}",
                destination.source_volume,
                destination.destination_volume,
                item.staged_path,
                immediate_reclaim_bytes,
                destination.source_volume
            ),
            QuarantineLocationMode::SameDrive => format!(
                "staged same_drive on {} at '{}'; {} bytes held pending manual purge (0 bytes reclaimed yet)",
                destination.source_volume,
                item.staged_path,
                staged_pending_bytes
            ),
        };

        let db_result: Result<i64, ActionError> = (|| {
            let tx = store.conn.transaction()?;
            insert_quarantine_item_on_conn(&tx, &item)?;
            let audit_entry = append_audit_log_on_conn(
                &tx,
                &NewAuditLog::success(
                    AuditActionType::QuarantineMove,
                    &item.orig_path,
                    detail,
                    immediate_reclaim_bytes,
                )
                .with_created_at(moved_at),
            )?;
            tx.commit()?;
            Ok(audit_entry.id)
        })();

        match db_result {
            Ok(audit_log_id) => {
                emit_action(ActionProgress {
                    phase: "done".to_string(),
                    phase_label: "已安全移入隔离区".to_string(),
                    files_done: stats.file_count,
                    files_total: Some(stats.file_count),
                    bytes_done: stats.physical_bytes,
                    bytes_total: Some(stats.physical_bytes),
                    percent: Some(100),
                    cancellable: false,
                    current_item: None,
                });
                Ok(QuarantineMoveReport {
                    item,
                    destination,
                    immediate_reclaim_bytes,
                    staged_pending_bytes,
                    file_count: stats.file_count,
                    dir_count: stats.dir_count,
                    audit_log_id,
                    children_only: false,
                    skipped_children_count: 0,
                    warnings,
                })
            }
            Err(db_err) => {
                // Best-effort compensating rollback on disk if SQLite commit failed; surface
                // rollback failure explicitly so the caller knows where the intact copy resides.
                if let Err(rb_err) = rollback_move_on_disk(
                    destination.location_mode,
                    &staged_path,
                    source,
                    &item_dir,
                    &item_id,
                    false,
                ) {
                    return Err(ActionError::CorruptedData {
                        message: format!(
                            "quarantine DB commit failed ({db_err}) AND compensating rollback failed ({rb_err}); verified payload remains intact at '{}'",
                            staged_path.display()
                        ),
                    });
                }
                Err(db_err)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn quarantine_children_only<F>(
        &self,
        store: &mut QuarantineStore,
        source: &Path,
        canonical: &str,
        options: &QuarantineMoveOptions,
        moved_at: i64,
        cancel: Option<&CancelToken>,
        on_progress: &F,
        on_action_progress: Option<&(dyn Fn(ActionProgress) + Sync)>,
    ) -> Result<QuarantineMoveReport, ActionError>
    where
        F: Fn(TransferProgress) + Sync,
    {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            if let Some(cb) = on_action_progress {
                cb(ActionProgress {
                    phase: "cancelled".to_string(),
                    phase_label: "隔离在预检前已取消，源目录保持完整".to_string(),
                    files_done: 0,
                    files_total: None,
                    bytes_done: 0,
                    bytes_total: None,
                    percent: None,
                    cancellable: false,
                    current_item: None,
                });
            }
            return Err(ActionError::Cancelled {
                phase: "preflight".to_string(),
                message: "隔离在预检前已取消，源目录保持完整".to_string(),
            });
        }
        let scan = if options.lock_check_mode == LockCheckMode::FastTryAndLazyDiagnose {
            self.inspect_children_only_candidates_fast(
                source,
                self.has_cross_drive_candidate(canonical),
                moved_at,
                &options.lock_options,
            )?
        } else {
            self.inspect_children_only_candidates(
                source,
                &options.lock_options,
                self.has_cross_drive_candidate(canonical),
            )?
        };
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "preflight".to_string(),
                message: "隔离在预检阶段已取消，源目录保持完整".to_string(),
            });
        }
        if scan.candidates.is_empty() {
            return Err(ActionError::UnsupportedQuarantineTarget {
                path: source.to_path_buf(),
                reason: if scan.skipped_count > 0 {
                    format!(
                        "目录内无可清理子项（已自动跳过 {} 个被占用或受保护的活跃项，源目录本体保持完整）",
                        scan.skipped_count
                    )
                } else {
                    "目标临时目录当前为空，无需清理（源目录本体保持完整）".to_string()
                },
            });
        }

        let copy_budget = scan.total_physical_bytes.max(scan.total_logical_bytes);
        let mut destination = self.resolve_destination(canonical, copy_budget)?;
        self.prepare_quarantine_root_for_write(canonical, &mut destination)?;

        let leaf_name = source
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty())
            .ok_or_else(|| ActionError::InvalidPath {
                path: source.display().to_string(),
                reason: "quarantine source has no valid directory name".to_string(),
            })?;

        let item_id = generate_quarantine_id(moved_at);
        let item_dir = destination.quarantine_root.join(&item_id);
        let staged_path = item_dir.join(leaf_name);

        fs::create_dir_all(&staged_path)?;
        ensure_quarantine_root_safe(&destination)?;
        fs::write(
            item_dir.join(CHILDREN_ONLY_MARKER_NAME),
            b"children_only=1\n",
        )?;

        let mut moved_physical_bytes = 0u64;
        let mut reclaimed_physical_bytes = 0u64;
        let mut moved_file_count = 0u64;
        let mut moved_dir_count = 0u64;
        let mut moved_children = 0u64;
        let mut runtime_skipped = 0u64;
        let mut was_cancelled = false;
        let mut warnings = scan.warnings;

        let total_files = scan.total_file_count;
        let total_bytes = scan.total_logical_bytes.max(scan.total_physical_bytes);
        let mut copied_files_so_far = 0u64;
        let mut copied_bytes_so_far = 0u64;
        for (idx, child) in scan.candidates.iter().enumerate() {
            if cancel.is_some_and(CancelToken::is_cancelled) {
                was_cancelled = true;
                break;
            }
            let dst_child = staged_path.join(&child.name);
            let child_res: Result<Option<String>, ActionError> = match destination.location_mode {
                QuarantineLocationMode::SameDrive => fs::rename(&child.path, &dst_child)
                    .map(|()| None)
                    .map_err(ActionError::Io),
                QuarantineLocationMode::CrossDrive => {
                    let child_tag = format!("{item_id}_c{idx}");
                    let base_files = copied_files_so_far;
                    let base_bytes = copied_bytes_so_far;
                    let child_name = child.name.clone();
                    move_child_cross_drive_verified_with_hook_and_cancel(
                        &child.path,
                        &dst_child,
                        &child_tag,
                        &child.stats,
                        |_| {},
                        cancel,
                        &|p| {
                            let f = base_files.saturating_add(p.files_done);
                            let b = base_bytes.saturating_add(p.bytes_done);
                            on_progress(TransferProgress {
                                phase: p.phase,
                                files_done: f,
                                bytes_done: b,
                            });
                            if let Some(cb) = on_action_progress {
                                let pct = b
                                    .saturating_mul(100)
                                    .checked_div(total_bytes)
                                    .or_else(|| f.saturating_mul(100).checked_div(total_files))
                                    .map(|v| v.min(100) as u8);
                                let phase = match p.phase {
                                    TransferPhase::Copying => "copying",
                                    TransferPhase::Deleting => "deleting",
                                };
                                cb(ActionProgress {
                                    phase: phase.to_string(),
                                    phase_label: if phase == "copying" {
                                        "正在跨盘复制子项至隔离区".to_string()
                                    } else {
                                        "正在移除已安全隔离的子项".to_string()
                                    },
                                    files_done: f,
                                    files_total: Some(total_files),
                                    bytes_done: b,
                                    bytes_total: Some(total_bytes),
                                    percent: pct,
                                    cancellable: phase == "copying",
                                    current_item: Some(child_name.clone()),
                                });
                            }
                        },
                    )
                }
            };
            match child_res {
                Ok(cleanup_warning) => {
                    moved_children = moved_children.saturating_add(1);
                    moved_physical_bytes =
                        moved_physical_bytes.saturating_add(child.stats.physical_bytes);
                    moved_file_count = moved_file_count.saturating_add(child.stats.file_count);
                    moved_dir_count = moved_dir_count.saturating_add(child.stats.dir_count);
                    copied_files_so_far =
                        copied_files_so_far.saturating_add(child.stats.file_count.max(1));
                    copied_bytes_so_far =
                        copied_bytes_so_far.saturating_add(child.stats.physical_bytes);
                    if let Some(warn) = cleanup_warning {
                        warnings.push(warn);
                    } else {
                        reclaimed_physical_bytes =
                            reclaimed_physical_bytes.saturating_add(child.stats.physical_bytes);
                    }
                }
                Err(ActionError::Cancelled { .. }) => {
                    was_cancelled = true;
                    break;
                }
                Err(_) => {
                    runtime_skipped = runtime_skipped.saturating_add(1);
                }
            }
        }

        if was_cancelled && moved_children == 0 {
            let _ = remove_path_cleanly(&item_dir);
            if let Some(cb) = on_action_progress {
                cb(ActionProgress {
                    phase: "cancelled".to_string(),
                    phase_label: "已取消隔离并清理半成品，源目录保持完整".to_string(),
                    files_done: 0,
                    files_total: Some(total_files),
                    bytes_done: 0,
                    bytes_total: Some(total_bytes),
                    percent: None,
                    cancellable: false,
                    current_item: None,
                });
            }
            return Err(ActionError::Cancelled {
                phase: "copying".to_string(),
                message: "已取消隔离并清理半成品，源目录保持完整".to_string(),
            });
        }

        let remaining_unprocessed = if was_cancelled {
            (scan.candidates.len() as u64)
                .saturating_sub(moved_children.saturating_add(runtime_skipped))
        } else {
            0
        };
        let skipped_children_count = scan
            .skipped_count
            .saturating_add(runtime_skipped)
            .saturating_add(remaining_unprocessed);
        if runtime_skipped > 0 {
            warnings.push(format!(
                "执行期间有 {runtime_skipped} 个临时子项被新占用或权限受限，已自动跳过且保留原位。"
            ));
        }
        if was_cancelled && remaining_unprocessed > 0 {
            warnings.push(format!(
                "用户已在子项边界取消后续隔离：已安全移入 {moved_children} 个子项，其余 {remaining_unprocessed} 个子项保持原位未动。"
            ));
        }

        if moved_children == 0 {
            let _ = remove_path_cleanly(&item_dir);
            return Err(ActionError::UnsupportedQuarantineTarget {
                path: source.to_path_buf(),
                reason:
                    "目录内所有临时子项均被进程占用或受限，未移走任何文件（源目录本体保持完整）"
                        .to_string(),
            });
        }

        let expire_at = moved_at.saturating_add(self.config.retention_ms());
        let (immediate_reclaim_bytes, _) =
            honest_reclaim_split(destination.location_mode, reclaimed_physical_bytes);
        let (_, staged_pending_bytes) =
            honest_reclaim_split(destination.location_mode, moved_physical_bytes);

        let item = QuarantineItem {
            id: item_id.clone(),
            orig_path: normalize_display_path(source),
            staged_path: normalize_display_path(&staged_path),
            location_mode: destination.location_mode,
            size_bytes: moved_physical_bytes,
            moved_at,
            expire_at,
            status: QuarantineItemStatus::Active,
        };

        let detail = match destination.location_mode {
            QuarantineLocationMode::CrossDrive => format!(
                "quarantined children_only ({moved_children} children, {skipped_children_count} skipped) cross_drive ({} -> {}) to '{}'; {} bytes immediately reclaimed on {} (source root directory preserved)",
                destination.source_volume,
                destination.destination_volume,
                item.staged_path,
                immediate_reclaim_bytes,
                destination.source_volume
            ),
            QuarantineLocationMode::SameDrive => format!(
                "staged children_only ({moved_children} children, {skipped_children_count} skipped) same_drive on {} at '{}'; {} bytes held pending manual purge (source root directory preserved)",
                destination.source_volume,
                item.staged_path,
                staged_pending_bytes
            ),
        };

        let db_result: Result<i64, ActionError> = (|| {
            let tx = store.conn.transaction()?;
            insert_quarantine_item_on_conn(&tx, &item)?;
            let audit_entry = append_audit_log_on_conn(
                &tx,
                &NewAuditLog::success(
                    AuditActionType::QuarantineMove,
                    &item.orig_path,
                    detail,
                    immediate_reclaim_bytes,
                )
                .with_created_at(moved_at),
            )?;
            tx.commit()?;
            Ok(audit_entry.id)
        })();

        match db_result {
            Ok(audit_log_id) => Ok(QuarantineMoveReport {
                item,
                destination,
                immediate_reclaim_bytes,
                staged_pending_bytes,
                file_count: moved_file_count,
                dir_count: moved_dir_count,
                audit_log_id,
                children_only: true,
                skipped_children_count,
                warnings,
            }),
            Err(db_err) => {
                if let Err(rb_err) = rollback_move_on_disk(
                    destination.location_mode,
                    &staged_path,
                    source,
                    &item_dir,
                    &item_id,
                    true,
                ) {
                    return Err(ActionError::CorruptedData {
                        message: format!(
                            "quarantine children_only DB commit failed ({db_err}) AND compensating rollback failed ({rb_err}); verified payload remains intact at '{}'",
                            staged_path.display()
                        ),
                    });
                }
                Err(db_err)
            }
        }
    }

    /// Restores an `Active` quarantine item back to its original path (`orig_path`) without
    /// overwriting existing data.
    pub fn restore(
        &self,
        store: &mut QuarantineStore,
        id: &str,
        options: &QuarantineRestoreOptions,
    ) -> Result<QuarantineRestoreReport, ActionError> {
        let restored_at = options.now_ms.unwrap_or_else(current_epoch_ms);
        let item = store
            .get(id)?
            .ok_or_else(|| ActionError::QuarantineItemNotFound { id: id.to_string() })?;

        if item.status != QuarantineItemStatus::Active {
            return Err(ActionError::InvalidQuarantineState {
                id: id.to_string(),
                current_status: item.status.as_str().to_string(),
                expected: QuarantineItemStatus::Active.as_str(),
            });
        }

        let orig_path = PathBuf::from(&item.orig_path);
        let staged_path = PathBuf::from(&item.staged_path);

        // Re-validate original path against PathGuard (catches newly planted symlink traps in parents).
        self.guard.ensure_delete_allowed_on_disk(&orig_path)?;

        // Confirm staged payload still exists on disk.
        let staged_stats = inspect_quarantine_source(&staged_path)?;

        let is_children_only = staged_path
            .parent()
            .is_some_and(|p| p.join(CHILDREN_ONLY_MARKER_NAME).is_file());

        let mut children_to_restore: Vec<(PathBuf, PathBuf, TreeStats)> = Vec::new();
        if is_children_only {
            match fs::symlink_metadata(&orig_path) {
                Ok(meta) => {
                    if is_metadata_reparse_point(&meta) || !meta.is_dir() {
                        return Err(ActionError::RestoreTargetOccupied { orig_path });
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(ActionError::Io(err)),
            }
            for entry_res in fs::read_dir(&staged_path)? {
                let entry = entry_res?;
                let child_src = entry.path();
                let child_dst = orig_path.join(entry.file_name());
                match fs::symlink_metadata(&child_dst) {
                    Ok(_) => {
                        return Err(ActionError::RestoreTargetOccupied {
                            orig_path: child_dst,
                        });
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(ActionError::Io(err)),
                }
                let child_stats = inspect_quarantine_source(&child_src)?;
                children_to_restore.push((child_src, child_dst, child_stats));
            }
        } else {
            // Never overwrite an already-existing file/directory at `orig_path`.
            match fs::symlink_metadata(&orig_path) {
                Ok(_) => {
                    return Err(ActionError::RestoreTargetOccupied { orig_path });
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(ActionError::Io(err)),
            }
        }

        // Confirm no active process is locking the staged payload.
        let lock_report = self
            .lock_inspector
            .inspect_path(&staged_path, &options.lock_options)?;
        if let Err(err) = lock_report.ensure_unlocked() {
            store.append_audit_best_effort(
                &NewAuditLog::failure(
                    AuditActionType::LockCheckBlocked,
                    &item.staged_path,
                    err.to_string(),
                )
                .with_created_at(restored_at),
            );
            return Err(err);
        }

        let same_drive = paths_on_same_drive(&staged_path, &orig_path);
        if is_children_only {
            fs::create_dir_all(&orig_path)?;
            if !same_drive {
                let copy_budget = staged_stats.physical_bytes.max(staged_stats.logical_bytes);
                let required = self.config.required_space_with_margin(copy_budget);
                let available = self.volume_probe.available_space(&orig_path)?;
                if available < required {
                    return Err(ActionError::InsufficientSpace {
                        path: orig_path,
                        required_bytes: required,
                        available_bytes: available,
                    });
                }
            }
            let mut moved_pairs: Vec<(PathBuf, PathBuf)> = Vec::new();
            for (idx, (child_src, child_dst, child_stats)) in children_to_restore.iter().enumerate()
            {
                let res = if same_drive {
                    move_without_overwrite(child_src, child_dst)
                } else {
                    restore_cross_drive_stage_to_orig(
                        child_src,
                        child_dst,
                        &format!("{}_r{idx}", item.id),
                        child_stats,
                    )
                };
                if let Err(err) = res {
                    // Roll back any children already moved/copied in this restore call.
                    for (prev_src, prev_dst) in moved_pairs.into_iter().rev() {
                        if same_drive {
                            let _ = fs::rename(&prev_dst, &prev_src);
                        } else {
                            let _ = remove_path_cleanly(&prev_dst);
                        }
                    }
                    return Err(err);
                }
                moved_pairs.push((child_src.clone(), child_dst.clone()));
            }
        } else {
            // Ensure original parent directory exists before moving back.
            if let Some(parent) = orig_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }

            if same_drive {
                move_without_overwrite(&staged_path, &orig_path)?;
            } else {
                let copy_budget = staged_stats.physical_bytes.max(staged_stats.logical_bytes);
                let required = self.config.required_space_with_margin(copy_budget);
                let available = self.volume_probe.available_space(&orig_path)?;
                if available < required {
                    return Err(ActionError::InsufficientSpace {
                        path: orig_path,
                        required_bytes: required,
                        available_bytes: available,
                    });
                }
                // Copy, verify, and atomically place at `orig_path` while keeping `staged_path` intact
                // until the SQLite ledger transition commits.
                restore_cross_drive_stage_to_orig(
                    &staged_path,
                    &orig_path,
                    &item.id,
                    &staged_stats,
                )?;
            }
        }

        let detail = format!(
            "restored {} quarantine item '{}' from '{}' back to '{}'",
            item.location_mode, item.id, item.staged_path, item.orig_path
        );

        let db_result: Result<i64, ActionError> = (|| {
            let tx = store.conn.transaction()?;
            transition_quarantine_status_on_conn(
                &tx,
                &item.id,
                QuarantineItemStatus::Active,
                QuarantineItemStatus::Restored,
            )?;
            let audit_entry = append_audit_log_on_conn(
                &tx,
                &NewAuditLog::success(
                    AuditActionType::QuarantineRestore,
                    &item.orig_path,
                    detail,
                    0,
                )
                .with_created_at(restored_at),
            )?;
            tx.commit()?;
            Ok(audit_entry.id)
        })();

        match db_result {
            Ok(audit_log_id) => {
                if is_children_only || !same_drive {
                    let _ = remove_path_cleanly(&staged_path);
                }
                cleanup_empty_item_wrapper(&staged_path, &item.id);
                let mut updated = item;
                updated.status = QuarantineItemStatus::Restored;
                Ok(QuarantineRestoreReport {
                    item: updated,
                    restored_at_ms: restored_at,
                    audit_log_id,
                })
            }
            Err(db_err) => {
                if is_children_only {
                    for (child_src, child_dst, _) in children_to_restore.into_iter().rev() {
                        if same_drive {
                            let _ = fs::rename(&child_dst, &child_src);
                        } else {
                            let _ = remove_path_cleanly(&child_dst);
                        }
                    }
                } else if same_drive {
                    if let Some(wrapper) = staged_path.parent() {
                        let _ = fs::create_dir_all(wrapper);
                    }
                    let _ = fs::rename(&orig_path, &staged_path);
                } else {
                    // `staged_path` is still untouched; remove restored copy to leave DB+disk consistent.
                    let _ = remove_path_cleanly(&orig_path);
                }
                Err(db_err)
            }
        }
    }

    /// Permanently deletes a single `Active` quarantine item **only** when explicitly confirmed
    /// by the user via [`ManualPurgeConfirmation`].
    pub fn purge_item(
        &self,
        store: &mut QuarantineStore,
        id: &str,
        confirmation: &ManualPurgeConfirmation,
        options: &QuarantinePurgeOptions,
    ) -> Result<PurgeItemReport, ActionError> {
        confirmation.ensure_confirmed()?;
        let purged_at = options.now_ms.unwrap_or_else(current_epoch_ms);

        let item = store
            .get(id)?
            .ok_or_else(|| ActionError::QuarantineItemNotFound { id: id.to_string() })?;

        if item.status != QuarantineItemStatus::Active {
            return Err(ActionError::InvalidQuarantineState {
                id: id.to_string(),
                current_status: item.status.as_str().to_string(),
                expected: QuarantineItemStatus::Active.as_str(),
            });
        }

        let staged_path = PathBuf::from(&item.staged_path);
        let sibling = build_sibling_temp_path(&staged_path, "diskpulse_purging", &item.id)?;
        // REV-R1-028: Probe BOTH `staged_path` and an existing `*.diskpulse_purging_<id>` sibling
        // from an earlier interrupted/locked purge attempt so leftover payloads are never abandoned
        // as `already_missing_on_disk` orphans.
        let purging_sibling = match fs::symlink_metadata(&staged_path) {
            Ok(_) => {
                // Safety net: confirm staged_path never aliases a protected OS path.
                self.guard.ensure_delete_allowed_on_disk(&staged_path)?;

                let lock_report = self
                    .lock_inspector
                    .inspect_path(&staged_path, &options.lock_options)?;
                if let Err(err) = lock_report.ensure_unlocked() {
                    store.append_audit_best_effort(
                        &NewAuditLog::failure(
                            AuditActionType::LockCheckBlocked,
                            &item.staged_path,
                            err.to_string(),
                        )
                        .with_created_at(purged_at),
                    );
                    return Err(err);
                }

                // Clean any stale leftover sibling first if one somehow coexists.
                if fs::symlink_metadata(&sibling).is_ok() {
                    self.guard.ensure_delete_allowed_on_disk(&sibling)?;
                    remove_path_cleanly(&sibling)?;
                }

                // Atomically isolate the staged payload to a sibling `.diskpulse_purging` path
                // BEFORE deleting and committing SQLite.
                fs::rename(&staged_path, &sibling)?;
                Some(sibling)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                match fs::symlink_metadata(&sibling) {
                    Ok(_) => {
                        self.guard.ensure_delete_allowed_on_disk(&sibling)?;
                        let lock_report = self
                            .lock_inspector
                            .inspect_path(&sibling, &options.lock_options)?;
                        if let Err(lock_err) = lock_report.ensure_unlocked() {
                            store.append_audit_best_effort(
                                &NewAuditLog::failure(
                                    AuditActionType::LockCheckBlocked,
                                    sibling.display().to_string(),
                                    lock_err.to_string(),
                                )
                                .with_created_at(purged_at),
                            );
                            return Err(lock_err);
                        }
                        Some(sibling)
                    }
                    Err(sib_err) if sib_err.kind() == std::io::ErrorKind::NotFound => None,
                    Err(sib_err) => return Err(ActionError::Io(sib_err)),
                }
            }
            Err(err) => return Err(ActionError::Io(err)),
        };
        let already_missing_on_disk = purging_sibling.is_none();

        // Honest reclamation accounting without double-counting:
        // - SameDrive purge NOW genuinely reclaims `size_bytes` on the source volume.
        // - CrossDrive purge frees `size_bytes` on the quarantine volume (source volume was
        //   already reclaimed at QuarantineMove time, so audit `reclaimed` is 0 to prevent
        //   double-counting total_reclaimed_bytes in `audit_logs`).
        let (source_volume_reclaimed_bytes, quarantine_volume_freed_bytes) =
            if already_missing_on_disk {
                (0, 0)
            } else {
                match item.location_mode {
                    QuarantineLocationMode::SameDrive => (item.size_bytes, item.size_bytes),
                    QuarantineLocationMode::CrossDrive => (0, item.size_bytes),
                }
            };

        let actor = confirmation
            .confirmed_by
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("explicit_user_confirmation");

        let detail = if already_missing_on_disk {
            format!(
                "manually purged {} item '{}' (confirmed_by={actor}); staged path '{}' was already absent on disk",
                item.location_mode, item.id, item.staged_path
            )
        } else {
            match item.location_mode {
                QuarantineLocationMode::SameDrive => format!(
                    "manually purged same_drive item '{}' (confirmed_by={actor}); {} bytes now genuinely reclaimed on source volume",
                    item.id, source_volume_reclaimed_bytes
                ),
                QuarantineLocationMode::CrossDrive => format!(
                    "manually purged cross_drive item '{}' (confirmed_by={actor}); {} bytes freed on quarantine volume (source volume already reclaimed at move time)",
                    item.id, quarantine_volume_freed_bytes
                ),
            }
        };

        // Delete the isolated `.diskpulse_purging` payload on disk BEFORE committing `purged`
        // and reclaimed space in SQLite. If disk deletion fails (e.g. AV lock or AccessDenied),
        // we MUST NOT mark the item `purged` or falsely claim reclaimed space.
        if let Some(ref sibling) = purging_sibling {
            if let Err(del_err) = remove_path_cleanly(sibling) {
                store.append_audit_best_effort(
                    &NewAuditLog::failure(
                        AuditActionType::QuarantinePurge,
                        &item.orig_path,
                        format!(
                            "manual purge failed while deleting staged payload '{}': {del_err}",
                            sibling.display()
                        ),
                    )
                    .with_created_at(purged_at),
                );
                return Err(del_err);
            }
        }
        cleanup_empty_item_wrapper(&staged_path, &item.id);

        let audit_log_id: i64 = (|| {
            let tx = store.conn.transaction()?;
            transition_quarantine_status_on_conn(
                &tx,
                &item.id,
                QuarantineItemStatus::Active,
                QuarantineItemStatus::Purged,
            )?;
            let audit_entry = append_audit_log_on_conn(
                &tx,
                &NewAuditLog::success(
                    AuditActionType::QuarantinePurge,
                    &item.orig_path,
                    detail,
                    source_volume_reclaimed_bytes,
                )
                .with_created_at(purged_at),
            )?;
            tx.commit()?;
            Ok::<i64, ActionError>(audit_entry.id)
        })()?;

        let mut updated = item;
        updated.status = QuarantineItemStatus::Purged;

        Ok(PurgeItemReport {
            item: updated,
            purged_at_ms: purged_at,
            source_volume_reclaimed_bytes,
            quarantine_volume_freed_bytes,
            already_missing_on_disk,
            audit_log_id,
        })
    }

    /// Manually purges all currently expired (`expire_at <= now_ms`) active items after explicit
    /// user confirmation. Never called automatically.
    pub fn purge_expired_confirmed(
        &self,
        store: &mut QuarantineStore,
        confirmation: &ManualPurgeConfirmation,
        options: &QuarantinePurgeOptions,
    ) -> Result<BatchPurgeReport, ActionError> {
        confirmation.ensure_confirmed()?;
        let checked_at_ms = options.now_ms.unwrap_or_else(current_epoch_ms);
        let reminder = store.list_expired_reminders(Some(checked_at_ms))?;

        let mut purged = Vec::new();
        let mut failed = Vec::new();
        let mut total_source_volume_reclaimed_bytes = 0u64;
        let mut total_quarantine_volume_freed_bytes = 0u64;

        let item_opts = QuarantinePurgeOptions {
            now_ms: Some(checked_at_ms),
            lock_options: options.lock_options.clone(),
        };

        for item in reminder.items {
            match self.purge_item(store, &item.id, confirmation, &item_opts) {
                Ok(report) => {
                    total_source_volume_reclaimed_bytes = total_source_volume_reclaimed_bytes
                        .saturating_add(report.source_volume_reclaimed_bytes);
                    total_quarantine_volume_freed_bytes = total_quarantine_volume_freed_bytes
                        .saturating_add(report.quarantine_volume_freed_bytes);
                    purged.push(report);
                }
                Err(err) => {
                    failed.push(PurgeFailure {
                        id: item.id,
                        orig_path: item.orig_path,
                        error_code: err.code().to_string(),
                        message: err.to_string(),
                    });
                }
            }
        }

        Ok(BatchPurgeReport {
            checked_at_ms,
            purged,
            failed,
            total_source_volume_reclaimed_bytes,
            total_quarantine_volume_freed_bytes,
        })
    }

    /// Executes a strongly-typed privileged quarantine or direct-delete filesystem operation
    /// inside the elevated Helper process (**never** touches user SQLite).
    pub fn execute_privileged_op(
        &self,
        op: &PrivilegedQuarantineOp,
    ) -> PrivilegedQuarantineResponse {
        match op {
            PrivilegedQuarantineOp::PlanQuarantine {
                source_path,
                children_only,
                ..
            } => {
                let opts = QuarantineMoveOptions {
                    children_only: *children_only,
                    ..QuarantineMoveOptions::default()
                };
                match self.plan_quarantine(source_path, &opts) {
                    Ok(plan) => PrivilegedQuarantineResponse::PlanQuarantine(plan),
                    Err(err) => privileged_response_from_action_error(err),
                }
            }
            PrivilegedQuarantineOp::ExecuteQuarantine {
                source_path,
                children_only,
                moved_at_ms,
                lock_check_mode,
                ..
            } => {
                let opts = QuarantineMoveOptions {
                    now_ms: Some(*moved_at_ms),
                    children_only: *children_only,
                    lock_check_mode: *lock_check_mode,
                    ..QuarantineMoveOptions::default()
                };
                match self.execute_quarantine_fs(source_path, &opts, *moved_at_ms) {
                    Ok(outcome) => PrivilegedQuarantineResponse::ExecuteQuarantine(outcome),
                    Err(err) => privileged_response_from_action_error(err),
                }
            }
            PrivilegedQuarantineOp::PlanDirectDelete {
                source_path,
                children_only,
            } => {
                let opts = QuarantineMoveOptions {
                    children_only: *children_only,
                    ..QuarantineMoveOptions::default()
                };
                match self.plan_direct_delete(source_path, &opts) {
                    Ok(plan) => PrivilegedQuarantineResponse::PlanDirectDelete(plan),
                    Err(err) => privileged_response_from_action_error(err),
                }
            }
            PrivilegedQuarantineOp::ExecuteDirectDelete {
                source_path,
                children_only,
                deleted_at_ms,
                lock_check_mode,
            } => {
                let opts = QuarantineMoveOptions {
                    now_ms: Some(*deleted_at_ms),
                    children_only: *children_only,
                    lock_check_mode: *lock_check_mode,
                    ..QuarantineMoveOptions::default()
                };
                match self.execute_direct_delete_fs(source_path, &opts, *deleted_at_ms) {
                    Ok(outcome) => PrivilegedQuarantineResponse::ExecuteDirectDelete(outcome),
                    Err(err) => privileged_response_from_action_error(err),
                }
            }
            PrivilegedQuarantineOp::ExecuteRestore { item } => {
                match self.execute_restore_fs(item, &QuarantineRestoreOptions::default()) {
                    Ok(outcome) => PrivilegedQuarantineResponse::ExecuteRestore(outcome),
                    Err(err) => privileged_response_from_action_error(err),
                }
            }
            PrivilegedQuarantineOp::ExecutePurge {
                item,
                confirmed,
                confirmed_by,
            } => {
                let confirmation = if *confirmed {
                    ManualPurgeConfirmation::confirmed(
                        confirmed_by
                            .as_deref()
                            .unwrap_or("explicit_user_confirmation"),
                    )
                } else {
                    ManualPurgeConfirmation::unconfirmed()
                };
                match self.execute_purge_fs(item, &confirmation, &QuarantinePurgeOptions::default())
                {
                    Ok(outcome) => PrivilegedQuarantineResponse::ExecutePurge(outcome),
                    Err(err) => privileged_response_from_action_error(err),
                }
            }
        }
    }

    /// Store-free filesystem execution of quarantine move (used by elevated Helper; UI commits
    /// SQLite via [`QuarantineStore::record_quarantine_fs_outcome`]).
    pub fn execute_quarantine_fs(
        &self,
        source: &Path,
        options: &QuarantineMoveOptions,
        moved_at: i64,
    ) -> Result<QuarantineFsOutcome, ActionError> {
        let canonical = self
            .guard
            .ensure_delete_scope_allowed_on_disk(source, options.children_only)?;
        if options.children_only {
            return self.execute_quarantine_children_only_fs(source, &canonical, options, moved_at);
        }

        let need_lengths = self.has_cross_drive_candidate(&canonical);
        let mut warnings = Vec::new();
        let stats = if options.lock_check_mode == LockCheckMode::FastTryAndLazyDiagnose {
            let root_meta = fs::symlink_metadata(source).map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    ActionError::PathNotFound {
                        path: source.to_path_buf(),
                    }
                } else {
                    ActionError::Io(err)
                }
            })?;
            if !is_reparse_entry_allowed(source, &root_meta, ReparseOperation::Quarantine) {
                return Err(ActionError::UnsupportedQuarantineTarget {
                    path: source.to_path_buf(),
                    reason: "reparse points (Junctions, symbolic links, or cloud placeholders) cannot be moved into quarantine".to_string(),
                });
            }
            let probe_tag = generate_quarantine_id(moved_at);
            if let Err(io_err) = probe_path_unlocked_fast(source, root_meta.is_dir(), &probe_tag) {
                return Err(self.diagnose_lock_on_io_error(source, io_err, &options.lock_options));
            }
            inspect_quarantine_source_inner(source, need_lengths)?
        } else {
            let s = inspect_quarantine_source_inner(source, need_lengths)?;
            let lock_report = self
                .lock_inspector
                .inspect_path(source, &options.lock_options)?;
            lock_report.ensure_unlocked()?;
            if lock_report.truncated {
                warnings.push(format!(
                    "占用检查已达到扫描上限（已核验 {} 个文件）。",
                    lock_report.scanned_file_count
                ));
            }
            s
        };

        let copy_budget = stats.physical_bytes.max(stats.logical_bytes);
        let mut destination = self.resolve_destination(&canonical, copy_budget)?;
        self.prepare_quarantine_root_for_write(&canonical, &mut destination)?;

        let leaf_name = source
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty())
            .ok_or_else(|| ActionError::InvalidPath {
                path: source.display().to_string(),
                reason: "quarantine source has no valid file/directory name".to_string(),
            })?;

        let item_id = generate_quarantine_id(moved_at);
        let item_dir = destination.quarantine_root.join(&item_id);
        let staged_path = item_dir.join(leaf_name);

        let cleanup_warning = match destination.location_mode {
            QuarantineLocationMode::SameDrive => {
                move_same_drive_atomic(source, &item_dir, &staged_path).map(|()| None)?
            }
            QuarantineLocationMode::CrossDrive => {
                move_cross_drive_verified_outcome_with_progress(
                    source,
                    &destination.quarantine_root,
                    &item_id,
                    leaf_name,
                    &stats,
                    &|_| {},
                )?
                .cleanup_warning
            }
        };

        let expire_at = moved_at.saturating_add(self.config.retention_ms());
        let (immediate_reclaim_bytes, staged_pending_bytes) = if cleanup_warning.is_some() {
            (0, 0)
        } else {
            honest_reclaim_split(destination.location_mode, stats.physical_bytes)
        };
        if let Some(ref w) = cleanup_warning {
            warnings.push(w.clone());
        }

        let item = QuarantineItem {
            id: item_id,
            orig_path: normalize_display_path(source),
            staged_path: normalize_display_path(&staged_path),
            location_mode: destination.location_mode,
            size_bytes: stats.physical_bytes,
            moved_at,
            expire_at,
            status: QuarantineItemStatus::Active,
        };

        let audit_detail = match destination.location_mode {
            QuarantineLocationMode::CrossDrive => format!(
                "quarantined (elevated helper) cross_drive ({} -> {}) to '{}'; {} bytes immediately reclaimed on {}",
                destination.source_volume,
                destination.destination_volume,
                item.staged_path,
                immediate_reclaim_bytes,
                destination.source_volume
            ),
            QuarantineLocationMode::SameDrive => format!(
                "staged (elevated helper) same_drive on {} at '{}'; {} bytes held pending manual purge (0 bytes reclaimed yet)",
                destination.source_volume,
                item.staged_path,
                staged_pending_bytes
            ),
        };

        Ok(QuarantineFsOutcome {
            item,
            destination,
            immediate_reclaim_bytes,
            staged_pending_bytes,
            file_count: stats.file_count,
            dir_count: stats.dir_count,
            children_only: false,
            skipped_children_count: 0,
            warnings,
            audit_detail,
        })
    }

    fn execute_quarantine_children_only_fs(
        &self,
        source: &Path,
        canonical: &str,
        options: &QuarantineMoveOptions,
        moved_at: i64,
    ) -> Result<QuarantineFsOutcome, ActionError> {
        let scan = if options.lock_check_mode == LockCheckMode::FastTryAndLazyDiagnose {
            self.inspect_children_only_candidates_fast(
                source,
                self.has_cross_drive_candidate(canonical),
                moved_at,
                &options.lock_options,
            )?
        } else {
            self.inspect_children_only_candidates(
                source,
                &options.lock_options,
                self.has_cross_drive_candidate(canonical),
            )?
        };
        if scan.candidates.is_empty() {
            return Err(ActionError::UnsupportedQuarantineTarget {
                path: source.to_path_buf(),
                reason: if scan.skipped_count > 0 {
                    format!(
                        "目录内无可清理子项（已自动跳过 {} 个被占用或受保护的活跃项，源目录本体保持完整）",
                        scan.skipped_count
                    )
                } else {
                    "目标目录当前为空，无需清理（源目录本体保持完整）".to_string()
                },
            });
        }

        let copy_budget = scan.total_physical_bytes.max(scan.total_logical_bytes);
        let mut destination = self.resolve_destination(canonical, copy_budget)?;
        self.prepare_quarantine_root_for_write(canonical, &mut destination)?;

        let leaf_name = source
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty())
            .ok_or_else(|| ActionError::InvalidPath {
                path: source.display().to_string(),
                reason: "quarantine source has no valid directory name".to_string(),
            })?;

        let item_id = generate_quarantine_id(moved_at);
        let item_dir = destination.quarantine_root.join(&item_id);
        let staged_path = item_dir.join(leaf_name);

        fs::create_dir_all(&staged_path)?;
        ensure_quarantine_root_safe(&destination)?;
        fs::write(
            item_dir.join(CHILDREN_ONLY_MARKER_NAME),
            b"children_only=1\n",
        )?;

        let mut moved_physical_bytes = 0u64;
        let mut reclaimed_physical_bytes = 0u64;
        let mut moved_file_count = 0u64;
        let mut moved_dir_count = 0u64;
        let mut moved_children = 0u64;
        let mut runtime_skipped = 0u64;
        let mut warnings = scan.warnings;

        for (idx, child) in scan.candidates.iter().enumerate() {
            let dst_child = staged_path.join(&child.name);
            let child_res: Result<Option<String>, ActionError> = match destination.location_mode {
                QuarantineLocationMode::SameDrive => fs::rename(&child.path, &dst_child)
                    .map(|()| None)
                    .map_err(ActionError::Io),
                QuarantineLocationMode::CrossDrive => {
                    let child_tag = format!("{item_id}_c{idx}");
                    move_child_cross_drive_verified_with_progress(
                        &child.path,
                        &dst_child,
                        &child_tag,
                        &child.stats,
                        &|_| {},
                    )
                }
            };
            match child_res {
                Ok(cleanup_warning) => {
                    moved_children = moved_children.saturating_add(1);
                    moved_physical_bytes =
                        moved_physical_bytes.saturating_add(child.stats.physical_bytes);
                    moved_file_count = moved_file_count.saturating_add(child.stats.file_count);
                    moved_dir_count = moved_dir_count.saturating_add(child.stats.dir_count);
                    if let Some(warn) = cleanup_warning {
                        warnings.push(warn);
                    } else {
                        reclaimed_physical_bytes =
                            reclaimed_physical_bytes.saturating_add(child.stats.physical_bytes);
                    }
                }
                Err(_) => {
                    runtime_skipped = runtime_skipped.saturating_add(1);
                }
            }
        }

        let skipped_children_count = scan.skipped_count.saturating_add(runtime_skipped);
        if runtime_skipped > 0 {
            warnings.push(format!(
                "执行期间有 {runtime_skipped} 个子项被新占用或受系统保护，已自动跳过且保留原位。"
            ));
        }

        if moved_children == 0 {
            let _ = remove_path_cleanly(&item_dir);
            return Err(ActionError::UnsupportedQuarantineTarget {
                path: source.to_path_buf(),
                reason:
                    "目录内所有子项均被进程占用或受系统保护，未移走任何文件（源目录本体保持完整）"
                        .to_string(),
            });
        }

        let expire_at = moved_at.saturating_add(self.config.retention_ms());
        let (immediate_reclaim_bytes, _) =
            honest_reclaim_split(destination.location_mode, reclaimed_physical_bytes);
        let (_, staged_pending_bytes) =
            honest_reclaim_split(destination.location_mode, moved_physical_bytes);

        let item = QuarantineItem {
            id: item_id,
            orig_path: normalize_display_path(source),
            staged_path: normalize_display_path(&staged_path),
            location_mode: destination.location_mode,
            size_bytes: moved_physical_bytes,
            moved_at,
            expire_at,
            status: QuarantineItemStatus::Active,
        };

        let audit_detail = match destination.location_mode {
            QuarantineLocationMode::CrossDrive => format!(
                "quarantined (elevated helper) children_only ({moved_children} children, {skipped_children_count} skipped) cross_drive ({} -> {}) to '{}'; {} bytes immediately reclaimed on {} (source root directory preserved)",
                destination.source_volume,
                destination.destination_volume,
                item.staged_path,
                immediate_reclaim_bytes,
                destination.source_volume
            ),
            QuarantineLocationMode::SameDrive => format!(
                "staged (elevated helper) children_only ({moved_children} children, {skipped_children_count} skipped) same_drive on {} at '{}'; {} bytes held pending manual purge (source root directory preserved)",
                destination.source_volume,
                item.staged_path,
                staged_pending_bytes
            ),
        };

        Ok(QuarantineFsOutcome {
            item,
            destination,
            immediate_reclaim_bytes,
            staged_pending_bytes,
            file_count: moved_file_count,
            dir_count: moved_dir_count,
            children_only: true,
            skipped_children_count,
            warnings,
            audit_detail,
        })
    }

    fn inspect_children_only_candidates_fast(
        &self,
        source: &Path,
        collect_file_lengths: bool,
        now_ms: i64,
        lock_options: &LockCheckOptions,
    ) -> Result<ChildrenOnlyScan, ActionError> {
        let (children, skipped_other) = self.enumerate_children_only_fast(source)?;
        let op_tag = generate_quarantine_id(now_ms);
        let mut candidates = Vec::with_capacity(children.len());
        let mut total_physical_bytes = 0u64;
        let mut total_logical_bytes = 0u64;
        let mut total_file_count = 0u64;
        let mut total_dir_count = 0u64;
        let mut skipped_locked = 0u64;
        let mut skipped_inspect = 0u64;
        let mut sample_failed: Vec<PathBuf> = Vec::new();

        for (idx, child) in children.into_iter().enumerate() {
            let probe_tag = format!("{op_tag}_p{idx}");
            if probe_path_unlocked_fast(&child.path, child.is_dir, &probe_tag).is_err() {
                skipped_locked = skipped_locked.saturating_add(1);
                if sample_failed.len() < 8 {
                    sample_failed.push(child.path);
                }
                continue;
            }
            let stats = match inspect_quarantine_source_inner(&child.path, collect_file_lengths) {
                Ok(s) => s,
                Err(_) => {
                    skipped_inspect = skipped_inspect.saturating_add(1);
                    continue;
                }
            };
            total_physical_bytes = total_physical_bytes.saturating_add(stats.physical_bytes);
            total_logical_bytes = total_logical_bytes.saturating_add(stats.logical_bytes);
            total_file_count = total_file_count.saturating_add(stats.file_count);
            total_dir_count = total_dir_count.saturating_add(stats.dir_count);
            candidates.push(ChildQuarantineCandidate {
                path: child.path,
                name: child.name,
                stats,
            });
        }

        let locking_processes = if candidates.is_empty() && !sample_failed.is_empty() {
            self.diagnose_children_only_all_locked(source, &sample_failed, lock_options)
        } else {
            Vec::new()
        };

        let skipped_count = skipped_locked
            .saturating_add(skipped_other)
            .saturating_add(skipped_inspect);
        let mut warnings = Vec::new();
        if skipped_locked > 0 {
            warnings.push(format!(
                "已自动跳过 {skipped_locked} 个正被进程占用的活跃临时子项，源目录本体将保持完整。"
            ));
        }
        if skipped_other.saturating_add(skipped_inspect) > 0 {
            warnings.push(format!(
                "已自动跳过 {} 个受保护、重解析点或无权访问的子项。",
                skipped_other.saturating_add(skipped_inspect)
            ));
        }

        Ok(ChildrenOnlyScan {
            candidates,
            total_physical_bytes,
            total_logical_bytes,
            total_file_count,
            total_dir_count,
            skipped_count,
            warnings,
            locking_processes,
        })
    }

    fn execute_direct_delete_children_only_fs_fast(
        &self,
        source: &Path,
        options: &QuarantineMoveOptions,
        deleted_at: i64,
    ) -> Result<DirectDeleteFsOutcome, ActionError> {
        let (children, initial_skipped) = self.enumerate_children_only_fast(source)?;
        if children.is_empty() {
            return Err(ActionError::UnsupportedQuarantineTarget {
                path: source.to_path_buf(),
                reason: if initial_skipped > 0 {
                    format!(
                        "目录内无可清理子项（已自动跳过 {} 个受保护或重解析点子项，源目录本体保持完整）",
                        initial_skipped
                    )
                } else {
                    "目标目录当前为空，无需清理（源目录本体保持完整）".to_string()
                },
            });
        }

        let op_id = generate_quarantine_id(deleted_at);
        let mut deleted_children = 0u64;
        let mut runtime_skipped = 0u64;
        let mut reclaimed_physical_bytes = 0u64;
        let mut deleted_file_count = 0u64;
        let mut deleted_dir_count = 0u64;
        let mut warnings = Vec::new();
        let mut sample_failed: Vec<PathBuf> = Vec::new();
        let noop_files = AtomicU64::new(0);
        let noop_bytes = AtomicU64::new(0);

        for (idx, child) in children.iter().enumerate() {
            let child_tag = format!("{op_id}_c{idx}");
            if !child.is_dir {
                if probe_file_unlocked_fast(&child.path).is_err() {
                    runtime_skipped = runtime_skipped.saturating_add(1);
                    if sample_failed.len() < 8 {
                        sample_failed.push(child.path.clone());
                    }
                    continue;
                }
                match remove_single_entry_cleanly(&child.path) {
                    Ok(()) => {
                        deleted_children = deleted_children.saturating_add(1);
                        reclaimed_physical_bytes =
                            reclaimed_physical_bytes.saturating_add(child.file_bytes);
                        deleted_file_count = deleted_file_count.saturating_add(1);
                    }
                    Err(_) => {
                        runtime_skipped = runtime_skipped.saturating_add(1);
                        if sample_failed.len() < 8 {
                            sample_failed.push(child.path.clone());
                        }
                    }
                }
                continue;
            }

            let Ok(sibling) =
                build_sibling_temp_path(&child.path, "diskpulse_deleting", &child_tag)
            else {
                runtime_skipped = runtime_skipped.saturating_add(1);
                continue;
            };
            if fs::rename(&child.path, &sibling).is_err() {
                runtime_skipped = runtime_skipped.saturating_add(1);
                if sample_failed.len() < 8 {
                    sample_failed.push(child.path.clone());
                }
                continue;
            }

            let mut child_stats = DeleteTreeStats::default();
            let res = remove_path_cleanly_with_stats(
                &sibling,
                &noop_files,
                &noop_bytes,
                &|_, _| {},
                &mut child_stats,
            );
            deleted_children = deleted_children.saturating_add(1);
            deleted_file_count = deleted_file_count.saturating_add(child_stats.files_deleted);
            deleted_dir_count = deleted_dir_count.saturating_add(child_stats.dirs_deleted);
            reclaimed_physical_bytes =
                reclaimed_physical_bytes.saturating_add(child_stats.bytes_deleted);
            if let Err(err) = res {
                warnings.push(format!(
                    "子项 '{}' 删除期间有少量文件被占用，残余目录 '{}' 未完全清空：{err}",
                    child.path.display(),
                    sibling.display()
                ));
            }
        }

        let skipped_children_count = initial_skipped.saturating_add(runtime_skipped);
        if runtime_skipped > 0 {
            warnings.push(format!(
                "执行期间有 {runtime_skipped} 个子项被占用或受系统保护，已自动跳过且保留原位。"
            ));
        }
        if deleted_children == 0 {
            let processes = self.diagnose_children_only_all_locked(
                source,
                &sample_failed,
                &options.lock_options,
            );
            if !processes.is_empty() {
                return Err(ActionError::LockedByProcesses {
                    path: source.to_path_buf(),
                    processes,
                });
            }
            return Err(ActionError::UnsupportedQuarantineTarget {
                path: source.to_path_buf(),
                reason:
                    "目录内所有子项均被进程占用或受系统保护，未删除任何文件（源目录本体保持完整）"
                        .to_string(),
            });
        }

        let orig_path = normalize_display_path(source);
        let audit_detail = format!(
            "directly deleted (elevated helper) children_only ({deleted_children} children, {skipped_children_count} skipped) inside '{orig_path}'; {reclaimed_physical_bytes} bytes immediately reclaimed (source root directory preserved)"
        );
        Ok(DirectDeleteFsOutcome {
            orig_path,
            reclaimed_bytes: reclaimed_physical_bytes,
            file_count: deleted_file_count,
            dir_count: deleted_dir_count,
            children_only: true,
            skipped_children_count,
            warnings,
            audit_detail,
            partial_failure: false,
            remaining_files: 0,
            remaining_bytes: 0,
            leftover_path: None,
        })
    }

    /// Store-free filesystem execution of controlled direct delete (used by elevated Helper;
    /// UI commits `audit_logs` via [`QuarantineStore::record_direct_delete_fs_outcome`]).
    pub fn execute_direct_delete_fs(
        &self,
        source: &Path,
        options: &QuarantineMoveOptions,
        deleted_at: i64,
    ) -> Result<DirectDeleteFsOutcome, ActionError> {
        self.guard
            .ensure_delete_scope_allowed_on_disk(source, options.children_only)?;

        if options.children_only {
            if options.lock_check_mode == LockCheckMode::FastTryAndLazyDiagnose {
                return self
                    .execute_direct_delete_children_only_fs_fast(source, options, deleted_at);
            }
            let scan =
                self.inspect_children_only_candidates(source, &options.lock_options, false)?;
            if scan.candidates.is_empty() {
                return Err(ActionError::UnsupportedQuarantineTarget {
                    path: source.to_path_buf(),
                    reason: if scan.skipped_count > 0 {
                        format!(
                            "目录内无可清理子项（已自动跳过 {} 个被占用或受保护的活跃项，源目录本体保持完整）",
                            scan.skipped_count
                        )
                    } else {
                        "目标目录当前为空，无需清理（源目录本体保持完整）".to_string()
                    },
                });
            }

            let op_id = generate_quarantine_id(deleted_at);
            let mut deleted_children = 0u64;
            let mut runtime_skipped = 0u64;
            let mut reclaimed_physical_bytes = 0u64;
            let mut deleted_file_count = 0u64;
            let mut deleted_dir_count = 0u64;
            let mut warnings = scan.warnings;

            for (idx, child) in scan.candidates.iter().enumerate() {
                let child_tag = format!("{op_id}_c{idx}");
                if !child.stats.is_dir {
                    match remove_single_entry_cleanly(&child.path) {
                        Ok(()) => {
                            deleted_children = deleted_children.saturating_add(1);
                            reclaimed_physical_bytes =
                                reclaimed_physical_bytes.saturating_add(child.stats.physical_bytes);
                            deleted_file_count =
                                deleted_file_count.saturating_add(child.stats.file_count);
                        }
                        Err(_) => {
                            runtime_skipped = runtime_skipped.saturating_add(1);
                        }
                    }
                    continue;
                }

                let Ok(sibling) =
                    build_sibling_temp_path(&child.path, "diskpulse_deleting", &child_tag)
                else {
                    runtime_skipped = runtime_skipped.saturating_add(1);
                    continue;
                };
                if fs::rename(&child.path, &sibling).is_err() {
                    runtime_skipped = runtime_skipped.saturating_add(1);
                    continue;
                }

                deleted_children = deleted_children.saturating_add(1);
                deleted_file_count = deleted_file_count.saturating_add(child.stats.file_count);
                deleted_dir_count = deleted_dir_count.saturating_add(child.stats.dir_count);
                match remove_path_cleanly(&sibling) {
                    Ok(()) => {
                        reclaimed_physical_bytes =
                            reclaimed_physical_bytes.saturating_add(child.stats.physical_bytes);
                    }
                    Err(err) => {
                        let remaining = inspect_quarantine_source(&sibling)
                            .map(|st| st.physical_bytes)
                            .unwrap_or(child.stats.physical_bytes);
                        reclaimed_physical_bytes = reclaimed_physical_bytes
                            .saturating_add(child.stats.physical_bytes.saturating_sub(remaining));
                        warnings.push(format!(
                            "子项 '{}' 删除期间有少量文件被占用，残余目录 '{}' 未完全清空：{err}",
                            child.path.display(),
                            sibling.display()
                        ));
                    }
                }
            }

            let skipped_children_count = scan.skipped_count.saturating_add(runtime_skipped);
            if runtime_skipped > 0 {
                warnings.push(format!(
                    "执行期间有 {runtime_skipped} 个子项被新占用或受系统保护，已自动跳过且保留原位。"
                ));
            }
            if deleted_children == 0 {
                return Err(ActionError::UnsupportedQuarantineTarget {
                    path: source.to_path_buf(),
                    reason: "目录内所有子项均被进程占用或受系统保护，未删除任何文件（源目录本体保持完整）"
                        .to_string(),
                });
            }

            let orig_path = normalize_display_path(source);
            let audit_detail = format!(
                "directly deleted (elevated helper) children_only ({deleted_children} children, {skipped_children_count} skipped) inside '{orig_path}'; {reclaimed_physical_bytes} bytes immediately reclaimed (source root directory preserved)"
            );
            return Ok(DirectDeleteFsOutcome {
                orig_path,
                reclaimed_bytes: reclaimed_physical_bytes,
                file_count: deleted_file_count,
                dir_count: deleted_dir_count,
                children_only: true,
                skipped_children_count,
                warnings,
                audit_detail,
                partial_failure: false,
                remaining_files: 0,
                remaining_bytes: 0,
                leftover_path: None,
            });
        }

        if options.lock_check_mode == LockCheckMode::FastTryAndLazyDiagnose {
            let root_meta = fs::symlink_metadata(source).map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    ActionError::PathNotFound {
                        path: source.to_path_buf(),
                    }
                } else {
                    ActionError::Io(err)
                }
            })?;
            if !is_reparse_entry_allowed(source, &root_meta, ReparseOperation::Quarantine) {
                return Err(ActionError::UnsupportedQuarantineTarget {
                    path: source.to_path_buf(),
                    reason: "reparse points (Junctions, symbolic links, or cloud placeholders) cannot be directly deleted".to_string(),
                });
            }
            if root_meta.is_file() {
                if let Err(io_err) = probe_file_unlocked_fast(source) {
                    return Err(self.diagnose_lock_on_io_error(
                        source,
                        io_err,
                        &options.lock_options,
                    ));
                }
            }
            let op_id = generate_quarantine_id(deleted_at);
            let deleting_sibling = build_sibling_temp_path(source, "diskpulse_deleting", &op_id)?;
            if let Err(io_err) = fs::rename(source, &deleting_sibling) {
                return Err(self.diagnose_lock_on_io_error(source, io_err, &options.lock_options));
            }
            let mut warnings = Vec::new();
            let (
                reclaimed_bytes,
                file_count,
                dir_count,
                partial_failure,
                remaining_files,
                remaining_bytes,
                leftover_path,
            ) = match remove_path_cleanly_parallel_with_stats(&deleting_sibling, &|_| {}) {
                Ok(del_stats) => (
                    del_stats.bytes_deleted,
                    del_stats.files_deleted,
                    del_stats.dirs_deleted,
                    false,
                    0,
                    0,
                    None,
                ),
                Err((del_stats, err)) => {
                    let rem_stats = inspect_quarantine_source_light(&deleting_sibling).ok();
                    let rem_files = rem_stats.as_ref().map(|s| s.file_count).unwrap_or(1);
                    let rem_bytes = rem_stats.as_ref().map(|s| s.physical_bytes).unwrap_or(0);
                    let leftover_str = normalize_display_path(&deleting_sibling);
                    warnings.push(format!(
                        "仅完成部分清理，暂存目录 '{}' 中仍有 {} 个文件（{} 字节）被进程占用未完全删除：{err}",
                        leftover_str, rem_files, rem_bytes
                    ));
                    (
                        del_stats.bytes_deleted,
                        del_stats.files_deleted,
                        del_stats.dirs_deleted,
                        true,
                        rem_files,
                        rem_bytes,
                        Some(leftover_str),
                    )
                }
            };
            let orig_path = normalize_display_path(source);
            let audit_detail = if partial_failure {
                format!(
                    "partially deleted (elevated helper) safe cache '{}' ({} files deleted, {} remaining in '{}'); {} bytes immediately reclaimed",
                    orig_path,
                    file_count,
                    remaining_files,
                    leftover_path.as_deref().unwrap_or(""),
                    reclaimed_bytes
                )
            } else {
                format!(
                    "directly deleted (elevated helper) safe cache '{}' ({} files, {} dirs); {} bytes immediately reclaimed",
                    orig_path, file_count, dir_count, reclaimed_bytes
                )
            };
            return Ok(DirectDeleteFsOutcome {
                orig_path,
                reclaimed_bytes,
                file_count,
                dir_count,
                children_only: false,
                skipped_children_count: 0,
                warnings,
                audit_detail,
                partial_failure,
                remaining_files,
                remaining_bytes,
                leftover_path,
            });
        }

        let stats = inspect_quarantine_source_light(source)?;
        let lock_report = self
            .lock_inspector
            .inspect_path(source, &options.lock_options)?;
        lock_report.ensure_unlocked()?;

        let mut warnings = Vec::new();
        if lock_report.truncated {
            warnings.push(format!(
                "占用检查已达到扫描上限（已核验 {} 个文件）。",
                lock_report.scanned_file_count
            ));
        }

        let op_id = generate_quarantine_id(deleted_at);
        let deleting_sibling = build_sibling_temp_path(source, "diskpulse_deleting", &op_id)?;
        fs::rename(source, &deleting_sibling)?;

        let (reclaimed_bytes, partial_failure, remaining_files, remaining_bytes, leftover_path) =
            match remove_path_cleanly(&deleting_sibling) {
                Ok(()) => (stats.physical_bytes, false, 0, 0, None),
                Err(err) => {
                    let rem_stats = inspect_quarantine_source_light(&deleting_sibling).ok();
                    let rem_bytes = rem_stats
                        .as_ref()
                        .map(|s| s.physical_bytes)
                        .unwrap_or(stats.physical_bytes);
                    let rem_files = rem_stats
                        .as_ref()
                        .map(|s| s.file_count)
                        .unwrap_or(stats.file_count.max(1));
                    let partial = stats.physical_bytes.saturating_sub(rem_bytes);
                    let leftover_str = normalize_display_path(&deleting_sibling);
                    warnings.push(format!(
                        "仅完成部分清理，暂存目录 '{}' 中仍有 {} 个文件（{} 字节）被进程占用未完全删除：{err}",
                        leftover_str, rem_files, rem_bytes
                    ));
                    (partial, true, rem_files, rem_bytes, Some(leftover_str))
                }
            };

        let orig_path = normalize_display_path(source);
        let audit_detail = if partial_failure {
            format!(
                "partially deleted (elevated helper) safe cache '{orig_path}' ({} files scanned, {} remaining in '{}'); {reclaimed_bytes} bytes immediately reclaimed",
                stats.file_count,
                remaining_files,
                leftover_path.as_deref().unwrap_or("")
            )
        } else {
            format!(
                "directly deleted (elevated helper) safe cache '{orig_path}' ({} files, {} dirs); {reclaimed_bytes} bytes immediately reclaimed",
                stats.file_count, stats.dir_count
            )
        };
        Ok(DirectDeleteFsOutcome {
            orig_path,
            reclaimed_bytes,
            file_count: stats.file_count.saturating_sub(remaining_files),
            dir_count: stats.dir_count,
            children_only: false,
            skipped_children_count: 0,
            warnings,
            audit_detail,
            partial_failure,
            remaining_files,
            remaining_bytes,
            leftover_path,
        })
    }

    /// Store-free filesystem restore for an `Active` quarantine item (strictly validates that
    /// `item.staged_path` lies inside a legitimate DiskPulse quarantine root and `item.orig_path`
    /// passes [`PathGuard`]).
    pub fn execute_restore_fs(
        &self,
        item: &QuarantineItem,
        options: &QuarantineRestoreOptions,
    ) -> Result<RestoreFsOutcome, ActionError> {
        if item.status != QuarantineItemStatus::Active {
            return Err(ActionError::InvalidQuarantineState {
                id: item.id.clone(),
                current_status: item.status.as_str().to_string(),
                expected: QuarantineItemStatus::Active.as_str(),
            });
        }
        validate_staged_path_is_quarantine_payload(item, &self.config)?;

        let orig_path = PathBuf::from(&item.orig_path);
        let staged_path = PathBuf::from(&item.staged_path);
        self.guard.ensure_delete_allowed_on_disk(&orig_path)?;

        let staged_stats = inspect_quarantine_source(&staged_path)?;
        let is_children_only = staged_path
            .parent()
            .is_some_and(|p| p.join(CHILDREN_ONLY_MARKER_NAME).is_file());

        let mut children_to_restore: Vec<(PathBuf, PathBuf, TreeStats)> = Vec::new();
        if is_children_only {
            match fs::symlink_metadata(&orig_path) {
                Ok(meta) => {
                    if is_metadata_reparse_point(&meta) || !meta.is_dir() {
                        return Err(ActionError::RestoreTargetOccupied { orig_path });
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(ActionError::Io(err)),
            }
            for entry_res in fs::read_dir(&staged_path)? {
                let entry = entry_res?;
                let child_src = entry.path();
                let child_dst = orig_path.join(entry.file_name());
                match fs::symlink_metadata(&child_dst) {
                    Ok(_) => {
                        return Err(ActionError::RestoreTargetOccupied {
                            orig_path: child_dst,
                        });
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(ActionError::Io(err)),
                }
                let child_stats = inspect_quarantine_source(&child_src)?;
                children_to_restore.push((child_src, child_dst, child_stats));
            }
        } else {
            match fs::symlink_metadata(&orig_path) {
                Ok(_) => return Err(ActionError::RestoreTargetOccupied { orig_path }),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(ActionError::Io(err)),
            }
        }

        let lock_report = self
            .lock_inspector
            .inspect_path(&staged_path, &options.lock_options)?;
        lock_report.ensure_unlocked()?;

        let same_drive = paths_on_same_drive(&staged_path, &orig_path);
        if is_children_only {
            fs::create_dir_all(&orig_path)?;
            if !same_drive {
                let copy_budget = staged_stats.physical_bytes.max(staged_stats.logical_bytes);
                let required = self.config.required_space_with_margin(copy_budget);
                let available = self.volume_probe.available_space(&orig_path)?;
                if available < required {
                    return Err(ActionError::InsufficientSpace {
                        path: orig_path,
                        required_bytes: required,
                        available_bytes: available,
                    });
                }
            }
            let mut moved_pairs: Vec<(PathBuf, PathBuf)> = Vec::new();
            for (idx, (child_src, child_dst, child_stats)) in children_to_restore.iter().enumerate()
            {
                let res = if same_drive {
                    move_without_overwrite(child_src, child_dst)
                } else {
                    restore_cross_drive_stage_to_orig(
                        child_src,
                        child_dst,
                        &format!("{}_r{idx}", item.id),
                        child_stats,
                    )
                };
                if let Err(err) = res {
                    for (prev_src, prev_dst) in moved_pairs.into_iter().rev() {
                        if same_drive {
                            let _ = fs::rename(&prev_dst, &prev_src);
                        } else {
                            let _ = remove_path_cleanly(&prev_dst);
                        }
                    }
                    return Err(err);
                }
                moved_pairs.push((child_src.clone(), child_dst.clone()));
            }
            let _ = remove_path_cleanly(&staged_path);
        } else {
            if let Some(parent) = orig_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            if same_drive {
                move_without_overwrite(&staged_path, &orig_path)?;
            } else {
                let copy_budget = staged_stats.physical_bytes.max(staged_stats.logical_bytes);
                let required = self.config.required_space_with_margin(copy_budget);
                let available = self.volume_probe.available_space(&orig_path)?;
                if available < required {
                    return Err(ActionError::InsufficientSpace {
                        path: orig_path,
                        required_bytes: required,
                        available_bytes: available,
                    });
                }
                restore_cross_drive_stage_to_orig(
                    &staged_path,
                    &orig_path,
                    &item.id,
                    &staged_stats,
                )?;
                let _ = remove_path_cleanly(&staged_path);
            }
        }
        cleanup_empty_item_wrapper(&staged_path, &item.id);

        Ok(RestoreFsOutcome {
            restored_bytes: staged_stats.physical_bytes,
            children_only: is_children_only,
        })
    }

    /// Store-free filesystem purge for an explicitly confirmed `Active` quarantine item (strictly
    /// validates `item.staged_path` resides inside a DiskPulse quarantine root).
    pub fn execute_purge_fs(
        &self,
        item: &QuarantineItem,
        confirmation: &ManualPurgeConfirmation,
        options: &QuarantinePurgeOptions,
    ) -> Result<PurgeFsOutcome, ActionError> {
        confirmation.ensure_confirmed()?;
        if item.status != QuarantineItemStatus::Active {
            return Err(ActionError::InvalidQuarantineState {
                id: item.id.clone(),
                current_status: item.status.as_str().to_string(),
                expected: QuarantineItemStatus::Active.as_str(),
            });
        }
        validate_staged_path_is_quarantine_payload(item, &self.config)?;

        let staged_path = PathBuf::from(&item.staged_path);
        let sibling = build_sibling_temp_path(&staged_path, "diskpulse_purging", &item.id)?;
        let purging_sibling = match fs::symlink_metadata(&staged_path) {
            Ok(_) => {
                self.guard.ensure_delete_allowed_on_disk(&staged_path)?;
                let lock_report = self
                    .lock_inspector
                    .inspect_path(&staged_path, &options.lock_options)?;
                lock_report.ensure_unlocked()?;
                if fs::symlink_metadata(&sibling).is_ok() {
                    self.guard.ensure_delete_allowed_on_disk(&sibling)?;
                    remove_path_cleanly(&sibling)?;
                }
                fs::rename(&staged_path, &sibling)?;
                Some(sibling)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                match fs::symlink_metadata(&sibling) {
                    Ok(_) => {
                        self.guard.ensure_delete_allowed_on_disk(&sibling)?;
                        let lock_report = self
                            .lock_inspector
                            .inspect_path(&sibling, &options.lock_options)?;
                        lock_report.ensure_unlocked()?;
                        Some(sibling)
                    }
                    Err(sib_err) if sib_err.kind() == std::io::ErrorKind::NotFound => None,
                    Err(sib_err) => return Err(ActionError::Io(sib_err)),
                }
            }
            Err(err) => return Err(ActionError::Io(err)),
        };

        let already_missing_on_disk = purging_sibling.is_none();
        if let Some(ref sib) = purging_sibling {
            remove_path_cleanly(sib)?;
        }
        cleanup_empty_item_wrapper(&staged_path, &item.id);

        let (source_volume_reclaimed_bytes, quarantine_volume_freed_bytes) =
            if already_missing_on_disk {
                (0, 0)
            } else {
                match item.location_mode {
                    QuarantineLocationMode::SameDrive => (item.size_bytes, item.size_bytes),
                    QuarantineLocationMode::CrossDrive => (0, item.size_bytes),
                }
            };

        Ok(PurgeFsOutcome {
            source_volume_reclaimed_bytes,
            quarantine_volume_freed_bytes,
            already_missing_on_disk,
        })
    }
}

/// Strongly-typed privileged quarantine / direct-delete operation dispatched over Helper IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PrivilegedQuarantineOp {
    PlanQuarantine {
        source_path: PathBuf,
        children_only: bool,
        mode_policy: QuarantineModePolicy,
    },
    ExecuteQuarantine {
        source_path: PathBuf,
        children_only: bool,
        mode_policy: QuarantineModePolicy,
        moved_at_ms: i64,
        #[serde(default)]
        lock_check_mode: LockCheckMode,
    },
    PlanDirectDelete {
        source_path: PathBuf,
        children_only: bool,
    },
    ExecuteDirectDelete {
        source_path: PathBuf,
        children_only: bool,
        deleted_at_ms: i64,
        #[serde(default)]
        lock_check_mode: LockCheckMode,
    },
    ExecuteRestore {
        item: QuarantineItem,
    },
    ExecutePurge {
        item: QuarantineItem,
        confirmed: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmed_by: Option<String>,
    },
}

impl PrivilegedQuarantineOp {
    pub fn is_mutating(&self) -> bool {
        !matches!(
            self,
            Self::PlanQuarantine { .. } | Self::PlanDirectDelete { .. }
        )
    }
}

/// Filesystem-only outcome returned by Helper after moving a target into quarantine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineFsOutcome {
    pub item: QuarantineItem,
    pub destination: ResolvedQuarantineDestination,
    pub immediate_reclaim_bytes: u64,
    pub staged_pending_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub children_only: bool,
    pub skipped_children_count: u64,
    #[serde(default)]
    pub warnings: Vec<String>,
    pub audit_detail: String,
}

/// Filesystem-only outcome returned by Helper after controlled direct deletion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectDeleteFsOutcome {
    pub orig_path: String,
    pub reclaimed_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub children_only: bool,
    pub skipped_children_count: u64,
    #[serde(default)]
    pub warnings: Vec<String>,
    pub audit_detail: String,
    #[serde(default)]
    pub partial_failure: bool,
    #[serde(default)]
    pub remaining_files: u64,
    #[serde(default)]
    pub remaining_bytes: u64,
    #[serde(default)]
    pub leftover_path: Option<String>,
}

/// Filesystem-only outcome returned by Helper after restoring a quarantined item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreFsOutcome {
    pub restored_bytes: u64,
    pub children_only: bool,
}

/// Filesystem-only outcome returned by Helper after permanently purging a quarantined item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeFsOutcome {
    pub source_volume_reclaimed_bytes: u64,
    pub quarantine_volume_freed_bytes: u64,
    pub already_missing_on_disk: bool,
}

/// Structured response envelope returned by Helper for [`PrivilegedQuarantineOp`], preserving
/// Restart Manager locking process details and machine-readable guardrail error codes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum PrivilegedQuarantineResponse {
    PlanQuarantine(QuarantinePlan),
    ExecuteQuarantine(QuarantineFsOutcome),
    PlanDirectDelete(DirectDeletePlan),
    ExecuteDirectDelete(DirectDeleteFsOutcome),
    ExecuteRestore(RestoreFsOutcome),
    ExecutePurge(PurgeFsOutcome),
    LockedByProcesses {
        path: String,
        processes: Vec<LockingProcess>,
    },
    ActionBlocked {
        code: String,
        message: String,
    },
}

fn privileged_response_from_action_error(err: ActionError) -> PrivilegedQuarantineResponse {
    match err {
        ActionError::LockedByProcesses { path, processes } => {
            PrivilegedQuarantineResponse::LockedByProcesses {
                path: path.display().to_string(),
                processes,
            }
        }
        other => PrivilegedQuarantineResponse::ActionBlocked {
            code: other.code().to_string(),
            message: other.to_string(),
        },
    }
}

/// Returns `true` when `err` represents a filesystem permission error (e.g. Win32 `ERROR_ACCESS_DENIED` / os error 5).
pub fn is_permission_denied_action_error(err: &ActionError) -> bool {
    match err {
        ActionError::Io(io_err) => {
            io_err.kind() == std::io::ErrorKind::PermissionDenied
                || io_err.raw_os_error() == Some(5)
        }
        _ => false,
    }
}

/// Proactively detects Windows system ACL paths that cannot be mutated by a standard non-elevated
/// user account (e.g. `%WINDIR%\ServiceProfiles\...\DeliveryOptimization\Cache`, `%WINDIR%\Temp`,
/// `%WINDIR%\Minidump`, `%WINDIR%\MEMORY.DMP`, `%WINDIR%\Logs\CBS`, `%WINDIR%\Logs\DISM`,
/// `%WINDIR%\SoftwareDistribution\Download`, `%PROGRAMDATA%\Microsoft\Windows\DeliveryOptimization`,
/// `%PROGRAMDATA%\chocolatey`, `%PROGRAMFILES%`).
pub fn path_requires_elevation_for_mutation(
    path: &Path,
    user_ctx: &core_protocol::UserContext,
) -> bool {
    let path_str = path.to_string_lossy();
    let Ok(canon) = canonicalize_action_path(&path_str) else {
        return false;
    };
    let system_drive = std::env::var("SYSTEMDRIVE")
        .ok()
        .and_then(|v| normalize_drive_upper(&v))
        .unwrap_or_else(|| "C:".to_string());
    let windir = std::env::var("WINDIR")
        .or_else(|_| std::env::var("SystemRoot"))
        .unwrap_or_else(|_| format!(r"{system_drive}\Windows"));
    let program_data =
        std::env::var("ProgramData").unwrap_or_else(|_| format!(r"{system_drive}\ProgramData"));
    let program_files =
        std::env::var("ProgramFiles").unwrap_or_else(|_| format!(r"{system_drive}\Program Files"));
    let program_files_x86 = std::env::var("ProgramFiles(x86)")
        .unwrap_or_else(|_| format!(r"{system_drive}\Program Files (x86)"));

    let _ = user_ctx; // Reserved for future user-profile specific ACL heuristics.

    let do_pd = format!(r"{program_data}\Microsoft\Windows\DeliveryOptimization");
    let choco_pd = format!(r"{program_data}\chocolatey");
    let check_roots = [
        canonicalize_action_path(&windir).ok(),
        canonicalize_action_path(&program_files).ok(),
        canonicalize_action_path(&program_files_x86).ok(),
        canonicalize_action_path(&do_pd).ok(),
        canonicalize_action_path(&choco_pd).ok(),
    ];

    check_roots
        .into_iter()
        .flatten()
        .any(|root| is_exact_or_under(&canon, &root))
}

/// Strictly validates that `item.staged_path` belongs to a legitimate DiskPulse quarantine root
/// (`<Drive>:\.DiskPulseQuarantine\q_...\<leaf>`, `<SystemDrive>:\ProgramData\DiskPulse\Quarantine\q_...\<leaf>`,
/// or an explicit test override) so an elevated Helper can never be tricked into restoring from or
/// purging an arbitrary host path.
pub fn validate_staged_path_is_quarantine_payload(
    item: &QuarantineItem,
    config: &QuarantineConfig,
) -> Result<(), ActionError> {
    let valid_prefix = item.id.starts_with("qrn-") || item.id.starts_with("q_");
    if !valid_prefix
        || item.id.len() < 5
        || !item
            .id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(ActionError::InvalidPath {
            path: item.staged_path.clone(),
            reason: format!("invalid quarantine item id '{}'", item.id),
        });
    }

    let canon_staged = canonicalize_action_path(&item.staged_path)?;
    let canon_path = PathBuf::from(&canon_staged);

    let Some(item_dir) = canon_path.parent() else {
        return Err(ActionError::InvalidPath {
            path: item.staged_path.clone(),
            reason: "staged_path missing item wrapper directory".to_string(),
        });
    };
    let wrapper_name = item_dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if !wrapper_name.eq_ignore_ascii_case(&item.id) {
        return Err(ActionError::InvalidPath {
            path: item.staged_path.clone(),
            reason: format!(
                "staged_path parent '{}' does not match quarantine item id '{}'",
                wrapper_name, item.id
            ),
        });
    }

    let Some(q_root) = item_dir.parent() else {
        return Err(ActionError::InvalidPath {
            path: item.staged_path.clone(),
            reason: "staged_path missing quarantine root".to_string(),
        });
    };
    let q_root_str = q_root.to_string_lossy();
    let q_root_canon = canonicalize_action_path(&q_root_str)?;
    let q_root_path = Path::new(&q_root_canon);

    let matches_standard_cross = q_root_path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case(CROSS_DRIVE_QUARANTINE_DIR_NAME))
        && q_root_path.parent().and_then(|p| p.parent()).is_none();

    let system_drive =
        normalize_drive_upper(&config.system_drive).unwrap_or_else(|| "C:".to_string());
    let standard_same_str = format!(r"{system_drive}\{SAME_DRIVE_SYSTEM_QUARANTINE_SUBDIR}");
    let standard_same_root = canonicalize_action_path(&standard_same_str).ok();
    let matches_standard_same = standard_same_root
        .as_deref()
        .is_some_and(|r| r.eq_ignore_ascii_case(&q_root_canon));
    let matches_standard_user_local_same =
        is_standard_user_local_same_drive_quarantine_root(&q_root_canon, &system_drive);
    // Also recognize the current process's own same-drive `%LOCALAPPDATA%\DiskPulse\.DiskPulseQuarantine`
    // so redirected profiles on the system volume (e.g. `C:\Profiles\Alice\Local`) remain restorable
    // and purgeable without accepting arbitrary host paths.
    let matches_current_user_local_same =
        resolve_user_local_same_drive_quarantine_root(&system_drive, None)
            .and_then(|p| canonicalize_action_path(&p.to_string_lossy()).ok())
            .is_some_and(|r| r.eq_ignore_ascii_case(&q_root_canon));

    let matches_override = [
        config.cross_drive_root_override.as_ref(),
        config.same_drive_root_override.as_ref(),
    ]
    .into_iter()
    .flatten()
    .filter_map(|p| {
        let s = p.to_string_lossy();
        canonicalize_action_path(&s).ok()
    })
    .any(|r| r.eq_ignore_ascii_case(&q_root_canon));

    if !matches_standard_cross
        && !matches_standard_same
        && !matches_standard_user_local_same
        && !matches_current_user_local_same
        && !matches_override
    {
        return Err(ActionError::InvalidPath {
            path: item.staged_path.clone(),
            reason: format!(
                "staged_path root '{}' is outside recognized DiskPulse quarantine roots",
                q_root_canon
            ),
        });
    }

    for dir_to_check in [q_root, item_dir] {
        if let Ok(meta) = fs::symlink_metadata(dir_to_check) {
            if is_metadata_reparse_point(&meta) {
                return Err(ActionError::UnsupportedQuarantineTarget {
                    path: dir_to_check.to_path_buf(),
                    reason: "quarantine directory must not be a symlink or reparse point"
                        .to_string(),
                });
            }
        }
    }

    Ok(())
}

impl QuarantineStore {
    /// Atomically persists a completed elevated-Helper [`QuarantineFsOutcome`] into local SQLite
    /// (`quarantine_items` + immutable `audit_logs`) inside the normal-privilege UI process.
    pub fn record_quarantine_fs_outcome(
        &mut self,
        outcome: &QuarantineFsOutcome,
    ) -> Result<QuarantineMoveReport, ActionError> {
        let audit_log_id: i64 = {
            let tx = self.conn.transaction()?;
            insert_quarantine_item_on_conn(&tx, &outcome.item)?;
            let audit_entry = append_audit_log_on_conn(
                &tx,
                &NewAuditLog::success(
                    AuditActionType::QuarantineMove,
                    &outcome.item.orig_path,
                    &outcome.audit_detail,
                    outcome.immediate_reclaim_bytes,
                )
                .with_created_at(outcome.item.moved_at),
            )?;
            tx.commit()?;
            audit_entry.id
        };

        Ok(QuarantineMoveReport {
            item: outcome.item.clone(),
            destination: outcome.destination.clone(),
            immediate_reclaim_bytes: outcome.immediate_reclaim_bytes,
            staged_pending_bytes: outcome.staged_pending_bytes,
            file_count: outcome.file_count,
            dir_count: outcome.dir_count,
            audit_log_id,
            children_only: outcome.children_only,
            skipped_children_count: outcome.skipped_children_count,
            warnings: outcome.warnings.clone(),
        })
    }

    /// Persists a completed elevated-Helper [`DirectDeleteFsOutcome`] into immutable `audit_logs`.
    pub fn record_direct_delete_fs_outcome(
        &mut self,
        outcome: &DirectDeleteFsOutcome,
        deleted_at: i64,
    ) -> Result<DirectDeleteReport, ActionError> {
        let audit_record = if outcome.partial_failure {
            NewAuditLog::failure(
                AuditActionType::DirectDelete,
                &outcome.orig_path,
                &outcome.audit_detail,
            )
            .with_reclaimed_bytes(outcome.reclaimed_bytes)
            .with_created_at(deleted_at)
        } else {
            NewAuditLog::success(
                AuditActionType::DirectDelete,
                &outcome.orig_path,
                &outcome.audit_detail,
                outcome.reclaimed_bytes,
            )
            .with_created_at(deleted_at)
        };
        let audit_entry = append_audit_log_on_conn(&self.conn, &audit_record)?;

        Ok(DirectDeleteReport {
            orig_path: outcome.orig_path.clone(),
            reclaimed_bytes: outcome.reclaimed_bytes,
            file_count: outcome.file_count,
            dir_count: outcome.dir_count,
            audit_log_id: audit_entry.id,
            children_only: outcome.children_only,
            skipped_children_count: outcome.skipped_children_count,
            warnings: outcome.warnings.clone(),
            partial_failure: outcome.partial_failure,
            remaining_files: outcome.remaining_files,
            remaining_bytes: outcome.remaining_bytes,
            leftover_path: outcome.leftover_path.clone(),
        })
    }

    /// Transitions an `Active` item to `Restored` and appends `audit_logs` after an elevated Helper
    /// successfully restored the files on disk.
    pub fn record_restore_fs_outcome(
        &mut self,
        item: &QuarantineItem,
        restored_at: i64,
    ) -> Result<QuarantineRestoreReport, ActionError> {
        let detail = format!(
            "restored (elevated helper) {} item '{}' from '{}' back to '{}'",
            item.location_mode, item.id, item.staged_path, item.orig_path
        );
        let audit_log_id: i64 = {
            let tx = self.conn.transaction()?;
            transition_quarantine_status_on_conn(
                &tx,
                &item.id,
                QuarantineItemStatus::Active,
                QuarantineItemStatus::Restored,
            )?;
            let audit_entry = append_audit_log_on_conn(
                &tx,
                &NewAuditLog::success(
                    AuditActionType::QuarantineRestore,
                    &item.orig_path,
                    detail,
                    0,
                )
                .with_created_at(restored_at),
            )?;
            tx.commit()?;
            audit_entry.id
        };
        let mut updated = item.clone();
        updated.status = QuarantineItemStatus::Restored;
        Ok(QuarantineRestoreReport {
            item: updated,
            restored_at_ms: restored_at,
            audit_log_id,
        })
    }

    /// Transitions an `Active` item to `Purged` and appends `audit_logs` after an elevated Helper
    /// permanently deleted the staged payload.
    pub fn record_purge_fs_outcome(
        &mut self,
        item: &QuarantineItem,
        outcome: &PurgeFsOutcome,
        confirmation: &ManualPurgeConfirmation,
        purged_at: i64,
    ) -> Result<PurgeItemReport, ActionError> {
        let actor = confirmation
            .confirmed_by
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("explicit_user_confirmation");
        let detail = if outcome.already_missing_on_disk {
            format!(
                "manually purged (elevated helper) {} item '{}' (confirmed_by={actor}); staged path '{}' was already absent on disk",
                item.location_mode, item.id, item.staged_path
            )
        } else {
            format!(
                "manually purged (elevated helper) {} item '{}' (confirmed_by={actor}); source_reclaimed={} quarantine_freed={}",
                item.location_mode,
                item.id,
                outcome.source_volume_reclaimed_bytes,
                outcome.quarantine_volume_freed_bytes
            )
        };
        let audit_log_id: i64 = {
            let tx = self.conn.transaction()?;
            transition_quarantine_status_on_conn(
                &tx,
                &item.id,
                QuarantineItemStatus::Active,
                QuarantineItemStatus::Purged,
            )?;
            let audit_entry = append_audit_log_on_conn(
                &tx,
                &NewAuditLog::success(
                    AuditActionType::QuarantinePurge,
                    &item.orig_path,
                    detail,
                    outcome.source_volume_reclaimed_bytes,
                )
                .with_created_at(purged_at),
            )?;
            tx.commit()?;
            audit_entry.id
        };
        let mut updated = item.clone();
        updated.status = QuarantineItemStatus::Purged;
        Ok(PurgeItemReport {
            item: updated,
            purged_at_ms: purged_at,
            source_volume_reclaimed_bytes: outcome.source_volume_reclaimed_bytes,
            quarantine_volume_freed_bytes: outcome.quarantine_volume_freed_bytes,
            already_missing_on_disk: outcome.already_missing_on_disk,
            audit_log_id,
        })
    }
}

struct ChildQuarantineCandidate {
    path: PathBuf,
    name: String,
    stats: TreeStats,
}

struct FastChildEntry {
    path: PathBuf,
    name: String,
    is_dir: bool,
    file_bytes: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct DeleteTreeStats {
    files_deleted: u64,
    dirs_deleted: u64,
    bytes_deleted: u64,
}

struct ChildrenOnlyScan {
    candidates: Vec<ChildQuarantineCandidate>,
    total_physical_bytes: u64,
    total_logical_bytes: u64,
    total_file_count: u64,
    total_dir_count: u64,
    skipped_count: u64,
    warnings: Vec<String>,
    locking_processes: Vec<LockingProcess>,
}

/// Measured filesystem statistics for a quarantine source or staged payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TreeStats {
    pub(crate) is_dir: bool,
    pub(crate) physical_bytes: u64,
    pub(crate) logical_bytes: u64,
    pub(crate) file_count: u64,
    pub(crate) dir_count: u64,
    /// Relative paths (normalized with `\`) -> exact logical file lengths for post-copy verification.
    pub(crate) file_lengths: BTreeMap<String, u64>,
}

fn inspect_quarantine_source(path: &Path) -> Result<TreeStats, ActionError> {
    inspect_quarantine_source_inner(path, true)
}

fn inspect_quarantine_source_light(path: &Path) -> Result<TreeStats, ActionError> {
    inspect_quarantine_source_inner(path, false)
}

fn inspect_quarantine_source_inner(
    path: &Path,
    collect_file_lengths: bool,
) -> Result<TreeStats, ActionError> {
    let root_meta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            ActionError::PathNotFound {
                path: path.to_path_buf(),
            }
        } else {
            ActionError::Io(err)
        }
    })?;

    if !is_reparse_entry_allowed(path, &root_meta, ReparseOperation::Quarantine) {
        return Err(ActionError::UnsupportedQuarantineTarget {
            path: path.to_path_buf(),
            reason: "reparse points (Junctions, symbolic links, or cloud placeholders) cannot be moved into quarantine".to_string(),
        });
    }

    if root_meta.is_file() {
        let logical = root_meta.len();
        let raw_physical = physical_file_size_with_meta(path, &root_meta);
        // P1-06: Deleting a single link to a multi-hardlink file does NOT free disk space while
        // other hardlinks survive outside this deletion target.
        let physical = match file_hardlink_identity_and_links(path) {
            Some((_, _, link_count)) if link_count > 1 => 0,
            _ => raw_physical,
        };
        let mut file_lengths = BTreeMap::new();
        if collect_file_lengths {
            file_lengths.insert(String::new(), logical);
        }
        return Ok(TreeStats {
            is_dir: false,
            physical_bytes: physical,
            logical_bytes: logical,
            file_count: 1,
            dir_count: 0,
            file_lengths,
        });
    }

    if !root_meta.is_dir() {
        return Err(ActionError::UnsupportedQuarantineTarget {
            path: path.to_path_buf(),
            reason: "quarantine target must be a regular file or directory".to_string(),
        });
    }

    let mut stats = TreeStats {
        is_dir: true,
        physical_bytes: 0,
        logical_bytes: 0,
        file_count: 0,
        dir_count: 1,
        file_lengths: BTreeMap::new(),
    };
    let mut hardlinks: std::collections::HashMap<(u32, u64), (u32, u32, u64)> =
        std::collections::HashMap::new();
    walk_measure_dir(path, "", &mut stats, collect_file_lengths, &mut hardlinks)?;
    // Only credit a hardlinked file's physical bytes once AND only when every link to that file
    // resides inside this directory tree (so removing the directory genuinely frees its extents).
    for (total_links, seen_links, phys) in hardlinks.into_values() {
        if seen_links >= total_links {
            stats.physical_bytes = stats.physical_bytes.saturating_add(phys);
        }
    }
    Ok(stats)
}

fn walk_measure_dir(
    dir: &Path,
    rel_prefix: &str,
    stats: &mut TreeStats,
    collect_file_lengths: bool,
    hardlinks: &mut std::collections::HashMap<(u32, u64), (u32, u32, u64)>,
) -> Result<(), ActionError> {
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let entry_path = entry.path();
        let meta = fs::symlink_metadata(&entry_path)?;
        if !is_reparse_entry_allowed(&entry_path, &meta, ReparseOperation::Quarantine) {
            return Err(ActionError::UnsupportedQuarantineTarget {
                path: entry_path,
                reason: "directory contains a nested reparse point (Junction or symbolic link); refusing unsafe traversal".to_string(),
            });
        }

        if meta.is_file() {
            let logical = meta.len();
            let physical = physical_file_size_with_meta(&entry_path, &meta);
            stats.file_count = stats.file_count.saturating_add(1);
            stats.logical_bytes = stats.logical_bytes.saturating_add(logical);
            match file_hardlink_identity_and_links(&entry_path) {
                Some((vol_serial, file_index, link_count)) if link_count > 1 => {
                    let entry_rec = hardlinks
                        .entry((vol_serial, file_index))
                        .or_insert((link_count, 0, physical));
                    entry_rec.1 = entry_rec.1.saturating_add(1);
                }
                _ => {
                    stats.physical_bytes = stats.physical_bytes.saturating_add(physical);
                }
            }
            if collect_file_lengths {
                let name = entry.file_name().to_string_lossy().to_string();
                let rel = if rel_prefix.is_empty() {
                    name
                } else {
                    format!(r"{rel_prefix}\{name}")
                };
                stats.file_lengths.insert(rel, logical);
            }
        } else if meta.is_dir() {
            stats.dir_count = stats.dir_count.saturating_add(1);
            if collect_file_lengths {
                let name = entry.file_name().to_string_lossy().to_string();
                let rel = if rel_prefix.is_empty() {
                    name
                } else {
                    format!(r"{rel_prefix}\{name}")
                };
                walk_measure_dir(&entry_path, &rel, stats, true, hardlinks)?;
            } else {
                walk_measure_dir(&entry_path, "", stats, false, hardlinks)?;
            }
        }
    }
    Ok(())
}

fn move_same_drive_atomic(
    source: &Path,
    item_dir: &Path,
    staged_path: &Path,
) -> Result<(), ActionError> {
    fs::create_dir_all(item_dir)?;
    if let Err(err) = fs::rename(source, staged_path) {
        let _ = fs::remove_dir(item_dir);
        return Err(ActionError::Io(err));
    }
    Ok(())
}

#[derive(Debug)]
struct CrossDriveMoveOutcome {
    cleanup_warning: Option<String>,
}

fn move_cross_drive_verified_outcome_with_progress<F>(
    source: &Path,
    quarantine_root: &Path,
    item_id: &str,
    leaf_name: &str,
    expected: &TreeStats,
    on_progress: &F,
) -> Result<CrossDriveMoveOutcome, ActionError>
where
    F: Fn(TransferProgress) + Sync,
{
    move_cross_drive_verified_outcome_with_hook_and_progress(
        source,
        quarantine_root,
        item_id,
        leaf_name,
        expected,
        |_| {},
        on_progress,
    )
}

#[cfg(test)]
fn move_cross_drive_verified_with_hook<F>(
    source: &Path,
    quarantine_root: &Path,
    item_id: &str,
    leaf_name: &str,
    expected: &TreeStats,
    before_remove_sibling: F,
) -> Result<(), ActionError>
where
    F: FnOnce(&Path),
{
    let outcome = move_cross_drive_verified_outcome_with_hook(
        source,
        quarantine_root,
        item_id,
        leaf_name,
        expected,
        before_remove_sibling,
    )?;
    if let Some(warn) = outcome.cleanup_warning {
        return Err(ActionError::Io(std::io::Error::other(warn)));
    }
    Ok(())
}

#[cfg(test)]
fn move_cross_drive_verified_outcome_with_hook<F>(
    source: &Path,
    quarantine_root: &Path,
    item_id: &str,
    leaf_name: &str,
    expected: &TreeStats,
    before_remove_sibling: F,
) -> Result<CrossDriveMoveOutcome, ActionError>
where
    F: FnOnce(&Path),
{
    move_cross_drive_verified_outcome_with_hook_and_progress(
        source,
        quarantine_root,
        item_id,
        leaf_name,
        expected,
        before_remove_sibling,
        &|_| {},
    )
}

fn move_cross_drive_verified_outcome_with_hook_and_progress<F, P>(
    source: &Path,
    quarantine_root: &Path,
    item_id: &str,
    leaf_name: &str,
    expected: &TreeStats,
    before_remove_sibling: F,
    on_progress: &P,
) -> Result<CrossDriveMoveOutcome, ActionError>
where
    F: FnOnce(&Path),
    P: Fn(TransferProgress) + Sync,
{
    move_cross_drive_verified_outcome_with_hook_and_cancel(
        source,
        quarantine_root,
        item_id,
        leaf_name,
        expected,
        before_remove_sibling,
        None,
        on_progress,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn move_cross_drive_verified_outcome_with_hook_and_cancel<F, P>(
    source: &Path,
    quarantine_root: &Path,
    item_id: &str,
    leaf_name: &str,
    expected: &TreeStats,
    before_remove_sibling: F,
    cancel: Option<&CancelToken>,
    on_progress: &P,
    on_action_progress: Option<&(dyn Fn(ActionProgress) + Sync)>,
) -> Result<CrossDriveMoveOutcome, ActionError>
where
    F: FnOnce(&Path),
    P: Fn(TransferProgress) + Sync,
{
    let staging_dir = quarantine_root.join(format!("{item_id}.staging"));
    let final_dir = quarantine_root.join(item_id);
    let staging_payload = staging_dir.join(leaf_name);

    fs::create_dir_all(&staging_dir)?;

    if let Err(err) = copy_and_verify_payload_with_progress_and_cancel(
        source,
        &staging_payload,
        expected,
        cancel,
        on_progress,
        on_action_progress,
    ) {
        let _ = remove_path_cleanly(&staging_dir);
        return Err(err);
    }

    if cancel.is_some_and(CancelToken::is_cancelled) {
        let _ = remove_path_cleanly(&staging_dir);
        return Err(ActionError::Cancelled {
            phase: "verifying".to_string(),
            message: "已取消跨盘隔离并清理目标盘暂存，源目录保持完整".to_string(),
        });
    }

    if let Some(cb) = on_action_progress {
        cb(ActionProgress {
            phase: "deleting".to_string(),
            phase_label: "正在安全移除源目录（不可中断）".to_string(),
            files_done: 0,
            files_total: Some(expected.file_count),
            bytes_done: 0,
            bytes_total: Some(expected.physical_bytes),
            percent: Some(0),
            cancellable: false,
            current_item: None,
        });
    }

    // Atomically commit staged copy on destination volume before touching source.
    if let Err(err) = fs::rename(&staging_dir, &final_dir) {
        let _ = remove_path_cleanly(&staging_dir);
        return Err(ActionError::Io(err));
    }

    // Remove source atomically: rename source to sibling `.diskpulse_deleting_<id>` first so a
    // late lock error cannot leave a half-deleted directory behind.
    let deleting_sibling = build_sibling_temp_path(source, "diskpulse_deleting", item_id)?;
    if let Err(err) = fs::rename(source, &deleting_sibling) {
        // Source is still 100% intact; discard destination copy cleanly.
        let _ = remove_path_cleanly(&final_dir);
        return Err(ActionError::Io(err));
    }

    before_remove_sibling(&deleting_sibling);

    let bridged_del_progress = |tp: TransferProgress| {
        on_progress(tp);
        if let Some(cb) = on_action_progress {
            let pct = tp
                .bytes_done
                .saturating_mul(100)
                .checked_div(expected.physical_bytes)
                .or_else(|| {
                    tp.files_done
                        .saturating_mul(100)
                        .checked_div(expected.file_count)
                })
                .map(|v| v.min(100) as u8);
            cb(ActionProgress {
                phase: "deleting".to_string(),
                phase_label: "正在安全移除源目录（不可中断）".to_string(),
                files_done: tp.files_done,
                files_total: Some(expected.file_count),
                bytes_done: tp.bytes_done,
                bytes_total: Some(expected.physical_bytes),
                percent: pct,
                cancellable: false,
                current_item: None,
            });
        }
    };

    if let Err(err) = remove_path_cleanly_parallel(&deleting_sibling, &bridged_del_progress) {
        // NEVER rename a potentially partially-deleted `deleting_sibling` back to `source` and
        // delete `final_dir` — doing so would permanently destroy any sub-files already removed
        // before the error occurred. Keep the verified complete copy in `final_dir` intact and
        // report a cleanup warning so callers persist the quarantine record without claiming
        // reclaimed space prematurely.
        return Ok(CrossDriveMoveOutcome {
            cleanup_warning: Some(format!(
                "已将完整副本安全写入隔离区 '{}'，但清理暂存旧源目录 '{}' 未完全成功（暂不计入即时释放空间，请关闭占用进程后手动删除残余目录）：{err}",
                final_dir.display(),
                deleting_sibling.display(),
            )),
        });
    }

    Ok(CrossDriveMoveOutcome {
        cleanup_warning: None,
    })
}

fn restore_cross_drive_stage_to_orig(
    staged_path: &Path,
    orig_path: &Path,
    item_id: &str,
    expected: &TreeStats,
) -> Result<(), ActionError> {
    let restoring_sibling = build_sibling_temp_path(orig_path, "diskpulse_restoring", item_id)?;
    if let Err(err) = copy_and_verify_payload(staged_path, &restoring_sibling, expected) {
        let _ = remove_path_cleanly(&restoring_sibling);
        return Err(err);
    }

    if let Err(err) = move_without_overwrite(&restoring_sibling, orig_path) {
        let _ = remove_path_cleanly(&restoring_sibling);
        return Err(err);
    }

    Ok(())
}

/// Atomically moves `src` to `dst` WITHOUT replacing an existing file or directory at `dst`.
///
/// On Windows, `std::fs::rename` passes `MOVEFILE_REPLACE_EXISTING`, which can silently clobber
/// a file created concurrently at `orig_path` between preflight check and restore. Using
/// `MoveFileExW(..., MOVE_FILE_FLAGS(0))` guarantees an atomic no-overwrite restore.
fn move_without_overwrite(src: &Path, dst: &Path) -> Result<(), ActionError> {
    #[cfg(windows)]
    {
        win_fs::move_file_no_replace_windows(src, dst)
    }
    #[cfg(not(windows))]
    {
        if fs::symlink_metadata(dst).is_ok() {
            return Err(ActionError::RestoreTargetOccupied {
                orig_path: dst.to_path_buf(),
            });
        }
        fs::rename(src, dst).map_err(ActionError::Io)
    }
}

pub(crate) fn copy_and_verify_payload(
    source: &Path,
    dest: &Path,
    expected: &TreeStats,
) -> Result<(), ActionError> {
    copy_and_verify_payload_with_progress(source, dest, expected, &|_| {})
}

fn copy_and_verify_payload_with_progress<F>(
    source: &Path,
    dest: &Path,
    expected: &TreeStats,
    on_progress: &F,
) -> Result<(), ActionError>
where
    F: Fn(TransferProgress) + Sync,
{
    copy_and_verify_payload_with_progress_and_cancel(
        source,
        dest,
        expected,
        None,
        on_progress,
        None,
    )
}

/// Single-pass bounded-parallel cross-drive copy with lightweight structural & per-file length
/// verification and cooperative [`CancelToken`] chunk checks (64 KiB chunks).
fn copy_and_verify_payload_with_progress_and_cancel<F>(
    source: &Path,
    dest: &Path,
    expected: &TreeStats,
    cancel: Option<&CancelToken>,
    on_progress: &F,
    on_action_progress: Option<&(dyn Fn(ActionProgress) + Sync)>,
) -> Result<(), ActionError>
where
    F: Fn(TransferProgress) + Sync,
{
    if cancel.is_some_and(CancelToken::is_cancelled) {
        return Err(ActionError::Cancelled {
            phase: "copying".to_string(),
            message: "已取消跨盘复制并清理暂存，源目录保持完整".to_string(),
        });
    }
    let root_meta = fs::symlink_metadata(source)?;
    if !is_reparse_entry_allowed(source, &root_meta, ReparseOperation::Quarantine) {
        return Err(ActionError::UnsupportedQuarantineTarget {
            path: source.to_path_buf(),
            reason: "source became a reparse point before cross-drive copy".to_string(),
        });
    }

    if let Some(cb) = on_action_progress {
        cb(ActionProgress {
            phase: "copying".to_string(),
            phase_label: "正在跨盘复制到隔离区暂存目录".to_string(),
            files_done: 0,
            files_total: Some(expected.file_count),
            bytes_done: 0,
            bytes_total: Some(expected.logical_bytes),
            percent: Some(0),
            cancellable: true,
            current_item: None,
        });
    }

    if !expected.is_dir {
        if !root_meta.is_file() {
            return Err(ActionError::UnsupportedQuarantineTarget {
                path: source.to_path_buf(),
                reason: "source is no longer a regular file before cross-drive copy".to_string(),
            });
        }
        let mut buf = vec![0u8; 64 * 1024];
        let copied = copy_file_streaming_with_buf_and_cancel(
            source,
            dest,
            &mut buf,
            cancel,
            &|chunk_bytes_so_far| {
                if let Some(cb) = on_action_progress {
                    let pct = chunk_bytes_so_far
                        .saturating_mul(100)
                        .checked_div(expected.logical_bytes)
                        .map(|v| v.min(100) as u8);
                    cb(ActionProgress {
                        phase: "copying".to_string(),
                        phase_label: "正在跨盘复制到隔离区暂存目录".to_string(),
                        files_done: 0,
                        files_total: Some(1),
                        bytes_done: chunk_bytes_so_far,
                        bytes_total: Some(expected.logical_bytes),
                        percent: pct,
                        cancellable: true,
                        current_item: source.file_name().map(|n| n.to_string_lossy().into_owned()),
                    });
                }
            },
        )?;
        if let Some(cb) = on_action_progress {
            cb(ActionProgress {
                phase: "verifying".to_string(),
                phase_label: "正在校验隔离区目标文件完整性".to_string(),
                files_done: 1,
                files_total: Some(1),
                bytes_done: copied,
                bytes_total: Some(expected.logical_bytes),
                percent: Some(100),
                cancellable: true,
                current_item: None,
            });
        }
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "verifying".to_string(),
                message: "已取消跨盘隔离并清理暂存，源目录保持完整".to_string(),
            });
        }
        let dst_len = fs::symlink_metadata(dest)?.len();
        if copied != expected.logical_bytes || dst_len != expected.logical_bytes {
            return Err(ActionError::QuarantineVerificationFailed {
                source: source.to_path_buf(),
                staged: dest.to_path_buf(),
                reason: format!(
                    "single-file copy byte mismatch (expected={}, copied={}, dest_len={})",
                    expected.logical_bytes, copied, dst_len
                ),
            });
        }
        on_progress(TransferProgress {
            phase: TransferPhase::Copying,
            files_done: 1,
            bytes_done: copied,
        });
        return Ok(());
    }

    // Phase 1: Walk directory structure (reparse-safe), create destination dirs, collect file list.
    let mut tasks: Vec<CopyDirTask> = Vec::new();
    let mut dir_count = 0u64;
    collect_copy_tasks_no_reparse(source, dest, "", &mut dir_count, &mut tasks)?;

    if cancel.is_some_and(CancelToken::is_cancelled) {
        return Err(ActionError::Cancelled {
            phase: "copying".to_string(),
            message: "已取消跨盘隔离并清理暂存，源目录保持完整".to_string(),
        });
    }

    if dir_count != expected.dir_count || (tasks.len() as u64) != expected.file_count {
        return Err(ActionError::QuarantineVerificationFailed {
            source: source.to_path_buf(),
            staged: dest.to_path_buf(),
            reason: format!(
                "source tree changed before copy (expected files={}, dirs={}; found files={}, dirs={})",
                expected.file_count,
                expected.dir_count,
                tasks.len(),
                dir_count
            ),
        });
    }

    // Phase 2: Bounded-parallel streaming copy with in-flight byte verification & 64 KiB cancel checks.
    let worker_count = if tasks.len() <= 16 {
        1
    } else {
        parallel_worker_count(6).min(tasks.len())
    };
    let next_idx = AtomicUsize::new(0);
    let aborted = AtomicBool::new(false);
    let files_done = AtomicU64::new(0);
    let bytes_done = AtomicU64::new(0);
    let progress_gate = Mutex::new(Instant::now());
    let first_err: Mutex<Option<ActionError>> = Mutex::new(None);
    let copied_lengths: Mutex<BTreeMap<String, u64>> = Mutex::new(BTreeMap::new());

    std::thread::scope(|s| {
        for _ in 0..worker_count {
            s.spawn(|| {
                let mut local_lengths: Vec<(String, u64)> = Vec::new();
                let mut buf = vec![0u8; 64 * 1024];
                while !aborted.load(Ordering::Relaxed) {
                    if cancel.is_some_and(CancelToken::is_cancelled) {
                        aborted.store(true, Ordering::Relaxed);
                        if let Ok(mut slot) = first_err.lock() {
                            if slot.is_none() {
                                *slot = Some(ActionError::Cancelled {
                                    phase: "copying".to_string(),
                                    message: "已取消跨盘隔离并清理暂存，源目录保持完整".to_string(),
                                });
                            }
                        }
                        break;
                    }
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    if idx >= tasks.len() {
                        break;
                    }
                    let task = &tasks[idx];
                    let last_chunk_bytes = std::cell::Cell::new(0u64);
                    let copy_res = copy_file_streaming_with_buf_and_cancel(
                        &task.src,
                        &task.dst,
                        &mut buf,
                        cancel,
                        &|file_bytes_so_far| {
                            let prev = last_chunk_bytes.get();
                            let delta = file_bytes_so_far.saturating_sub(prev);
                            last_chunk_bytes.set(file_bytes_so_far);
                            let b = bytes_done.fetch_add(delta, Ordering::Relaxed) + delta;
                            let f = files_done.load(Ordering::Relaxed);
                            if let Some(cb) = on_action_progress {
                                // Throttle concurrent 64 KiB chunk callbacks across worker threads
                                // to avoid flooding WebView2 IPC or emitting out-of-order bytes.
                                if let Ok(mut last) = progress_gate.try_lock() {
                                    if last.elapsed().as_millis() >= 60 {
                                        *last = Instant::now();
                                        let snap_b = bytes_done.load(Ordering::Relaxed);
                                        let snap_f = files_done.load(Ordering::Relaxed);
                                        let pct = snap_b
                                            .saturating_mul(100)
                                            .checked_div(expected.logical_bytes)
                                            .or_else(|| {
                                                snap_f
                                                    .saturating_mul(100)
                                                    .checked_div(expected.file_count)
                                            })
                                            .map(|v| v.min(100) as u8);
                                        cb(ActionProgress {
                                            phase: "copying".to_string(),
                                            phase_label: "正在跨盘复制到隔离区暂存目录".to_string(),
                                            files_done: snap_f,
                                            files_total: Some(expected.file_count),
                                            bytes_done: snap_b,
                                            bytes_total: Some(expected.logical_bytes),
                                            percent: pct,
                                            cancellable: true,
                                            current_item: Some(task.rel.clone()),
                                        });
                                    }
                                }
                            }
                            let _ = (b, f);
                        },
                    );
                    match copy_res {
                        Ok(copied) => {
                            let dst_len = match fs::symlink_metadata(&task.dst) {
                                Ok(m) => m.len(),
                                Err(err) => {
                                    aborted.store(true, Ordering::Relaxed);
                                    if let Ok(mut slot) = first_err.lock() {
                                        if slot.is_none() {
                                            *slot = Some(ActionError::Io(err));
                                        }
                                    }
                                    break;
                                }
                            };
                            if copied != dst_len {
                                aborted.store(true, Ordering::Relaxed);
                                if let Ok(mut slot) = first_err.lock() {
                                    if slot.is_none() {
                                        *slot = Some(ActionError::QuarantineVerificationFailed {
                                            source: task.src.clone(),
                                            staged: task.dst.clone(),
                                            reason: format!(
                                                "truncated write during copy (copied={copied}, dest_len={dst_len})"
                                            ),
                                        });
                                    }
                                }
                                break;
                            }
                            local_lengths.push((task.rel.clone(), copied));
                            let f = files_done.fetch_add(1, Ordering::Relaxed) + 1;
                            let b = bytes_done.load(Ordering::Relaxed);
                            if let Ok(mut last) = progress_gate.try_lock() {
                                if last.elapsed().as_millis() >= 60 {
                                    *last = Instant::now();
                                    on_progress(TransferProgress {
                                        phase: TransferPhase::Copying,
                                        files_done: f,
                                        bytes_done: b,
                                    });
                                }
                            }
                            if let Some(cb) = on_action_progress {
                                let pct = b
                                    .saturating_mul(100)
                                    .checked_div(expected.logical_bytes)
                                    .or_else(|| {
                                        f.saturating_mul(100).checked_div(expected.file_count)
                                    })
                                    .map(|v| v.min(100) as u8);
                                cb(ActionProgress {
                                    phase: "copying".to_string(),
                                    phase_label: "正在跨盘复制到隔离区暂存目录".to_string(),
                                    files_done: f,
                                    files_total: Some(expected.file_count),
                                    bytes_done: b,
                                    bytes_total: Some(expected.logical_bytes),
                                    percent: pct,
                                    cancellable: true,
                                    current_item: Some(task.rel.clone()),
                                });
                            }
                        }
                        Err(err) => {
                            aborted.store(true, Ordering::Relaxed);
                            if let Ok(mut slot) = first_err.lock() {
                                if slot.is_none() {
                                    *slot = Some(err);
                                }
                            }
                            break;
                        }
                    }
                }
                if !local_lengths.is_empty() {
                    if let Ok(mut map) = copied_lengths.lock() {
                        for (rel, len) in local_lengths {
                            map.insert(rel, len);
                        }
                    }
                }
            });
        }
    });

    if let Ok(mut slot) = first_err.into_inner() {
        if let Some(err) = slot.take() {
            return Err(err);
        }
    }

    on_progress(TransferProgress {
        phase: TransferPhase::Copying,
        files_done: files_done.load(Ordering::Relaxed),
        bytes_done: bytes_done.load(Ordering::Relaxed),
    });

    // Phase 3: Exact structural & per-file byte-length verification against preflight stats.
    if let Some(cb) = on_action_progress {
        cb(ActionProgress {
            phase: "verifying".to_string(),
            phase_label: "正在核对跨盘复制的文件数与字节数".to_string(),
            files_done: files_done.load(Ordering::Relaxed),
            files_total: Some(expected.file_count),
            bytes_done: bytes_done.load(Ordering::Relaxed),
            bytes_total: Some(expected.logical_bytes),
            percent: Some(100),
            cancellable: true,
            current_item: None,
        });
    }
    if cancel.is_some_and(CancelToken::is_cancelled) {
        return Err(ActionError::Cancelled {
            phase: "verifying".to_string(),
            message: "已取消跨盘隔离并清理暂存，源目录保持完整".to_string(),
        });
    }

    let actual_lengths = copied_lengths.into_inner().unwrap_or_default();
    let total_copied_bytes: u64 = actual_lengths.values().copied().sum();
    if (actual_lengths.len() as u64) != expected.file_count
        || total_copied_bytes != expected.logical_bytes
        || actual_lengths != expected.file_lengths
    {
        return Err(ActionError::QuarantineVerificationFailed {
            source: source.to_path_buf(),
            staged: dest.to_path_buf(),
            reason: format!(
                "mismatch after copy (expected files={}, dirs={}, bytes={}; actual files={}, dirs={}, bytes={})",
                expected.file_count,
                expected.dir_count,
                expected.logical_bytes,
                actual_lengths.len(),
                dir_count,
                total_copied_bytes
            ),
        });
    }

    Ok(())
}

struct CopyDirTask {
    src: PathBuf,
    dst: PathBuf,
    rel: String,
}

fn collect_copy_tasks_no_reparse(
    src_dir: &Path,
    dst_dir: &Path,
    rel_prefix: &str,
    dir_count: &mut u64,
    out_tasks: &mut Vec<CopyDirTask>,
) -> Result<(), ActionError> {
    let dir_meta = fs::symlink_metadata(src_dir)?;
    if is_metadata_reparse_point(&dir_meta) || !dir_meta.is_dir() {
        return Err(ActionError::UnsupportedQuarantineTarget {
            path: src_dir.to_path_buf(),
            reason: "encountered reparse point or non-directory during cross-drive copy"
                .to_string(),
        });
    }
    *dir_count = dir_count.saturating_add(1);
    fs::create_dir_all(dst_dir)?;
    for entry_res in fs::read_dir(src_dir)? {
        let entry = entry_res?;
        let src_entry = entry.path();
        let meta = fs::symlink_metadata(&src_entry)?;
        if !is_reparse_entry_allowed(&src_entry, &meta, ReparseOperation::Quarantine) {
            return Err(ActionError::UnsupportedQuarantineTarget {
                path: src_entry,
                reason: "encountered reparse point during cross-drive copy".to_string(),
            });
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let rel = if rel_prefix.is_empty() {
            name
        } else {
            format!(r"{rel_prefix}\{name}")
        };
        let dst_entry = dst_dir.join(entry.file_name());
        if meta.is_file() {
            out_tasks.push(CopyDirTask {
                src: src_entry,
                dst: dst_entry,
                rel,
            });
        } else if meta.is_dir() {
            collect_copy_tasks_no_reparse(&src_entry, &dst_entry, &rel, dir_count, out_tasks)?;
        }
    }
    Ok(())
}

fn copy_file_streaming_with_buf_and_cancel<F>(
    src: &Path,
    dst: &Path,
    buf: &mut [u8],
    cancel: Option<&CancelToken>,
    on_bytes: &F,
) -> Result<u64, ActionError>
where
    F: Fn(u64),
{
    let mut reader = fs::File::open(src)?;
    let mut writer = fs::File::create(dst)?;
    let mut total = 0u64;
    loop {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "copying".to_string(),
                message: "已取消跨盘隔离并清理暂存，源目录保持完整".to_string(),
            });
        }
        let n = reader.read(buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
        total = total.saturating_add(n as u64);
        on_bytes(total);
    }
    Ok(total)
}

#[cfg(test)]
fn verify_copied_payload(
    source: &Path,
    dest: &Path,
    expected: &TreeStats,
    expected_hashes: &BTreeMap<String, String>,
) -> Result<(), ActionError> {
    let actual = inspect_quarantine_source(dest).map_err(|err| {
        ActionError::QuarantineVerificationFailed {
            source: source.to_path_buf(),
            staged: dest.to_path_buf(),
            reason: format!("failed to inspect copied payload: {err}"),
        }
    })?;

    if actual.is_dir != expected.is_dir
        || actual.file_count != expected.file_count
        || actual.dir_count != expected.dir_count
        || actual.logical_bytes != expected.logical_bytes
        || actual.file_lengths != expected.file_lengths
    {
        return Err(ActionError::QuarantineVerificationFailed {
            source: source.to_path_buf(),
            staged: dest.to_path_buf(),
            reason: format!(
                "mismatch after copy (expected files={}, dirs={}, bytes={}; actual files={}, dirs={}, bytes={})",
                expected.file_count,
                expected.dir_count,
                expected.logical_bytes,
                actual.file_count,
                actual.dir_count,
                actual.logical_bytes
            ),
        });
    }

    let actual_hashes = compute_payload_sha256_map(dest, actual.is_dir).map_err(|err| {
        ActionError::QuarantineVerificationFailed {
            source: source.to_path_buf(),
            staged: dest.to_path_buf(),
            reason: format!("failed to compute SHA-256 of copied payload: {err}"),
        }
    })?;
    if &actual_hashes != expected_hashes {
        return Err(ActionError::QuarantineVerificationFailed {
            source: source.to_path_buf(),
            staged: dest.to_path_buf(),
            reason: "SHA-256 content digest mismatch after cross-drive copy".to_string(),
        });
    }
    Ok(())
}

/// Resolves `<LOCALAPPDATA>\DiskPulse\.DiskPulseQuarantine` only when `%LOCALAPPDATA%`
/// canonicalizes to a non-root local directory on the same volume as `system_drive`.
pub fn resolve_user_local_same_drive_quarantine_root(
    system_drive: &str,
    local_app_data: Option<&Path>,
) -> Option<PathBuf> {
    let sys_drive = normalize_drive_upper(system_drive)?;
    let raw_local = match local_app_data {
        Some(p) => p.to_path_buf(),
        None => PathBuf::from(std::env::var_os("LOCALAPPDATA")?),
    };
    let raw_str = raw_local.to_str()?;
    let canon = canonicalize_action_path(raw_str).ok()?;
    let drive = extract_drive_upper_str(&canon)?;
    if !drive.eq_ignore_ascii_case(&sys_drive) {
        return None;
    }
    // Reject bare volume roots such as `C:\` so user-local staging stays under a real directory.
    if canon.split('\\').filter(|seg| !seg.is_empty()).count() < 2 {
        return None;
    }
    let display_base = normalize_display_path(&raw_local);
    Some(PathBuf::from(display_base).join(USER_LOCAL_SAME_DRIVE_QUARANTINE_SUBDIR))
}

/// Strictly non-mutating probe checking whether the current process has permission to create
/// subdirectories inside an existing directory (`FILE_ADD_SUBDIRECTORY` on Windows).
///
/// Returns `Ok(true)` if writable, `Ok(false)` on `PermissionDenied`, or `Err(io_err)` if the
/// directory does not exist or cannot be queried for another reason.
fn probe_dir_allows_subdir_creation(dir: &Path) -> Result<bool, std::io::Error> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows::Win32::Storage::FileSystem::{
            CreateFileW, FILE_ADD_SUBDIRECTORY, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE,
            FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        };

        let wide: Vec<u16> = dir
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `wide` is NUL-terminated for the duration of the Win32 call; `OPEN_EXISTING`
        // performs zero filesystem mutation and asks the kernel SRM to evaluate `FILE_ADD_SUBDIRECTORY`.
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                FILE_ADD_SUBDIRECTORY.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                None,
            )
        };
        match handle {
            Ok(h) if h != INVALID_HANDLE_VALUE => {
                // SAFETY: Valid handle just returned by `CreateFileW`.
                unsafe {
                    let _ = CloseHandle(h);
                }
                Ok(true)
            }
            Ok(_) => Ok(false),
            Err(_) => {
                let io_err = std::io::Error::last_os_error();
                if io_err.kind() == std::io::ErrorKind::PermissionDenied {
                    Ok(false)
                } else {
                    Err(io_err)
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        let meta = fs::metadata(dir)?;
        if meta.permissions().readonly() {
            return Ok(false);
        }
        match fs::read_dir(dir) {
            Ok(_) => Ok(true),
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => Ok(false),
            Err(err) => Err(err),
        }
    }
}

fn detect_user_writable_same_drive_override_at(
    std_root: &Path,
    system_drive: &str,
    local_app_data: Option<&Path>,
) -> Option<PathBuf> {
    let sys_drive = normalize_drive_upper(system_drive)?;
    let denied = match probe_dir_allows_subdir_creation(std_root) {
        Ok(true) => false,
        Ok(false) => true,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => true,
        Err(_) => {
            if let Some(parent) = std_root.parent() {
                match probe_dir_allows_subdir_creation(parent) {
                    Ok(true) => false,
                    Ok(false) => true,
                    Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => true,
                    Err(_) => false,
                }
            } else {
                false
            }
        }
    };
    if denied {
        resolve_user_local_same_drive_quarantine_root(&sys_drive, local_app_data)
    } else {
        None
    }
}

/// Read-only probe that returns a user-writable same-drive fallback root
/// (`%LOCALAPPDATA%\DiskPulse\.DiskPulseQuarantine`) when the standard system-volume staging root
/// (`<SystemDrive>:\ProgramData\DiskPulse\Quarantine`) or its parent `ProgramData\DiskPulse`
/// denies normal-privilege subdirectory creation (for example when `DiskPulseSvc` hardens
/// `C:\ProgramData\DiskPulse` to SYSTEM/Administrators-only ACLs, or an admin/helper created
/// `Quarantine` with read-only `RX` permissions for standard users).
pub fn detect_user_writable_same_drive_override(system_drive: &str) -> Option<PathBuf> {
    let sys_drive = normalize_drive_upper(system_drive)?;
    let std_root = PathBuf::from(format!(
        r"{sys_drive}\{SAME_DRIVE_SYSTEM_QUARANTINE_SUBDIR}"
    ));
    detect_user_writable_same_drive_override_at(&std_root, &sys_drive, None)
}

fn is_standard_user_local_same_drive_quarantine_root(
    q_root_canon: &str,
    system_drive: &str,
) -> bool {
    let parts: Vec<&str> = q_root_canon.split('\\').collect();
    if parts.len() != 7 {
        return false;
    }
    let user_seg = parts[2];
    let valid_user = !user_seg.is_empty()
        && user_seg != "."
        && user_seg != ".."
        && !user_seg
            .chars()
            .any(|c| matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'));

    parts[0].eq_ignore_ascii_case(system_drive)
        && parts[1].eq_ignore_ascii_case("Users")
        && valid_user
        && parts[3].eq_ignore_ascii_case("AppData")
        && parts[4].eq_ignore_ascii_case("Local")
        && parts[5].eq_ignore_ascii_case("DiskPulse")
        && parts[6].eq_ignore_ascii_case(CROSS_DRIVE_QUARANTINE_DIR_NAME)
}

fn ensure_quarantine_root_safe(
    destination: &ResolvedQuarantineDestination,
) -> Result<(), ActionError> {
    let root = &destination.quarantine_root;
    if let Ok(meta) = fs::symlink_metadata(root) {
        if is_metadata_reparse_point(&meta) {
            return Err(ActionError::UnsupportedQuarantineTarget {
                path: root.clone(),
                reason: "quarantine root directory must not be a reparse point / Junction"
                    .to_string(),
            });
        }
    }
    if let Some(resolved) = resolve_real_path_if_exists(root)? {
        let resolved_str = resolved.to_str().ok_or_else(|| ActionError::InvalidPath {
            path: resolved.display().to_string(),
            reason: "resolved quarantine root path is not valid UTF-8".to_string(),
        })?;
        let canonical = canonicalize_action_path(resolved_str)?;
        if canonical.starts_with(r"\\") {
            return Err(ActionError::UnsupportedQuarantineTarget {
                path: root.clone(),
                reason: "quarantine root resolves to a UNC share, which is forbidden".to_string(),
            });
        }
        if let Some(real_drive) = extract_drive_upper_from_path(&resolved) {
            if !real_drive.eq_ignore_ascii_case(&destination.destination_volume) {
                return Err(ActionError::UnsupportedQuarantineTarget {
                    path: root.clone(),
                    reason: format!(
                        "quarantine root resolves to volume {real_drive}, which differs from claimed destination volume {}",
                        destination.destination_volume
                    ),
                });
            }
            if destination.location_mode == QuarantineLocationMode::CrossDrive
                && real_drive.eq_ignore_ascii_case(&destination.source_volume)
            {
                return Err(ActionError::UnsupportedQuarantineTarget {
                    path: root.clone(),
                    reason: format!(
                        "cross-drive quarantine root resolves back to source volume {}",
                        destination.source_volume
                    ),
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
fn compute_payload_sha256_map(
    path: &Path,
    is_dir: bool,
) -> Result<BTreeMap<String, String>, ActionError> {
    let mut map = BTreeMap::new();
    if !is_dir {
        map.insert(String::new(), hash_single_file_sha256(path)?);
        return Ok(map);
    }
    hash_dir_recursive_no_reparse(path, "", &mut map)?;
    Ok(map)
}

#[cfg(test)]
fn hash_dir_recursive_no_reparse(
    dir: &Path,
    rel_prefix: &str,
    hashes: &mut BTreeMap<String, String>,
) -> Result<(), ActionError> {
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let entry_path = entry.path();
        let meta = fs::symlink_metadata(&entry_path)?;
        if !is_reparse_entry_allowed(&entry_path, &meta, ReparseOperation::Quarantine) {
            return Err(ActionError::UnsupportedQuarantineTarget {
                path: entry_path,
                reason: "encountered reparse point while computing SHA-256 verification tree"
                    .to_string(),
            });
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let rel = if rel_prefix.is_empty() {
            name
        } else {
            format!(r"{rel_prefix}\{name}")
        };
        if meta.is_file() {
            hashes.insert(rel, hash_single_file_sha256(&entry_path)?);
        } else if meta.is_dir() {
            hash_dir_recursive_no_reparse(&entry_path, &rel, hashes)?;
        }
    }
    Ok(())
}

#[cfg(test)]
fn hash_single_file_sha256(path: &Path) -> Result<String, ActionError> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

fn move_child_cross_drive_verified_with_progress<P>(
    source_child: &Path,
    dest_child: &Path,
    child_tag: &str,
    expected: &TreeStats,
    on_progress: &P,
) -> Result<Option<String>, ActionError>
where
    P: Fn(TransferProgress) + Sync,
{
    move_child_cross_drive_verified_with_hook_and_progress(
        source_child,
        dest_child,
        child_tag,
        expected,
        |_| {},
        on_progress,
    )
}

#[cfg(test)]
fn move_child_cross_drive_verified_with_hook<F>(
    source_child: &Path,
    dest_child: &Path,
    child_tag: &str,
    expected: &TreeStats,
    before_remove_sibling: F,
) -> Result<Option<String>, ActionError>
where
    F: FnOnce(&Path),
{
    move_child_cross_drive_verified_with_hook_and_progress(
        source_child,
        dest_child,
        child_tag,
        expected,
        before_remove_sibling,
        &|_| {},
    )
}

fn move_child_cross_drive_verified_with_hook_and_progress<F, P>(
    source_child: &Path,
    dest_child: &Path,
    child_tag: &str,
    expected: &TreeStats,
    before_remove_sibling: F,
    on_progress: &P,
) -> Result<Option<String>, ActionError>
where
    F: FnOnce(&Path),
    P: Fn(TransferProgress) + Sync,
{
    move_child_cross_drive_verified_with_hook_and_cancel(
        source_child,
        dest_child,
        child_tag,
        expected,
        before_remove_sibling,
        None,
        on_progress,
    )
}

#[allow(clippy::too_many_arguments)]
fn move_child_cross_drive_verified_with_hook_and_cancel<F, P>(
    source_child: &Path,
    dest_child: &Path,
    child_tag: &str,
    expected: &TreeStats,
    before_remove_sibling: F,
    cancel: Option<&CancelToken>,
    on_progress: &P,
) -> Result<Option<String>, ActionError>
where
    F: FnOnce(&Path),
    P: Fn(TransferProgress) + Sync,
{
    let staging_child = build_sibling_temp_path(dest_child, "diskpulse_stage", child_tag)?;
    if let Err(err) = copy_and_verify_payload_with_progress_and_cancel(
        source_child,
        &staging_child,
        expected,
        cancel,
        on_progress,
        None,
    ) {
        let _ = remove_path_cleanly(&staging_child);
        return Err(err);
    }
    if cancel.is_some_and(CancelToken::is_cancelled) {
        let _ = remove_path_cleanly(&staging_child);
        return Err(ActionError::Cancelled {
            phase: "verifying".to_string(),
            message: "已取消子项隔离并清理暂存".to_string(),
        });
    }
    if let Err(err) = fs::rename(&staging_child, dest_child) {
        let _ = remove_path_cleanly(&staging_child);
        return Err(ActionError::Io(err));
    }
    let deleting_sibling = build_sibling_temp_path(source_child, "diskpulse_deleting", child_tag)?;
    if let Err(err) = fs::rename(source_child, &deleting_sibling) {
        let _ = remove_path_cleanly(dest_child);
        return Err(ActionError::Io(err));
    }
    before_remove_sibling(&deleting_sibling);
    if let Err(err) = remove_path_cleanly_parallel(&deleting_sibling, on_progress) {
        // Committed boundary crossed: `dest_child` is the verified complete copy while
        // `deleting_sibling` may be partially removed. NEVER return `Err` here, or the caller
        // would treat this child as "skipped" and potentially delete `item_dir` (data loss).
        return Ok(Some(format!(
            "子项 '{}' 的完整副本已写入隔离区 '{}'，但清理暂存原项 '{}' 未完全成功（暂不计入即时释放空间）：{err}",
            source_child.display(),
            dest_child.display(),
            deleting_sibling.display(),
        )));
    }
    Ok(None)
}

fn rollback_move_on_disk(
    mode: QuarantineLocationMode,
    staged_path: &Path,
    orig_path: &Path,
    item_dir: &Path,
    item_id: &str,
    children_only: bool,
) -> Result<(), ActionError> {
    if children_only {
        let mut first_err: Option<ActionError> = None;
        let entries = fs::read_dir(staged_path)?;
        for entry_res in entries {
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(ActionError::Io(err));
                    }
                    continue;
                }
            };
            let child_src = entry.path();
            let child_dst = orig_path.join(entry.file_name());
            let res: Result<(), ActionError> = match mode {
                QuarantineLocationMode::SameDrive => {
                    // REV-R1-039: Never overwrite a concurrently recreated file in `orig_path`.
                    move_without_overwrite(&child_src, &child_dst)
                }
                QuarantineLocationMode::CrossDrive => inspect_quarantine_source(&child_src)
                    .and_then(|stats| {
                        restore_cross_drive_stage_to_orig(&child_src, &child_dst, item_id, &stats)
                    })
                    .and_then(|()| remove_path_cleanly(&child_src)),
            };
            if let Err(err) = res {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
        // Only remove the children_only marker and wrapper directory once `staged_path` is empty.
        if fs::remove_dir(staged_path).is_ok() {
            let _ = fs::remove_file(item_dir.join(CHILDREN_ONLY_MARKER_NAME));
            let _ = fs::remove_dir(item_dir);
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        return Ok(());
    }

    match mode {
        QuarantineLocationMode::SameDrive => {
            fs::rename(staged_path, orig_path)?;
            let _ = fs::remove_dir(item_dir);
            Ok(())
        }
        QuarantineLocationMode::CrossDrive => {
            let stats = inspect_quarantine_source(staged_path)?;
            restore_cross_drive_stage_to_orig(staged_path, orig_path, item_id, &stats)?;
            let _ = remove_path_cleanly(staged_path);
            let _ = fs::remove_dir(item_dir);
            Ok(())
        }
    }
}

fn parallel_worker_count(max_workers: usize) -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(2, max_workers.max(2))
}

fn remove_single_entry_cleanly(path: &Path) -> Result<(), ActionError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(ActionError::Io(err)),
    };
    clear_readonly_if_needed(path, &meta);
    if is_metadata_reparse_point(&meta) {
        if is_metadata_directory_entry(&meta) {
            fs::remove_dir(path)?;
        } else {
            fs::remove_file(path)?;
        }
        return Ok(());
    }
    if meta.is_file() {
        fs::remove_file(path)?;
    } else if meta.is_dir() {
        fs::remove_dir(path)?;
    }
    Ok(())
}

struct DeleteLeafEntry {
    path: PathBuf,
    bytes: u64,
    is_reparse_dir: bool,
}

fn collect_delete_entries_no_reparse(
    dir: &Path,
    leaves: &mut Vec<DeleteLeafEntry>,
    dirs_preorder: &mut Vec<PathBuf>,
    first_err: &mut Option<std::io::Error>,
) {
    dirs_preorder.push(dir.to_path_buf());
    let read_dir = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) => {
            if first_err.is_none() {
                *first_err = Some(err);
            }
            return;
        }
    };
    for entry_res in read_dir {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                if first_err.is_none() {
                    *first_err = Some(err);
                }
                continue;
            }
        };
        let entry_path = entry.path();
        let meta = match fs::symlink_metadata(&entry_path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                if first_err.is_none() {
                    *first_err = Some(err);
                }
                continue;
            }
        };
        clear_readonly_if_needed(&entry_path, &meta);
        if is_metadata_reparse_point(&meta) {
            let is_reparse_dir = is_metadata_directory_entry(&meta);
            let bytes = if !is_reparse_dir
                && is_reparse_entry_allowed(&entry_path, &meta, ReparseOperation::Quarantine)
            {
                physical_file_size_with_meta(&entry_path, &meta)
            } else {
                0
            };
            leaves.push(DeleteLeafEntry {
                path: entry_path,
                bytes,
                is_reparse_dir,
            });
        } else if meta.is_file() {
            leaves.push(DeleteLeafEntry {
                path: entry_path.clone(),
                bytes: physical_file_size_with_meta(&entry_path, &meta),
                is_reparse_dir: false,
            });
        } else if meta.is_dir() {
            collect_delete_entries_no_reparse(&entry_path, leaves, dirs_preorder, first_err);
        }
    }
}

/// Removes a file or directory tree safely with bounded parallelism on large trees: clears
/// Windows read-only attributes, NEVER recurses into reparse points, and streams deletion
/// progress to `on_progress`.
fn remove_path_cleanly_parallel<F>(path: &Path, on_progress: &F) -> Result<(), ActionError>
where
    F: Fn(TransferProgress) + Sync,
{
    remove_path_cleanly_parallel_with_stats(path, on_progress)
        .map(|_| ())
        .map_err(|(_, err)| err)
}

fn remove_path_cleanly_parallel_with_stats<F>(
    path: &Path,
    on_progress: &F,
) -> Result<DeleteTreeStats, (DeleteTreeStats, ActionError)>
where
    F: Fn(TransferProgress) + Sync,
{
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(DeleteTreeStats::default());
        }
        Err(err) => return Err((DeleteTreeStats::default(), ActionError::Io(err))),
    };

    if is_metadata_reparse_point(&meta) || meta.is_file() {
        clear_readonly_if_needed(path, &meta);
        let is_reparse = is_metadata_reparse_point(&meta);
        let is_reparse_dir = is_reparse && is_metadata_directory_entry(&meta);
        let is_allowed_wof_leaf = is_reparse
            && !is_reparse_dir
            && is_reparse_entry_allowed(path, &meta, ReparseOperation::Quarantine);
        let bytes = if (meta.is_file() && !is_reparse) || is_allowed_wof_leaf {
            physical_file_size_with_meta(path, &meta)
        } else {
            0
        };
        let res = if is_reparse_dir {
            fs::remove_dir(path)
        } else {
            fs::remove_file(path)
        };
        if let Err(err) = res {
            return Err((DeleteTreeStats::default(), ActionError::Io(err)));
        }
        on_progress(TransferProgress {
            phase: TransferPhase::Deleting,
            files_done: 1,
            bytes_done: bytes,
        });
        return Ok(DeleteTreeStats {
            files_deleted: if meta.is_file() || is_allowed_wof_leaf {
                1
            } else {
                0
            },
            dirs_deleted: 0,
            bytes_deleted: bytes,
        });
    }

    if !meta.is_dir() {
        return Ok(DeleteTreeStats::default());
    }

    clear_readonly_if_needed(path, &meta);
    let mut leaves: Vec<DeleteLeafEntry> = Vec::new();
    let mut dirs_preorder: Vec<PathBuf> = Vec::new();
    let mut walk_err: Option<std::io::Error> = None;
    collect_delete_entries_no_reparse(path, &mut leaves, &mut dirs_preorder, &mut walk_err);

    let files_done = AtomicU64::new(0);
    let bytes_done = AtomicU64::new(0);
    let progress_gate = Mutex::new(Instant::now());
    let first_err: Mutex<Option<std::io::Error>> = Mutex::new(walk_err);

    let worker_count = if leaves.len() <= 32 {
        1
    } else {
        parallel_worker_count(8).min(leaves.len())
    };
    let next_idx = AtomicUsize::new(0);

    std::thread::scope(|s| {
        for _ in 0..worker_count {
            s.spawn(|| {
                while let Some(idx) = {
                    let i = next_idx.fetch_add(1, Ordering::Relaxed);
                    (i < leaves.len()).then_some(i)
                } {
                    let item = &leaves[idx];
                    let res = if item.is_reparse_dir {
                        fs::remove_dir(&item.path)
                    } else {
                        fs::remove_file(&item.path)
                    };
                    match res {
                        Ok(()) => {
                            let f = files_done.fetch_add(1, Ordering::Relaxed) + 1;
                            let b =
                                bytes_done.fetch_add(item.bytes, Ordering::Relaxed) + item.bytes;
                            if let Ok(mut last) = progress_gate.try_lock() {
                                if last.elapsed().as_millis() >= 60 {
                                    *last = Instant::now();
                                    on_progress(TransferProgress {
                                        phase: TransferPhase::Deleting,
                                        files_done: f,
                                        bytes_done: b,
                                    });
                                }
                            }
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                        Err(err) => {
                            if let Ok(mut slot) = first_err.lock() {
                                if slot.is_none() {
                                    *slot = Some(err);
                                }
                            }
                        }
                    }
                }
            });
        }
    });

    let mut final_err = first_err.into_inner().ok().flatten();
    let mut dirs_deleted = 0u64;
    for dir in dirs_preorder.into_iter().rev() {
        match fs::remove_dir(&dir) {
            Ok(()) => {
                dirs_deleted = dirs_deleted.saturating_add(1);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                if final_err.is_none() {
                    final_err = Some(err);
                }
            }
        }
    }

    let stats = DeleteTreeStats {
        files_deleted: files_done.load(Ordering::Relaxed),
        dirs_deleted,
        bytes_deleted: bytes_done.load(Ordering::Relaxed),
    };
    on_progress(TransferProgress {
        phase: TransferPhase::Deleting,
        files_done: stats.files_deleted,
        bytes_done: stats.bytes_deleted,
    });

    if let Some(err) = final_err {
        return Err((stats, ActionError::Io(err)));
    }
    Ok(stats)
}

fn remove_path_cleanly_with_stats<F>(
    path: &Path,
    files_done: &AtomicU64,
    bytes_done: &AtomicU64,
    emit_throttled: &F,
    stats: &mut DeleteTreeStats,
) -> Result<(), ActionError>
where
    F: Fn(u64, u64) + Sync,
{
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(ActionError::Io(err)),
    };

    if is_metadata_reparse_point(&meta) {
        clear_readonly_if_needed(path, &meta);
        if is_metadata_directory_entry(&meta) {
            fs::remove_dir(path)?;
        } else {
            let is_allowed_wof_leaf =
                is_reparse_entry_allowed(path, &meta, ReparseOperation::Quarantine);
            let bytes = if is_allowed_wof_leaf {
                physical_file_size_with_meta(path, &meta)
            } else {
                0
            };
            fs::remove_file(path)?;
            if is_allowed_wof_leaf {
                stats.files_deleted = stats.files_deleted.saturating_add(1);
                stats.bytes_deleted = stats.bytes_deleted.saturating_add(bytes);
                let f = files_done.fetch_add(1, Ordering::Relaxed) + 1;
                let b = bytes_done.fetch_add(bytes, Ordering::Relaxed) + bytes;
                emit_throttled(f, b);
            }
        }
        return Ok(());
    }

    if meta.is_file() {
        clear_readonly_if_needed(path, &meta);
        let bytes = physical_file_size_with_meta(path, &meta);
        fs::remove_file(path)?;
        stats.files_deleted = stats.files_deleted.saturating_add(1);
        stats.bytes_deleted = stats.bytes_deleted.saturating_add(bytes);
        let f = files_done.fetch_add(1, Ordering::Relaxed) + 1;
        let b = bytes_done.fetch_add(bytes, Ordering::Relaxed) + bytes;
        emit_throttled(f, b);
        return Ok(());
    }

    if meta.is_dir() {
        clear_readonly_if_needed(path, &meta);
        let mut first_err: Option<ActionError> = None;
        for entry_res in fs::read_dir(path)? {
            match entry_res {
                Ok(entry) => {
                    if let Err(err) = remove_path_cleanly_with_stats(
                        &entry.path(),
                        files_done,
                        bytes_done,
                        emit_throttled,
                        stats,
                    ) {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(ActionError::Io(err));
                    }
                }
            }
        }
        match fs::remove_dir(path) {
            Ok(()) => {
                stats.dirs_deleted = stats.dirs_deleted.saturating_add(1);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(ActionError::Io(err));
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
    }

    Ok(())
}

fn remove_path_cleanly_with_counters<F>(
    path: &Path,
    files_done: &AtomicU64,
    bytes_done: &AtomicU64,
    emit_throttled: &F,
) -> Result<(), ActionError>
where
    F: Fn(u64, u64) + Sync,
{
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(ActionError::Io(err)),
    };

    if is_metadata_reparse_point(&meta) {
        clear_readonly_if_needed(path, &meta);
        if is_metadata_directory_entry(&meta) {
            fs::remove_dir(path)?;
        } else {
            let is_allowed_wof_leaf =
                is_reparse_entry_allowed(path, &meta, ReparseOperation::Quarantine);
            let bytes = if is_allowed_wof_leaf {
                physical_file_size_with_meta(path, &meta)
            } else {
                0
            };
            fs::remove_file(path)?;
            if is_allowed_wof_leaf {
                let f = files_done.fetch_add(1, Ordering::Relaxed) + 1;
                let b = bytes_done.fetch_add(bytes, Ordering::Relaxed) + bytes;
                emit_throttled(f, b);
            }
        }
        return Ok(());
    }

    if meta.is_file() {
        clear_readonly_if_needed(path, &meta);
        fs::remove_file(path)?;
        let f = files_done.fetch_add(1, Ordering::Relaxed) + 1;
        let b = bytes_done.fetch_add(meta.len(), Ordering::Relaxed) + meta.len();
        emit_throttled(f, b);
        return Ok(());
    }

    if meta.is_dir() {
        clear_readonly_if_needed(path, &meta);
        let mut first_err: Option<ActionError> = None;
        for entry_res in fs::read_dir(path)? {
            match entry_res {
                Ok(entry) => {
                    if let Err(err) = remove_path_cleanly_with_counters(
                        &entry.path(),
                        files_done,
                        bytes_done,
                        emit_throttled,
                    ) {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(ActionError::Io(err));
                    }
                }
            }
        }
        if let Err(err) = fs::remove_dir(path) {
            if err.kind() != std::io::ErrorKind::NotFound && first_err.is_none() {
                first_err = Some(ActionError::Io(err));
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
    }

    Ok(())
}

/// Removes a file or directory safely: clears Windows read-only attributes and NEVER recurses
/// into reparse points (Junctions / symbolic links).
pub(crate) fn remove_path_cleanly(path: &Path) -> Result<(), ActionError> {
    remove_path_cleanly_parallel(path, &|_| {})
}

#[cfg(windows)]
fn is_metadata_directory_entry(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
    (meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY) != 0
}

#[cfg(not(windows))]
fn is_metadata_directory_entry(meta: &fs::Metadata) -> bool {
    meta.is_dir()
}

#[allow(clippy::permissions_set_readonly_false)]
fn clear_readonly_if_needed(path: &Path, meta: &fs::Metadata) {
    let mut perms = meta.permissions();
    if perms.readonly() {
        perms.set_readonly(false);
        let _ = fs::set_permissions(path, perms);
    }
}

fn cleanup_empty_item_wrapper(staged_path: &Path, item_id: &str) {
    if let Some(parent) = staged_path.parent() {
        if parent.file_name().and_then(|n| n.to_str()) == Some(item_id) {
            if !staged_path.exists() {
                let marker = parent.join(CHILDREN_ONLY_MARKER_NAME);
                if marker.is_file() {
                    let _ = fs::remove_file(&marker);
                }
            }
            let _ = fs::remove_dir(parent);
        }
    }
}

fn build_sibling_temp_path(
    target: &Path,
    tag: &str,
    item_id: &str,
) -> Result<PathBuf, ActionError> {
    let parent = target.parent().ok_or_else(|| ActionError::InvalidPath {
        path: target.display().to_string(),
        reason: "cannot construct sibling staging path without parent directory".to_string(),
    })?;
    let leaf = target
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| ActionError::InvalidPath {
            path: target.display().to_string(),
            reason: "path has no valid leaf name".to_string(),
        })?;
    Ok(parent.join(format!("{leaf}.{tag}_{item_id}")))
}

fn validate_not_overlapping_quarantine_root(
    canonical_source: &str,
    quarantine_root: &Path,
) -> Result<(), ActionError> {
    let root_raw = quarantine_root
        .to_str()
        .ok_or_else(|| ActionError::InvalidPath {
            path: quarantine_root.display().to_string(),
            reason: "quarantine root path is not valid UTF-8".to_string(),
        })?;
    let canonical_root = canonicalize_action_path(root_raw)?;
    if is_exact_or_under(canonical_source, &canonical_root)
        || is_exact_or_under(&canonical_root, canonical_source)
    {
        return Err(ActionError::UnsupportedQuarantineTarget {
            path: PathBuf::from(canonical_source),
            reason: format!(
                "source path overlaps with quarantine root '{}'",
                quarantine_root.display()
            ),
        });
    }
    Ok(())
}

#[inline]
fn honest_reclaim_split(mode: QuarantineLocationMode, size_bytes: u64) -> (u64, u64) {
    match mode {
        QuarantineLocationMode::CrossDrive => (size_bytes, 0),
        QuarantineLocationMode::SameDrive => (0, size_bytes),
    }
}

pub(crate) fn paths_on_same_drive(a: &Path, b: &Path) -> bool {
    match (
        extract_drive_upper_from_path(a),
        extract_drive_upper_from_path(b),
    ) {
        (Some(da), Some(db)) => da.eq_ignore_ascii_case(&db),
        _ => false,
    }
}

/// Generates a unique, sortable quarantine item identifier without external UUID crates.
pub fn generate_quarantine_id(moved_at_ms: i64) -> String {
    let ts = if moved_at_ms > 0 {
        moved_at_ms as u64
    } else {
        current_epoch_ms().max(0) as u64
    };
    let seq = QUARANTINE_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    format!("qrn-{ts}-{pid}-{seq}")
}

pub(crate) fn normalize_display_path(path: &Path) -> String {
    let raw = path.display().to_string().replace('/', "\\");
    let stripped = if let Some(rest) = raw.strip_prefix(r"\\?\") {
        if rest.starts_with("UNC\\") || rest.starts_with("unc\\") {
            raw.as_str()
        } else {
            rest
        }
    } else {
        raw.as_str()
    };

    // Collapse lexical `.` and `..` segments on local drive paths while preserving segment casing
    // so deduplication / SQLite UNIQUE lookups cannot be bypassed via `D:\a\..\b`.
    let bytes = stripped.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = format!("{}:", (bytes[0] as char).to_ascii_uppercase());
        let mut segments: Vec<&str> = Vec::new();
        for seg in stripped[2..].split('\\') {
            match seg {
                "" | "." => continue,
                ".." => {
                    segments.pop();
                }
                other => segments.push(other),
            }
        }
        return if segments.is_empty() {
            format!(r"{drive}\")
        } else {
            format!(r"{drive}\{}", segments.join(r"\"))
        };
    }

    let trimmed = stripped.trim_end_matches('\\');
    if trimmed.len() == 2 && trimmed.as_bytes()[1] == b':' {
        format!(r"{trimmed}\")
    } else {
        trimmed.to_string()
    }
}

pub(crate) fn normalize_drive_upper(raw: &str) -> Option<String> {
    extract_drive_upper_str(raw)
}

pub(crate) fn extract_drive_upper_from_path(path: &Path) -> Option<String> {
    path.to_str().and_then(extract_drive_upper_str)
}

pub(crate) fn extract_drive_upper_str(raw: &str) -> Option<String> {
    let trimmed = raw.trim().replace('/', "\\");
    let stripped = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix(r"\\.\"))
        .or_else(|| trimmed.strip_prefix(r"\??\"))
        .unwrap_or(&trimmed);
    let bytes = stripped.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

pub(crate) fn physical_file_size(path: &Path, fallback_logical: u64) -> u64 {
    #[cfg(windows)]
    {
        win_fs::get_compressed_file_size_windows(path).unwrap_or(fallback_logical)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        fallback_logical
    }
}

/// Fast physical file size lookup using already-fetched [`fs::Metadata`]: on Windows, calls
/// `GetCompressedFileSizeW` when the file is sparse, NTFS-compressed, a reparse point, or at
/// least `4096` bytes (because `Wof.sys` masks `FILE_ATTRIBUTE_REPARSE_POINT` and
/// `FILE_ATTRIBUTE_COMPRESSED` on live WOF-compressed files, while never compressing tiny
/// sub-4 KiB files).
pub(crate) fn physical_file_size_with_meta(path: &Path, meta: &fs::Metadata) -> u64 {
    let logical = meta.len();
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_SPARSE_FILE: u32 = 0x0000_0200;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        const FILE_ATTRIBUTE_COMPRESSED: u32 = 0x0000_0800;
        let attrs = meta.file_attributes();
        if logical >= 4096
            || (attrs
                & (FILE_ATTRIBUTE_SPARSE_FILE
                    | FILE_ATTRIBUTE_REPARSE_POINT
                    | FILE_ATTRIBUTE_COMPRESSED))
                != 0
        {
            return win_fs::get_compressed_file_size_windows(path).unwrap_or(logical);
        }
        logical
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        logical
    }
}

fn file_hardlink_identity_and_links(path: &Path) -> Option<(u32, u64, u32)> {
    #[cfg(windows)]
    {
        win_fs::file_hardlink_info_windows(path).ok()
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

fn is_lock_or_access_io_error(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::PermissionDenied
        || matches!(err.raw_os_error(), Some(5) | Some(32) | Some(33))
}

fn probe_file_unlocked_fast(path: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        win_fs::probe_file_unlocked_windows(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Ok(())
    }
}

/// Probes whether `path` is free of active OS locks in O(1) time without walking the tree or
/// starting a Restart Manager session:
/// - For regular files: opens with `DELETE` + `share_mode = 0` (`ERROR_SHARING_VIOLATION` if open).
/// - For directories: performs a < 1ms same-parent atomic rename roundtrip (`rename` fails
///   atomically on Windows NTFS if ANY descendant handle is currently open).
fn probe_path_unlocked_fast(path: &Path, is_dir: bool, tag: &str) -> std::io::Result<()> {
    if !is_dir {
        return probe_file_unlocked_fast(path);
    }
    let probe_sibling = build_sibling_temp_path(path, "diskpulse_probe", tag)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    fs::rename(path, &probe_sibling)?;
    fs::rename(&probe_sibling, path)?;
    Ok(())
}

pub(crate) fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[inline]
pub(crate) fn u64_to_sqlite_nonneg(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

pub(crate) fn sqlite_nonneg_to_u64(value: i64, column: &str) -> Result<u64, ActionError> {
    u64::try_from(value).map_err(|_| ActionError::CorruptedData {
        message: format!("column '{column}' contains negative integer {value}"),
    })
}

fn row_to_quarantine_item(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<QuarantineItem, ActionError>> {
    let id: String = row.get(0)?;
    let orig_path: String = row.get(1)?;
    let staged_path: String = row.get(2)?;
    let mode_raw: String = row.get(3)?;
    let size_raw: i64 = row.get(4)?;
    let moved_at: i64 = row.get(5)?;
    let expire_at: i64 = row.get(6)?;
    let status_raw: String = row.get(7)?;

    Ok((|| {
        Ok(QuarantineItem {
            id,
            orig_path,
            staged_path,
            location_mode: QuarantineLocationMode::from_str(&mode_raw)?,
            size_bytes: sqlite_nonneg_to_u64(size_raw, "size_bytes")?,
            moved_at,
            expire_at,
            status: QuarantineItemStatus::from_str(&status_raw)?,
        })
    })())
}

#[cfg(windows)]
mod win_fs {
    use std::ffi::OsStr;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, NO_ERROR,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, GetCompressedFileSizeW, GetDiskFreeSpaceExW, GetDriveTypeW,
        GetFileInformationByHandle, GetLogicalDrives, MoveFileExW, BY_HANDLE_FILE_INFORMATION,
        FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_MODE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, INVALID_FILE_SIZE, MOVE_FILE_FLAGS, OPEN_EXISTING,
    };

    use super::{extract_drive_upper_from_path, VolumeCandidate};
    use crate::error::ActionError;

    /// Win32 `DRIVE_FIXED` constant (local hard disk / SSD partition).
    const DRIVE_FIXED: u32 = 3;

    pub(super) fn list_fixed_volumes_windows() -> Result<Vec<VolumeCandidate>, ActionError> {
        // SAFETY: `GetLogicalDrives` takes no pointers and returns a bitmask of mounted drives.
        let mask = unsafe { GetLogicalDrives() };
        let mut volumes = Vec::new();

        for idx in 0..26u32 {
            if (mask & (1u32 << idx)) == 0 {
                continue;
            }
            let letter = (b'A' + idx as u8) as char;
            let root = format!(r"{letter}:\");
            let wide = to_wide_null(OsStr::new(&root));

            // SAFETY: `wide` is a valid NUL-terminated UTF-16 drive root path.
            let drive_type = unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) };
            if drive_type != DRIVE_FIXED {
                continue;
            }

            if let Ok(available_bytes) = query_free_bytes_wide(&wide) {
                volumes.push(VolumeCandidate {
                    drive: format!("{letter}:"),
                    available_bytes,
                    is_fixed: true,
                    quarantine_root_override: None,
                });
            }
        }

        Ok(volumes)
    }

    pub(super) fn available_space_windows(path: &Path) -> Result<u64, ActionError> {
        let drive =
            extract_drive_upper_from_path(path).ok_or_else(|| ActionError::InvalidPath {
                path: path.display().to_string(),
                reason: "cannot determine local drive letter for GetDiskFreeSpaceExW".to_string(),
            })?;
        let root = format!(r"{drive}\");
        let wide = to_wide_null(OsStr::new(&root));
        query_free_bytes_wide(&wide).map_err(ActionError::Io)
    }

    pub(super) fn get_compressed_file_size_windows(path: &Path) -> io::Result<u64> {
        let wide = to_wide_null(path.as_os_str());
        let mut high = 0u32;
        // SAFETY: `wide` is NUL-terminated UTF-16 and `high` is valid writable storage.
        let low = unsafe { GetCompressedFileSizeW(PCWSTR(wide.as_ptr()), Some(&mut high)) };
        if low == INVALID_FILE_SIZE {
            // SAFETY: immediately reading thread-local last error after `GetCompressedFileSizeW`.
            let err = unsafe { GetLastError() };
            if err != NO_ERROR {
                return Err(io::Error::from_raw_os_error(err.0 as i32));
            }
        }
        Ok((u64::from(high) << 32) | u64::from(low))
    }

    fn query_free_bytes_wide(wide_root: &[u16]) -> io::Result<u64> {
        let mut available_to_caller = 0u64;
        // SAFETY: `wide_root` is NUL-terminated UTF-16 and `available_to_caller` is a stack local.
        unsafe {
            GetDiskFreeSpaceExW(
                PCWSTR(wide_root.as_ptr()),
                Some(&mut available_to_caller),
                None,
                None,
            )
            .map_err(|e| io::Error::from_raw_os_error(e.code().0))?;
        }
        Ok(available_to_caller)
    }

    pub(super) fn move_file_no_replace_windows(src: &Path, dst: &Path) -> Result<(), ActionError> {
        let src_wide = to_wide_null(src.as_os_str());
        let dst_wide = to_wide_null(dst.as_os_str());
        // SAFETY: both `src_wide` and `dst_wide` are NUL-terminated UTF-16 paths. Passing
        // `MOVE_FILE_FLAGS(0)` omits `MOVEFILE_REPLACE_EXISTING`, guaranteeing atomic failure if
        // `dst` already exists.
        let res = unsafe {
            MoveFileExW(
                PCWSTR(src_wide.as_ptr()),
                PCWSTR(dst_wide.as_ptr()),
                MOVE_FILE_FLAGS(0),
            )
        };
        match res {
            Ok(()) => Ok(()),
            Err(win_err) => {
                let raw_code = (win_err.code().0 & 0xFFFF) as u32;
                if raw_code == ERROR_ALREADY_EXISTS.0 || raw_code == ERROR_FILE_EXISTS.0 {
                    Err(ActionError::RestoreTargetOccupied {
                        orig_path: dst.to_path_buf(),
                    })
                } else {
                    Err(ActionError::Io(io::Error::from_raw_os_error(
                        raw_code as i32,
                    )))
                }
            }
        }
    }

    pub(super) fn probe_file_unlocked_windows(path: &Path) -> io::Result<()> {
        // Win32 DELETE standard access right (0x0001_0000) with dwShareMode = 0 fails immediately
        // with ERROR_SHARING_VIOLATION (32) if any process holds an open handle to `path`.
        const ACCESS_DELETE: u32 = 0x0001_0000;
        let wide = to_wide_null(path.as_os_str());
        // SAFETY: `wide` is NUL-terminated UTF-16 and handle is immediately closed upon success.
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                ACCESS_DELETE,
                FILE_SHARE_MODE(0),
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
            .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xFFFF))?
        };
        // SAFETY: `handle` was returned by `CreateFileW` above and is closed exactly once.
        let _ = unsafe { CloseHandle(handle) };
        Ok(())
    }

    pub(super) fn file_hardlink_info_windows(path: &Path) -> io::Result<(u32, u64, u32)> {
        let wide = to_wide_null(path.as_os_str());
        // Open with dwDesiredAccess = 0 (metadata-only query) and full sharing so we never block
        // or conflict with readers/writers.
        // SAFETY: `wide` is NUL-terminated UTF-16 and handle is closed before returning.
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
            .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xFFFF))?
        };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: `handle` is valid and `info` is writable stack storage.
        let res = unsafe { GetFileInformationByHandle(handle, &mut info) };
        // SAFETY: `handle` is closed exactly once.
        let _ = unsafe { CloseHandle(handle) };
        res.map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xFFFF))?;
        let file_index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
        Ok((info.dwVolumeSerialNumber, file_index, info.nNumberOfLinks))
    }

    fn to_wide_null(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::restart_manager::MockLockInspector;

    #[test]
    fn dual_mode_destination_prefers_d_drive_and_falls_back_honestly() {
        let guard = PathGuard::from_user_profile(r"C:\Users\Alice");
        let locks = MockLockInspector::unlocked();

        // 1. Multi-drive (C: + D: with enough space) -> D:\.DiskPulseQuarantine (CrossDrive)
        let probe_multi = MockVolumeProbe::dual_drive(50_000_000_000, 100_000_000_000);
        let mgr = QuarantineManager::new(&guard, &locks, &probe_multi, QuarantineConfig::default());
        let dst = mgr
            .resolve_destination(r"c:\users\alice\appdata\local\uv\cache", 1_000_000_000)
            .unwrap();
        assert_eq!(dst.location_mode, QuarantineLocationMode::CrossDrive);
        assert_eq!(dst.destination_volume, "D:");
        assert_eq!(
            dst.quarantine_root,
            PathBuf::from(r"D:\.DiskPulseQuarantine")
        );

        // 2. D: lacks 1.1x headroom, E: has plenty -> picks E:\.DiskPulseQuarantine (CrossDrive)
        let probe_d_low = MockVolumeProbe::new(vec![
            VolumeCandidate::fixed("C:", 50_000_000_000),
            VolumeCandidate::fixed("D:", 1_050_000_000), // < 1.1x of 1_000_000_000
            VolumeCandidate::fixed("E:", 20_000_000_000),
        ]);
        let mgr_e =
            QuarantineManager::new(&guard, &locks, &probe_d_low, QuarantineConfig::default());
        let dst_e = mgr_e
            .resolve_destination(r"c:\users\alice\appdata\local\uv\cache", 1_000_000_000)
            .unwrap();
        assert_eq!(dst_e.location_mode, QuarantineLocationMode::CrossDrive);
        assert_eq!(dst_e.destination_volume, "E:");
        assert_eq!(
            dst_e.quarantine_root,
            PathBuf::from(r"E:\.DiskPulseQuarantine")
        );

        // 3. Single-drive machine (C: only) -> honest SameDrive at C:\ProgramData\DiskPulse\Quarantine
        let probe_single = MockVolumeProbe::single_drive("C:", 50_000_000_000);
        let mgr_single =
            QuarantineManager::new(&guard, &locks, &probe_single, QuarantineConfig::default());
        let dst_single = mgr_single
            .resolve_destination(r"c:\users\alice\appdata\local\uv\cache", 1_000_000_000)
            .unwrap();
        assert_eq!(dst_single.location_mode, QuarantineLocationMode::SameDrive);
        assert_eq!(dst_single.destination_volume, "C:");
        assert_eq!(
            dst_single.quarantine_root,
            PathBuf::from(r"C:\ProgramData\DiskPulse\Quarantine")
        );

        // 4. Cleaning D: on a C:+D: machine must NEVER dump D: junk onto system drive C:
        let dst_from_d = mgr
            .resolve_destination(r"d:\devcache\pip", 500_000_000)
            .unwrap();
        assert_eq!(dst_from_d.location_mode, QuarantineLocationMode::SameDrive);
        assert_eq!(dst_from_d.destination_volume, "D:");
        assert_eq!(
            dst_from_d.quarantine_root,
            PathBuf::from(r"D:\.DiskPulseQuarantine")
        );

        // 5. Same-drive override passed into cross_drive_root_override is downgraded honestly!
        let sneaky_cfg = QuarantineConfig {
            cross_drive_root_override: Some(PathBuf::from(r"C:\FakeCrossQuarantine")),
            ..QuarantineConfig::default()
        };
        let mgr_honest = QuarantineManager::new(&guard, &locks, &probe_multi, sneaky_cfg);
        let dst_honest = mgr_honest
            .resolve_destination(r"c:\users\alice\appdata\local\uv\cache", 1024)
            .unwrap();
        assert_eq!(dst_honest.location_mode, QuarantineLocationMode::SameDrive);
    }

    #[test]
    fn copy_and_verify_detects_tampered_copy_mismatch() {
        let pid = std::process::id();
        let base = std::env::temp_dir().join(format!("diskpulse-q-verify-{pid}"));
        let _ = remove_path_cleanly(&base);
        let src = base.join("src");
        let dst = base.join("dst");
        fs::create_dir_all(src.join("nested")).unwrap();
        fs::write(src.join("a.bin"), b"hello world").unwrap();
        fs::write(src.join("nested").join("b.bin"), b"1234567890").unwrap();

        let stats = inspect_quarantine_source(&src).unwrap();
        assert_eq!(stats.file_count, 2);
        assert_eq!(stats.dir_count, 2);
        assert_eq!(stats.logical_bytes, 21);

        copy_and_verify_payload(&src, &dst, &stats).unwrap();

        let expected_hashes = compute_payload_sha256_map(&src, stats.is_dir).unwrap();

        // Corrupt copied file with same byte length and confirm SHA-256 verification fails.
        fs::write(dst.join("a.bin"), b"HELLO WORLD").unwrap();
        let err = verify_copied_payload(&src, &dst, &stats, &expected_hashes).unwrap_err();
        assert_eq!(err.code(), "quarantine_verification_failed");

        // Corrupt copied file length and confirm verification fails cleanly.
        fs::write(dst.join("a.bin"), b"short").unwrap();
        let err = verify_copied_payload(&src, &dst, &stats, &expected_hashes).unwrap_err();
        assert_eq!(err.code(), "quarantine_verification_failed");

        let _ = remove_path_cleanly(&base);
    }

    #[cfg(windows)]
    #[test]
    fn cross_drive_move_preserves_verified_copy_if_source_cleanup_fails_midway() {
        use std::os::windows::fs::OpenOptionsExt;

        let pid = std::process::id();
        let base = std::env::temp_dir().join(format!("diskpulse-q-p0-1-{pid}"));
        let _ = remove_path_cleanly(&base);
        let src = base.join("src_dir");
        let q_root = base.join("quarantine_root");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&q_root).unwrap();

        let file_a = src.join("a_removable.bin");
        let file_b = src.join("z_locked.bin");
        fs::write(&file_a, b"alpha-data-must-not-be-lost").unwrap();
        fs::write(&file_b, b"beta-locked-data").unwrap();

        let stats = inspect_quarantine_source(&src).unwrap();
        let mut held_lock: Option<fs::File> = None;

        // Simulate an AV scanner or late reader locking `z_locked.bin` right AFTER `src` was
        // renamed to `deleting_sibling` and BEFORE `remove_path_cleanly` starts, causing partial
        // deletion (`a_removable.bin` deleted, then `z_locked.bin` fails with sharing violation).
        let item_id = "qrn-p0-regression";
        let res = move_cross_drive_verified_with_hook(
            &src,
            &q_root,
            item_id,
            "src_dir",
            &stats,
            |deleting_sibling| {
                let locked = fs::OpenOptions::new()
                    .read(true)
                    .share_mode(0x0000_0001) // FILE_SHARE_READ only (no DELETE)
                    .open(deleting_sibling.join("z_locked.bin"))
                    .unwrap();
                held_lock = Some(locked);
            },
        );
        assert!(
            res.is_err(),
            "deleting_sibling removal should fail while child file is locked without DELETE share"
        );

        // Critical P0-1 invariant: the verified complete copy in `final_dir` MUST remain intact,
        // and the partially deleted sibling MUST NOT have been renamed back onto `src`!
        let final_payload = q_root.join(item_id).join("src_dir");
        assert!(
            final_payload.join("a_removable.bin").is_file(),
            "complete verified copy must be preserved in quarantine final_dir"
        );
        assert_eq!(
            fs::read(final_payload.join("a_removable.bin")).unwrap(),
            b"alpha-data-must-not-be-lost"
        );
        assert_eq!(
            fs::read(final_payload.join("z_locked.bin")).unwrap(),
            b"beta-locked-data"
        );
        assert!(
            !src.exists(),
            "partially deleted sibling must NEVER be renamed back to original source path"
        );

        drop(held_lock);
        let _ = remove_path_cleanly(&base);
    }

    #[cfg(windows)]
    #[test]
    fn p0_children_only_partial_source_cleanup_preserves_dest_child_and_returns_warning() {
        use std::os::windows::fs::OpenOptionsExt;

        let pid = std::process::id();
        let base = std::env::temp_dir().join(format!("diskpulse-q-p0-child-{pid}"));
        let _ = remove_path_cleanly(&base);
        let src_child = base.join("temp_root").join("child_dir");
        let dst_child = base.join("q_item").join("temp_root").join("child_dir");
        fs::create_dir_all(&src_child).unwrap();
        fs::create_dir_all(dst_child.parent().unwrap()).unwrap();

        fs::write(src_child.join("a_removable.bin"), b"must-survive").unwrap();
        fs::write(src_child.join("z_locked.bin"), b"locked-file").unwrap();
        let stats = inspect_quarantine_source(&src_child).unwrap();
        let mut held_lock: Option<fs::File> = None;

        let res = move_child_cross_drive_verified_with_hook(
            &src_child,
            &dst_child,
            "qrn-child-p0",
            &stats,
            |deleting_sibling| {
                let locked = fs::OpenOptions::new()
                    .read(true)
                    .share_mode(0x0000_0001) // FILE_SHARE_READ only (blocks DELETE)
                    .open(deleting_sibling.join("z_locked.bin"))
                    .unwrap();
                held_lock = Some(locked);
            },
        );

        // Must return Ok(Some(warning)) — NEVER Err, so `quarantine_children_only` counts it as
        // moved and NEVER deletes `item_dir`!
        let warn = res.expect("committed child copy must not return Err");
        assert!(
            warn.is_some(),
            "partial source deletion must surface a cleanup warning"
        );
        assert_eq!(
            fs::read(dst_child.join("a_removable.bin")).unwrap(),
            b"must-survive"
        );
        assert_eq!(
            fs::read(dst_child.join("z_locked.bin")).unwrap(),
            b"locked-file"
        );

        drop(held_lock);
        let _ = remove_path_cleanly(&base);
    }

    #[test]
    fn move_without_overwrite_refuses_to_clobber_existing_file() {
        let pid = std::process::id();
        let base = std::env::temp_dir().join(format!("diskpulse-q-no-overwrite-{pid}"));
        let _ = remove_path_cleanly(&base);
        fs::create_dir_all(&base).unwrap();

        let src = base.join("staged.txt");
        let dst = base.join("orig.txt");
        fs::write(&src, b"staged-version").unwrap();
        fs::write(&dst, b"newer-user-file").unwrap();

        let err = move_without_overwrite(&src, &dst).unwrap_err();
        assert_eq!(err.code(), "restore_target_occupied");
        assert_eq!(
            fs::read(&dst).unwrap(),
            b"newer-user-file",
            "existing destination file must never be overwritten during restore"
        );
        assert!(src.is_file(), "staged file must remain intact on conflict");

        let _ = remove_path_cleanly(&base);
    }

    #[test]
    fn normalize_display_path_collapses_dot_dot_traversal() {
        assert_eq!(
            normalize_display_path(Path::new(r"d:\Apps\Sub\..\Cache\.\")),
            r"D:\Apps\Cache"
        );
        assert_eq!(normalize_display_path(Path::new(r"c:\")), r"C:\");
    }

    #[test]
    fn direct_delete_removes_safe_cache_fast_with_audit_and_no_quarantine_row() {
        let pid = std::process::id();
        let base = std::env::temp_dir().join(format!("diskpulse-direct-del-{pid}"));
        let _ = remove_path_cleanly(&base);
        let target = base.join("gradle_caches");
        fs::create_dir_all(target.join("nested")).unwrap();
        // Create >32 files to exercise the parallel deletion path as well.
        for i in 0..48 {
            fs::write(
                target.join("nested").join(format!("blob_{i:02}.bin")),
                vec![b'x'; 512],
            )
            .unwrap();
        }

        let guard = PathGuard::from_user_profile(r"C:\Users\Alice");
        let locks = crate::restart_manager::MockLockInspector::unlocked();
        let probe = MockVolumeProbe::single_drive("C:", 0);
        let mgr = QuarantineManager::new(&guard, &locks, &probe, QuarantineConfig::default());
        let mut store = QuarantineStore::open_in_memory().unwrap();

        let plan = mgr
            .plan_direct_delete(&target, &QuarantineMoveOptions::default())
            .unwrap();
        assert_eq!(plan.file_count, 48);
        assert!(!plan.children_only);

        let progress_hits = AtomicU64::new(0);
        let rep = mgr
            .direct_delete_with_progress(
                &mut store,
                &target,
                &QuarantineMoveOptions::default(),
                |p| {
                    assert_eq!(p.phase, TransferPhase::Deleting);
                    progress_hits.fetch_add(1, Ordering::Relaxed);
                },
            )
            .unwrap();

        assert!(
            !target.exists(),
            "direct delete must remove target directory"
        );
        assert_eq!(rep.file_count, 48);
        assert!(rep.reclaimed_bytes > 0);
        assert!(progress_hits.load(Ordering::Relaxed) >= 1);

        // Must NOT create any quarantine_items row.
        let items = store.list(&QuarantineFilter::default()).unwrap();
        assert!(items.is_empty());

        // Must persist an immutable `direct_delete` audit log entry.
        let action_type: String = store
            .connection()
            .query_row(
                "SELECT action_type FROM audit_logs WHERE id = ?1",
                params![rep.audit_log_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(action_type, "direct_delete");

        let _ = remove_path_cleanly(&base);
    }

    #[test]
    fn direct_delete_children_only_preserves_root_and_skips_locked_child() {
        struct SuffixLockInspector {
            locked_file_name: String,
        }
        impl LockInspector for SuffixLockInspector {
            fn inspect_path(
                &self,
                path: &Path,
                options: &LockCheckOptions,
            ) -> Result<crate::restart_manager::LockCheckReport, ActionError> {
                let (files, _) = collect_files_for_lock_check(path, options)?;
                self.inspect_files(path, &files, options)
            }

            fn inspect_files(
                &self,
                target_root: &Path,
                files: &[PathBuf],
                _options: &LockCheckOptions,
            ) -> Result<crate::restart_manager::LockCheckReport, ActionError> {
                let hit = files.iter().any(|f| {
                    f.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.eq_ignore_ascii_case(&self.locked_file_name))
                });
                Ok(crate::restart_manager::LockCheckReport {
                    target_path: target_root.to_path_buf(),
                    scanned_file_count: files.len(),
                    truncated: false,
                    reboot_reasons: 0,
                    processes: if hit {
                        vec![crate::restart_manager::LockingProcess {
                            pid: 4242,
                            process_start_time_100ns: 1,
                            app_name: "busy.exe".to_string(),
                            service_short_name: None,
                            app_type: crate::restart_manager::LockingAppType::MainWindow,
                            session_id: 1,
                            restartable: true,
                            executable_path: None,
                        }]
                    } else {
                        Vec::new()
                    },
                })
            }
        }

        let pid = std::process::id();
        let base = std::env::temp_dir().join(format!("diskpulse-direct-del-children-{pid}"));
        let _ = remove_path_cleanly(&base);
        let temp_dir = base.join("Temp");
        fs::create_dir_all(temp_dir.join("old_dir")).unwrap();
        fs::write(temp_dir.join("old_dir").join("a.tmp"), vec![b'a'; 1024]).unwrap();
        let locked_file = temp_dir.join("active.lock");
        fs::write(&locked_file, b"busy").unwrap();
        let free_file = temp_dir.join("stale.tmp");
        fs::write(&free_file, vec![b'b'; 2048]).unwrap();

        let guard = PathGuard::from_user_profile(r"C:\Users\Alice");
        let locks = SuffixLockInspector {
            locked_file_name: "active.lock".to_string(),
        };
        let probe = MockVolumeProbe::single_drive("C:", 0);
        let mgr = QuarantineManager::new(&guard, &locks, &probe, QuarantineConfig::default());
        let mut store = QuarantineStore::open_in_memory().unwrap();

        let opts = QuarantineMoveOptions {
            children_only: true,
            ..QuarantineMoveOptions::default()
        };
        let plan = mgr.plan_direct_delete(&temp_dir, &opts).unwrap();
        assert!(plan.children_only);
        assert_eq!(plan.skipped_children_count, 1);
        assert_eq!(plan.file_count, 2);

        let rep = mgr.direct_delete(&mut store, &temp_dir, &opts).unwrap();
        assert!(
            temp_dir.is_dir(),
            "children_only must preserve root directory"
        );
        assert!(locked_file.is_file(), "locked child must remain untouched");
        assert!(!free_file.exists(), "unlocked file child must be deleted");
        assert!(
            !temp_dir.join("old_dir").exists(),
            "unlocked dir child must be deleted"
        );
        assert_eq!(rep.skipped_children_count, 1);
        assert!(rep.reclaimed_bytes > 0);

        let _ = remove_path_cleanly(&base);
    }

    #[test]
    fn direct_delete_enforces_hardcoded_blacklist_and_lock_checks() {
        let guard = PathGuard::from_user_profile(r"C:\Users\Alice");
        let locks = crate::restart_manager::MockLockInspector::unlocked();
        let probe = MockVolumeProbe::single_drive("C:", 0);
        let mgr = QuarantineManager::new(&guard, &locks, &probe, QuarantineConfig::default());
        let mut store = QuarantineStore::open_in_memory().unwrap();

        let err = mgr
            .direct_delete(
                &mut store,
                Path::new(r"C:\Windows\System32"),
                &QuarantineMoveOptions::default(),
            )
            .unwrap_err();
        assert_eq!(err.code(), "blacklist_blocked");
    }

    #[test]
    fn cross_drive_quarantine_cancel_during_copy_cleans_staging_and_preserves_source() {
        let pid = std::process::id();
        let base = std::env::temp_dir().join(format!("diskpulse-qrn-e22-cancel-copy-{pid}"));
        let _ = remove_path_cleanly(&base);
        let source = base.join("cache_src");
        let q_root = base.join("cross_q_root");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&q_root).unwrap();
        fs::write(source.join("chunk1.bin"), vec![0x33u8; 160 * 1024]).unwrap();
        fs::write(source.join("chunk2.bin"), vec![0x44u8; 160 * 1024]).unwrap();

        // 1. Direct cross-drive copy engine test (works even on single-drive CI hosts):
        // cancel right after first 64 KiB chunk callback and assert staging is fully cleaned.
        let stats = inspect_quarantine_source(&source).unwrap();
        let cancel = CancelToken::new();
        let cancel_clone = cancel.clone();
        let phases = Mutex::new(Vec::<String>::new());
        let err = move_cross_drive_verified_outcome_with_hook_and_cancel(
            &source,
            &q_root,
            "qrn-e22-cancel",
            "cache_src",
            &stats,
            |_| {},
            Some(&cancel),
            &|_| {},
            Some(&|ev: ActionProgress| {
                phases.lock().unwrap().push(ev.phase.clone());
                if ev.phase == "copying" && ev.bytes_done > 0 {
                    cancel_clone.cancel();
                }
            }),
        )
        .unwrap_err();

        assert_eq!(err.code(), "operation_cancelled");
        assert!(source.join("chunk1.bin").is_file());
        assert!(source.join("chunk2.bin").is_file());
        assert_eq!(
            fs::read_dir(&q_root).unwrap().count(),
            0,
            "staging half-finished artifacts must be completely cleaned on cancel"
        );
        let observed = phases.into_inner().unwrap();
        assert!(observed.contains(&"copying".to_string()));

        // 2. Manager-level quarantine cancellation before commit leaves `quarantine_items` empty.
        let guard = PathGuard::from_current_process();
        let locks = crate::restart_manager::MockLockInspector::unlocked();
        let source_drive = extract_drive_upper_from_path(&source).unwrap();
        let probe = MockVolumeProbe::single_drive(&source_drive, 20 * 1024 * 1024 * 1024);
        let cfg = QuarantineConfig {
            same_drive_root_override: Some(q_root.clone()),
            ..QuarantineConfig::default()
        };
        let mgr = QuarantineManager::new(&guard, &locks, &probe, cfg);
        let mut store = QuarantineStore::open_in_memory().unwrap();
        let pre_cancel = CancelToken::new();
        pre_cancel.cancel();
        let mgr_phases = Mutex::new(Vec::<String>::new());
        let mgr_err = mgr
            .quarantine_with_action_progress_and_cancel(
                &mut store,
                &source,
                &QuarantineMoveOptions::default(),
                Some(&pre_cancel),
                |ev| mgr_phases.lock().unwrap().push(ev.phase),
            )
            .unwrap_err();
        assert_eq!(mgr_err.code(), "operation_cancelled");
        assert!(
            store.list(&QuarantineFilter::default()).unwrap().is_empty(),
            "cancelled quarantine must NOT insert an active quarantine_items row"
        );
        assert!(mgr_phases
            .into_inner()
            .unwrap()
            .contains(&"cancelled".to_string()));

        let _ = remove_path_cleanly(&base);
    }

    #[test]
    fn children_only_direct_delete_stops_at_child_boundary_when_cancelled() {
        let pid = std::process::id();
        let base = std::env::temp_dir().join(format!("diskpulse-qrn-e22-cancel-children-{pid}"));
        let _ = remove_path_cleanly(&base);
        let temp_dir = base.join("temp_children");
        fs::create_dir_all(&temp_dir).unwrap();
        fs::write(temp_dir.join("a.tmp"), vec![b'a'; 4096]).unwrap();
        fs::write(temp_dir.join("b.tmp"), vec![b'b'; 4096]).unwrap();
        fs::write(temp_dir.join("c.tmp"), vec![b'c'; 4096]).unwrap();

        let guard = PathGuard::from_current_process();
        let locks = crate::restart_manager::MockLockInspector::unlocked();
        let probe = MockVolumeProbe::single_drive("C:", 0);
        let mgr = QuarantineManager::new(&guard, &locks, &probe, QuarantineConfig::default());
        let mut store = QuarantineStore::open_in_memory().unwrap();

        let cancel = CancelToken::new();
        let cancel_clone = cancel.clone();
        let rep = mgr
            .direct_delete_with_action_progress_and_cancel(
                &mut store,
                &temp_dir,
                &QuarantineMoveOptions {
                    children_only: true,
                    ..QuarantineMoveOptions::default()
                },
                Some(&cancel),
                |ev| {
                    if ev.phase == "deleting" && ev.files_done >= 1 {
                        cancel_clone.cancel();
                    }
                },
            )
            .unwrap();

        assert!(temp_dir.is_dir(), "root temp dir must be preserved");
        assert!(rep.file_count >= 1 && rep.file_count < 3);
        let remaining = fs::read_dir(&temp_dir).unwrap().count();
        assert!(
            remaining >= 1,
            "remaining children must remain untouched after cancel"
        );
        assert!(rep.warnings.iter().any(|w| w.contains("取消")));

        let _ = remove_path_cleanly(&base);
    }

    #[test]
    fn user_local_same_drive_quarantine_root_enforces_same_volume_and_strict_whitelist() {
        // Same system volume succeeds
        let resolved = resolve_user_local_same_drive_quarantine_root(
            "C:",
            Some(Path::new(r"C:\Users\Alice\AppData\Local")),
        )
        .expect("same-volume LOCALAPPDATA must resolve");
        assert_eq!(
            resolved,
            PathBuf::from(r"C:\Users\Alice\AppData\Local\DiskPulse\.DiskPulseQuarantine")
        );

        // Cross-volume LOCALAPPDATA is rejected so SameDrive remains strictly honest
        assert!(resolve_user_local_same_drive_quarantine_root(
            "C:",
            Some(Path::new(r"D:\Users\Alice\AppData\Local")),
        )
        .is_none());

        // Bare volume root LOCALAPPDATA (e.g. `C:\`) is rejected
        assert!(
            resolve_user_local_same_drive_quarantine_root("C:", Some(Path::new(r"C:\"))).is_none()
        );

        // Whitelist accepts canonical user-local same-drive payload path
        let cfg = QuarantineConfig::default();
        let valid_item = QuarantineItem {
            id: "qrn-1798015966755-1000-0".to_string(),
            orig_path: r"C:\Users\Alice\AppData\Local\Temp\cache".to_string(),
            staged_path:
                r"C:\Users\Alice\AppData\Local\DiskPulse\.DiskPulseQuarantine\qrn-1798015966755-1000-0\cache"
                    .to_string(),
            location_mode: QuarantineLocationMode::SameDrive,
            size_bytes: 1024,
            moved_at: 1,
            expire_at: 2,
            status: QuarantineItemStatus::Active,
        };
        validate_staged_path_is_quarantine_payload(&valid_item, &cfg)
            .expect("standard user-local same-drive quarantine root must be accepted");

        // Whitelist rejects arbitrary user directory or mismatched nesting
        for bad_staged in [
            r"C:\Users\Alice\AppData\Local\Evil\.DiskPulseQuarantine\qrn-1798015966755-1000-0\cache",
            r"C:\Users\Alice\Desktop\.DiskPulseQuarantine\qrn-1798015966755-1000-0\cache",
            r"C:\Users\Alice\AppData\Local\DiskPulse\Quarantine\qrn-1798015966755-1000-0\cache",
            r"C:\Users\Alice\Sub\AppData\Local\DiskPulse\.DiskPulseQuarantine\qrn-1798015966755-1000-0\cache",
        ] {
            let mut bad_item = valid_item.clone();
            bad_item.staged_path = bad_staged.to_string();
            assert!(
                validate_staged_path_is_quarantine_payload(&bad_item, &cfg).is_err(),
                "expected whitelist rejection for {bad_staged}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn detect_user_writable_same_drive_override_detects_readonly_rx_directory_acl() {
        let base = std::env::temp_dir().join(format!(
            "diskpulse_rx_probe_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let rx_root = base
            .join("ProgramData")
            .join("DiskPulse")
            .join("Quarantine");
        fs::create_dir_all(&rx_root).unwrap();

        let drive =
            extract_drive_upper_str(&canonicalize_action_path(&base.to_string_lossy()).unwrap())
                .unwrap();
        let fake_local = PathBuf::from(format!(r"{drive}\Users\Alice\AppData\Local"));

        // Writable directory returns None (no fallback needed)
        assert!(
            detect_user_writable_same_drive_override_at(&rx_root, &drive, Some(&fake_local))
                .is_none()
        );

        // Apply a DENY ACE specifically for `AD` (FILE_ADD_SUBDIRECTORY) while keeping read/list
        // (`fs::read_dir`) permitted — mirrors an admin-created ProgramData directory with RX ACL.
        let deny_status = std::process::Command::new("icacls")
            .arg(&rx_root)
            .args(["/deny", "*S-1-1-0:(AD)"])
            .status();

        if deny_status.is_ok_and(|s| s.success()) {
            // Confirm `fs::read_dir` still succeeds (pure read-only probe would miss this!)
            assert!(
                fs::read_dir(&rx_root).is_ok(),
                "read_dir must still succeed under DENY (AD) to reproduce the RX-only scenario"
            );
            let detected =
                detect_user_writable_same_drive_override_at(&rx_root, &drive, Some(&fake_local));
            // Always restore ACL before asserting so cleanup never leaks a locked temp dir.
            let _ = std::process::Command::new("icacls")
                .arg(&rx_root)
                .args(["/remove:d", "*S-1-1-0"])
                .status();
            let _ = remove_path_cleanly(&base);

            assert_eq!(
                detected,
                Some(PathBuf::from(format!(
                    r"{drive}\Users\Alice\AppData\Local\DiskPulse\.DiskPulseQuarantine"
                ))),
                "RX-only directory lacking FILE_ADD_SUBDIRECTORY MUST trigger user-local fallback"
            );
        } else {
            let _ = remove_path_cleanly(&base);
        }
    }
}
