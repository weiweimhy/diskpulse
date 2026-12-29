use std::fmt;

use core_actions::QuarantineModePolicy;
use core_mft::TreeStats;
use core_protocol::{
    normalize_path_for_hash, normalize_volume, BackendKind, DataDirResolution, DiffKind,
    HelperStatus, IpcError, IpcErrorCode, SnapshotMeta, VolumeDriveInfo, VolumeSummary,
};
use core_rules::{
    AttributionConfidence, AuthenticodeInfo, DirectoryProfile, ExtensionShare, MatchOrigin,
    RiskLevel, RuleCategory, SoftwareAttribution, SoftwareInstallKind,
};
use core_snapshot::{
    AutoBaselinePolicy, CollisionResolution, HashCollisionKind, HashCollisionWarning,
    SaveSnapshotReport, SnapshotError,
};
pub use core_snapshot::{
    DEFAULT_AUTO_SNAPSHOT_INTERVAL_HOURS, DEFAULT_AUTO_SNAPSHOT_MAX_UNPINNED,
    MAX_AUTO_SNAPSHOT_INTERVAL_HOURS, MAX_AUTO_SNAPSHOT_MAX_UNPINNED,
    MIN_AUTO_SNAPSHOT_INTERVAL_HOURS, MIN_AUTO_SNAPSHOT_MAX_UNPINNED,
};
use serde::{Deserialize, Deserializer, Serialize};

/// Maximum number of ignored (whitelisted) paths persisted in `<data_dir>/config.json` (Spec 05 §3.1).
pub const MAX_IGNORED_PATHS: usize = 500;

/// Execution mode for single-target and Batch 🟢 Safe Clean.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchCleanMode {
    /// Directly and permanently deletes verified 🟢 Safe rebuildable caches without copying to
    /// quarantine (immediate source volume reclamation, protected by PathGuard + Restart Manager +
    /// immutable audit log).
    #[default]
    DirectDelete,
    /// Moves verified 🟢 Safe items into the dual-mode honest quarantine (7-day recovery window).
    Quarantine,
}

/// UI color theme persisted to `<data_dir>/config.json`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    #[default]
    Dark,
    Light,
}

/// Minimum logical window width enforced when restoring saved window bounds (Spec 06 §5.4).
pub const MIN_WINDOW_WIDTH: u32 = 1024;
/// Minimum logical window height enforced when restoring saved window bounds (Spec 06 §5.4).
pub const MIN_WINDOW_HEIGHT: u32 = 700;
/// Defensive upper clamp for persisted logical window dimensions to guard against malformed config.
pub const MAX_WINDOW_DIMENSION: u32 = 16_384;

/// Default scan mode preferred by the user when initiating a volume scan (Spec 06 §5.4).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultScanMode {
    #[default]
    MftPreferred,
    WalkFallback,
}

/// Persisted logical window dimensions and position restored across sessions (Spec 06 §5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowBoundsConfig {
    pub width: u32,
    pub height: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<i32>,
    #[serde(default)]
    pub maximized: bool,
}

impl WindowBoundsConfig {
    /// Clamps persisted window dimensions into safe minimum/maximum logical bounds.
    pub fn sanitized(&self) -> Self {
        Self {
            width: self.width.clamp(MIN_WINDOW_WIDTH, MAX_WINDOW_DIMENSION),
            height: self.height.clamp(MIN_WINDOW_HEIGHT, MAX_WINDOW_DIMENSION),
            x: self.x,
            y: self.y,
            maximized: self.maximized,
        }
    }
}

const fn default_true_pref() -> bool {
    true
}

/// Default polling interval (seconds) for V1.5 USN telemetry & surge alerts (Spec 07 §6.2).
pub const DEFAULT_SENTINEL_POLL_INTERVAL_SECS: u32 = 15;
pub const MIN_SENTINEL_POLL_INTERVAL_SECS: u32 = 5;
pub const MAX_SENTINEL_POLL_INTERVAL_SECS: u32 = 300;
/// Default 10-minute surge threshold in MiB (2048 MiB = 2 GiB).
pub const DEFAULT_SURGE_10M_THRESHOLD_MB: u64 = 2_048;
pub const MIN_SURGE_10M_THRESHOLD_MB: u64 = 256;
pub const MAX_SURGE_10M_THRESHOLD_MB: u64 = 102_400;
/// Default 1-hour surge threshold in MiB (5120 MiB = 5 GiB).
pub const DEFAULT_SURGE_1H_THRESHOLD_MB: u64 = 5_120;
pub const MIN_SURGE_1H_THRESHOLD_MB: u64 = 512;
pub const MAX_SURGE_1H_THRESHOLD_MB: u64 = 512_000;

const fn default_sentinel_poll_interval_secs() -> u32 {
    DEFAULT_SENTINEL_POLL_INTERVAL_SECS
}

const fn default_surge_10m_threshold_mb() -> u64 {
    DEFAULT_SURGE_10M_THRESHOLD_MB
}

const fn default_surge_1h_threshold_mb() -> u64 {
    DEFAULT_SURGE_1H_THRESHOLD_MB
}

/// User cleanup, migration, automatic baseline snapshot, desktop general, and V1.5 sentinel
/// preferences persisted in `<data_dir>/config.json` (Spec 05 §3.1, Spec 06 §5.4, Spec 07 §6.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UserPreferencesConfig {
    /// `None` = smart default (multi-drive with available cross-drive fixed volume -> `Quarantine`
    /// 7-day reversible; single-drive / no cross-drive fixed volume -> `DirectDelete`).
    /// `Some(mode)` = explicit user preference remembered across sessions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_clean_mode: Option<BatchCleanMode>,
    pub default_quarantine_policy: QuarantineModePolicy,
    /// Optional preferred migration target drive (e.g. `"D:"`). `None` selects the largest free
    /// non-source fixed NTFS volume automatically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_migrate_drive: Option<String>,
    pub auto_snapshot_enabled: bool,
    pub auto_snapshot_interval_hours: u32,
    pub auto_snapshot_max_unpinned_per_volume: usize,
    /// Preferred default scan mode (`mft_preferred` or `walk_fallback`, Spec 06 §5.4).
    pub default_scan_mode: DefaultScanMode,
    /// Whether to auto-scan the default volume upon startup (default `false` to avoid unexpected UAC).
    pub auto_scan_on_startup: bool,
    /// Whether long-running operations emit native Windows desktop notifications (default `true`).
    pub desktop_notifications_enabled: bool,
    /// When notifications are enabled, suppress them while the main window is focused (default `true`).
    pub notify_only_when_background: bool,
    /// Whether to persist and safely restore window dimensions/position across restarts (default `true`).
    pub remember_window_bounds: bool,
    /// Last saved logical window bounds (only restored/written when `remember_window_bounds == true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_bounds: Option<WindowBoundsConfig>,
    /// V1.5: USN telemetry polling interval in seconds (`5..=300`, default `15`, Spec 07 §6.2).
    pub sentinel_poll_interval_secs: u32,
    /// V1.5: Opt-in minimize-to-tray when closing main window while service is running (default `false`).
    pub minimize_to_tray_on_close: bool,
    /// V1.5: Whether USN surge alerts trigger native Windows desktop toast (default `true`).
    pub surge_alert_toast_enabled: bool,
    /// V1.5: 10-minute rolling net growth surge threshold in MiB (`256..=102400`, default `2048`).
    pub surge_10m_threshold_mb: u64,
    /// V1.5: 1-hour rolling net growth surge threshold in MiB (`512..=512000`, default `5120`).
    pub surge_1h_threshold_mb: u64,
    /// V2.0: Automatically check GitHub Releases for updates in the background (default `true`).
    #[serde(default = "default_true_pref")]
    pub update_auto_check_enabled: bool,
    /// V2.0: Include GitHub pre-releases (rc/beta) when checking for updates (default `false`).
    #[serde(default)]
    pub update_include_prerelease: bool,
    /// V2.0: Optional SemVer version string explicitly skipped by the user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_skipped_version: Option<String>,
}

impl Default for UserPreferencesConfig {
    fn default() -> Self {
        Self {
            default_clean_mode: None,
            default_quarantine_policy: QuarantineModePolicy::Auto,
            default_migrate_drive: None,
            auto_snapshot_enabled: true,
            auto_snapshot_interval_hours: DEFAULT_AUTO_SNAPSHOT_INTERVAL_HOURS,
            auto_snapshot_max_unpinned_per_volume: DEFAULT_AUTO_SNAPSHOT_MAX_UNPINNED,
            default_scan_mode: DefaultScanMode::MftPreferred,
            auto_scan_on_startup: false,
            desktop_notifications_enabled: true,
            notify_only_when_background: true,
            remember_window_bounds: true,
            window_bounds: None,
            sentinel_poll_interval_secs: DEFAULT_SENTINEL_POLL_INTERVAL_SECS,
            minimize_to_tray_on_close: false,
            surge_alert_toast_enabled: true,
            surge_10m_threshold_mb: DEFAULT_SURGE_10M_THRESHOLD_MB,
            surge_1h_threshold_mb: DEFAULT_SURGE_1H_THRESHOLD_MB,
            update_auto_check_enabled: true,
            update_include_prerelease: false,
            update_skipped_version: None,
        }
    }
}

impl UserPreferencesConfig {
    /// Clamps numeric preferences into safe bounds and normalizes any configured drive letter.
    pub fn sanitized(&self) -> Self {
        let default_migrate_drive = self
            .default_migrate_drive
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|s| normalize_volume(s).ok());
        let update_skipped_version = self
            .update_skipped_version
            .as_deref()
            .and_then(crate::updater::normalize_semver_string);
        Self {
            default_clean_mode: self.default_clean_mode,
            default_quarantine_policy: self.default_quarantine_policy,
            default_migrate_drive,
            auto_snapshot_enabled: self.auto_snapshot_enabled,
            auto_snapshot_interval_hours: self.auto_snapshot_interval_hours.clamp(
                MIN_AUTO_SNAPSHOT_INTERVAL_HOURS,
                MAX_AUTO_SNAPSHOT_INTERVAL_HOURS,
            ),
            auto_snapshot_max_unpinned_per_volume: self
                .auto_snapshot_max_unpinned_per_volume
                .clamp(
                    MIN_AUTO_SNAPSHOT_MAX_UNPINNED,
                    MAX_AUTO_SNAPSHOT_MAX_UNPINNED,
                ),
            default_scan_mode: self.default_scan_mode,
            auto_scan_on_startup: self.auto_scan_on_startup,
            desktop_notifications_enabled: self.desktop_notifications_enabled,
            notify_only_when_background: self.notify_only_when_background,
            remember_window_bounds: self.remember_window_bounds,
            window_bounds: self.window_bounds.map(|b| b.sanitized()),
            sentinel_poll_interval_secs: self.sentinel_poll_interval_secs.clamp(
                MIN_SENTINEL_POLL_INTERVAL_SECS,
                MAX_SENTINEL_POLL_INTERVAL_SECS,
            ),
            minimize_to_tray_on_close: self.minimize_to_tray_on_close,
            surge_alert_toast_enabled: self.surge_alert_toast_enabled,
            surge_10m_threshold_mb: self
                .surge_10m_threshold_mb
                .clamp(MIN_SURGE_10M_THRESHOLD_MB, MAX_SURGE_10M_THRESHOLD_MB),
            surge_1h_threshold_mb: self
                .surge_1h_threshold_mb
                .clamp(MIN_SURGE_1H_THRESHOLD_MB, MAX_SURGE_1H_THRESHOLD_MB),
            update_auto_check_enabled: self.update_auto_check_enabled,
            update_include_prerelease: self.update_include_prerelease,
            update_skipped_version,
        }
    }

    /// Converts persisted snapshot preferences into a clamped [`AutoBaselinePolicy`].
    pub fn to_auto_baseline_policy(&self) -> AutoBaselinePolicy {
        let s = self.sanitized();
        AutoBaselinePolicy {
            enabled: s.auto_snapshot_enabled,
            interval_hours: s.auto_snapshot_interval_hours,
            max_unpinned_per_volume: s.auto_snapshot_max_unpinned_per_volume,
        }
    }

    /// Resolves this config into a frontend [`UserPreferencesDto`] relative to `volume` and
    /// available local `volumes`.
    pub fn to_dto(&self, volume: &str, volumes: &[VolumeDriveInfo]) -> UserPreferencesDto {
        let s = self.sanitized();
        let (effective_default_clean_mode, has_cross_drive_quarantine_target) =
            resolve_effective_default_clean_mode(s.default_clean_mode, volume, volumes);
        UserPreferencesDto {
            default_clean_mode: s.default_clean_mode,
            effective_default_clean_mode,
            has_cross_drive_quarantine_target,
            default_quarantine_policy: s.default_quarantine_policy,
            default_migrate_drive: s.default_migrate_drive,
            auto_snapshot_enabled: s.auto_snapshot_enabled,
            auto_snapshot_interval_hours: s.auto_snapshot_interval_hours,
            auto_snapshot_max_unpinned_per_volume: s.auto_snapshot_max_unpinned_per_volume,
            default_scan_mode: s.default_scan_mode,
            auto_scan_on_startup: s.auto_scan_on_startup,
            desktop_notifications_enabled: s.desktop_notifications_enabled,
            notify_only_when_background: s.notify_only_when_background,
            remember_window_bounds: s.remember_window_bounds,
            window_bounds: s.window_bounds,
            sentinel_poll_interval_secs: s.sentinel_poll_interval_secs,
            minimize_to_tray_on_close: s.minimize_to_tray_on_close,
            surge_alert_toast_enabled: s.surge_alert_toast_enabled,
            surge_10m_threshold_mb: s.surge_10m_threshold_mb,
            surge_1h_threshold_mb: s.surge_1h_threshold_mb,
            update_auto_check_enabled: s.update_auto_check_enabled,
            update_include_prerelease: s.update_include_prerelease,
            update_skipped_version: s.update_skipped_version,
        }
    }
}

/// Returns `true` if there is at least one other local fixed volume (`drive_type == "fixed"`,
/// `volume != target`, `free_bytes > 0`) available as a cross-drive quarantine target (Spec 05 §3.2).
pub fn has_cross_drive_quarantine_target(volume: &str, volumes: &[VolumeDriveInfo]) -> bool {
    let canonical = normalize_volume(volume).unwrap_or_else(|_| volume.trim().to_ascii_uppercase());
    volumes.iter().any(|v| {
        v.drive_type.eq_ignore_ascii_case("fixed")
            && !v.volume.eq_ignore_ascii_case(&canonical)
            && v.free_bytes > 0
    })
}

/// Resolves the effective default clean mode for `volume` (Spec 05 §3.2):
/// - Explicit user preference (`Some(mode)`) always wins.
/// - Smart default (`None`): selects `Quarantine` when a cross-drive fixed volume is available
///   (immediately freeing the source drive while keeping 7-day reversibility), and `DirectDelete`
///   on single-drive systems where same-drive quarantine does not free source space.
pub fn resolve_effective_default_clean_mode(
    explicit_mode: Option<BatchCleanMode>,
    volume: &str,
    volumes: &[VolumeDriveInfo],
) -> (BatchCleanMode, bool) {
    let has_cross_drive = has_cross_drive_quarantine_target(volume, volumes);
    let effective = match explicit_mode {
        Some(mode) => mode,
        None if has_cross_drive => BatchCleanMode::Quarantine,
        None => BatchCleanMode::DirectDelete,
    };
    (effective, has_cross_drive)
}

/// Maximum length of an optional user note on an [`IgnoredPathEntry`].
pub const MAX_IGNORED_PATH_NOTE_CHARS: usize = 200;

/// Single ignored (whitelisted) path entry persisted in `<data_dir>/config.json` (Spec 05 §3.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IgnoredPathEntry {
    /// Canonical key produced by `core_protocol::normalize_path_for_hash` (lowercase, `\`, no trailing `\`).
    pub normalized_path: String,
    pub display_path: String,
    pub volume: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub created_at_ms: i64,
}

/// Validates and canonicalizes a user-supplied Windows absolute path for the ignore/whitelist
/// list (Spec 05 §3.3).
///
/// Rejects:
/// - blank strings
/// - UNC / network share paths (`\\server\share`)
/// - relative paths or paths without a Windows drive letter (`[A-Za-z]:\...`)
/// - path traversal segments (`..`) or illegal Windows filename characters
/// - pure drive roots (`C:`, `C:\`, `C:/`), preventing accidental suppression of an entire volume
///
/// Returns `(normalized_path, display_path, volume)`.
pub fn validate_and_normalize_ignored_path(
    raw_path: &str,
) -> Result<(String, String, String), CommandError> {
    let trimmed = raw_path.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return Err(CommandError::new(
            "invalid_request",
            "忽略路径不能为空，请提供完整的本地文件夹或文件路径",
        ));
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return Err(CommandError::new(
            "invalid_request",
            "不支持忽略网络共享路径（UNC），请选择本地磁盘路径",
        ));
    }

    let unified = trimmed.replace('/', "\\");
    let bytes = unified.as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return Err(CommandError::new(
            "invalid_request",
            "不支持相对路径，请提供带盘符的完整本地路径（如 C:\\Folder\\...）",
        ));
    }
    if bytes.len() == 2 {
        return Err(CommandError::new(
            "invalid_request",
            "不支持忽略整个磁盘根目录，请选择具体的子目录或文件",
        ));
    }
    if bytes[2] != b'\\' {
        return Err(CommandError::new(
            "invalid_request",
            "不支持驱动器相对路径，请提供完整本地路径（如 C:\\Folder）",
        ));
    }

    let drive_upper = (bytes[0] as char).to_ascii_uppercase();
    let rest = &unified[3..];

    let mut segments: Vec<&str> = Vec::new();
    for seg in rest.split('\\') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(CommandError::new(
                "invalid_request",
                "忽略路径不允许包含相对导航段 '.' 或 '..'",
            ));
        }
        if seg
            .chars()
            .any(|c| c.is_control() || matches!(c, '<' | '>' | '"' | '|' | '?' | '*' | ':'))
        {
            return Err(CommandError::new(
                "invalid_request",
                format!("忽略路径包含非法字符：{seg}"),
            ));
        }
        segments.push(seg);
    }

    if segments.is_empty() {
        return Err(CommandError::new(
            "invalid_request",
            "不支持忽略整个磁盘根目录，请选择具体的子目录或文件",
        ));
    }

    let volume = format!("{drive_upper}:");
    let display_path = format!("{volume}\\{}", segments.join("\\"));
    let normalized_path = normalize_path_for_hash(&display_path);
    Ok((normalized_path, display_path, volume))
}

/// Sanitizes an optional ignore note by trimming whitespace and truncating to
/// [`MAX_IGNORED_PATH_NOTE_CHARS`] characters.
pub fn sanitize_ignored_note(note: Option<&str>) -> Option<String> {
    let trimmed = note?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let truncated: String = trimmed.chars().take(MAX_IGNORED_PATH_NOTE_CHARS).collect();
    Some(truncated)
}

/// Returns `true` when `full_path` matches any entry in `ignored_paths` directly or resides inside
/// an ignored ancestor directory (Spec 05 §3.3).
pub fn is_path_ignored(full_path: &str, ignored_paths: &[IgnoredPathEntry]) -> bool {
    if ignored_paths.is_empty() {
        return false;
    }
    let norm = normalize_path_for_hash(full_path);
    if norm.is_empty() {
        return false;
    }
    ignored_paths.iter().any(|entry| {
        let ig = entry.normalized_path.as_str();
        if ig.is_empty() {
            return false;
        }
        norm == ig
            || (norm.len() > ig.len() && norm.starts_with(ig) && norm.as_bytes()[ig.len()] == b'\\')
    })
}

/// Returns sorted, deduplicated display paths of any entries in `ignored_paths` strictly residing
/// beneath `full_path` (with `\` boundary check so `Cache` never matches sibling `Cache-old`;
/// Spec 08 §3.4).
pub fn find_ignored_descendants(
    full_path: &str,
    ignored_paths: &[IgnoredPathEntry],
) -> Vec<String> {
    if ignored_paths.is_empty() {
        return Vec::new();
    }
    let norm = normalize_path_for_hash(full_path);
    if norm.is_empty() {
        return Vec::new();
    }
    let mut matches: Vec<String> = ignored_paths
        .iter()
        .filter(|entry| {
            let ig = entry.normalized_path.as_str();
            ig.len() > norm.len()
                && ig.starts_with(norm.as_str())
                && ig.as_bytes()[norm.len()] == b'\\'
        })
        .map(|entry| entry.display_path.clone())
        .collect();
    matches.sort();
    matches.dedup();
    matches
}

/// Resolved user preferences DTO returned by `get_app_bootstrap`, `get_user_preferences`, and
/// `update_user_preferences` (Spec 05 §3.2, Spec 06 §5.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserPreferencesDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_clean_mode: Option<BatchCleanMode>,
    pub effective_default_clean_mode: BatchCleanMode,
    pub has_cross_drive_quarantine_target: bool,
    pub default_quarantine_policy: QuarantineModePolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_migrate_drive: Option<String>,
    pub auto_snapshot_enabled: bool,
    pub auto_snapshot_interval_hours: u32,
    pub auto_snapshot_max_unpinned_per_volume: usize,
    #[serde(default)]
    pub default_scan_mode: DefaultScanMode,
    #[serde(default)]
    pub auto_scan_on_startup: bool,
    #[serde(default = "default_true_pref")]
    pub desktop_notifications_enabled: bool,
    #[serde(default = "default_true_pref")]
    pub notify_only_when_background: bool,
    #[serde(default = "default_true_pref")]
    pub remember_window_bounds: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_bounds: Option<WindowBoundsConfig>,
    #[serde(default = "default_sentinel_poll_interval_secs")]
    pub sentinel_poll_interval_secs: u32,
    #[serde(default)]
    pub minimize_to_tray_on_close: bool,
    #[serde(default = "default_true_pref")]
    pub surge_alert_toast_enabled: bool,
    #[serde(default = "default_surge_10m_threshold_mb")]
    pub surge_10m_threshold_mb: u64,
    #[serde(default = "default_surge_1h_threshold_mb")]
    pub surge_1h_threshold_mb: u64,
    #[serde(default = "default_true_pref")]
    pub update_auto_check_enabled: bool,
    #[serde(default)]
    pub update_include_prerelease: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_skipped_version: Option<String>,
}

fn deserialize_optional_nullable<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}

/// Partial update payload accepted by `update_user_preferences` (Spec 05 §3.2 / §10.1, Spec 06 §5.4).
///
/// For nullable fields (`default_clean_mode`, `default_migrate_drive`, `window_bounds`):
/// - Omitting the field keeps the existing value unchanged (`None`).
/// - Passing explicit JSON `null` resets the field back to `None` / smart default (`Some(None)`).
/// - Passing a concrete value updates it (`Some(Some(v))`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateUserPreferencesRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_nullable"
    )]
    pub default_clean_mode: Option<Option<BatchCleanMode>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_quarantine_policy: Option<QuarantineModePolicy>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_nullable"
    )]
    pub default_migrate_drive: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_snapshot_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_snapshot_interval_hours: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_snapshot_max_unpinned_per_volume: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_scan_mode: Option<DefaultScanMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_scan_on_startup: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desktop_notifications_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify_only_when_background: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remember_window_bounds: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_nullable"
    )]
    pub window_bounds: Option<Option<WindowBoundsConfig>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sentinel_poll_interval_secs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimize_to_tray_on_close: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surge_alert_toast_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surge_10m_threshold_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surge_1h_threshold_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_auto_check_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_include_prerelease: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_nullable"
    )]
    pub update_skipped_version: Option<Option<String>>,
}

/// User-facing desktop configuration persisted at `<data_dir>/config.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub theme: ThemeMode,
    pub preferences: UserPreferencesConfig,
    pub ignored_paths: Vec<IgnoredPathEntry>,
}

/// Unified 5-state semantic risk enum aligned with `DESIGN.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskStateDto {
    Safe,
    Command,
    Migrate,
    Forbidden,
    Unknown,
}

impl From<RiskLevel> for RiskStateDto {
    fn from(value: RiskLevel) -> Self {
        match value {
            RiskLevel::Safe => Self::Safe,
            RiskLevel::Command => Self::Command,
            RiskLevel::Migrate => Self::Migrate,
            RiskLevel::Forbidden => Self::Forbidden,
        }
    }
}

/// Structured command error returned by Tauri v2 desktop commands.
///
/// Serializes as `{ code, message, detail? }` so the frontend can react deterministically to
/// machine-readable codes (such as `elevation_cancelled` or `snapshot_pinned`) without brittle
/// string parsing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandError {
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl CommandError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            detail: None,
        }
    }

    pub fn with_detail(
        code: impl Into<String>,
        message: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            detail: Some(detail.into()),
        }
    }

    pub fn from_ipc(err: IpcError) -> Self {
        Self {
            code: ipc_error_code_str(err.code).to_string(),
            message: err.message,
            detail: err.detail,
        }
    }

    pub fn from_snapshot(err: SnapshotError) -> Self {
        let code = match &err {
            SnapshotError::SnapshotNotFound { .. } => "snapshot_not_found",
            SnapshotError::SnapshotAlreadyExists { .. } => "snapshot_already_exists",
            SnapshotError::SnapshotPinned { .. } => "snapshot_pinned",
            SnapshotError::VolumeMismatch { .. } => "invalid_request",
            SnapshotError::InvalidAccounting { .. } => "invalid_request",
            _ => "internal_error",
        };
        Self::new(code, err.to_string())
    }
}

impl fmt::Display for CommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.detail {
            Some(detail) if !detail.is_empty() => {
                write!(f, "[{}] {}: {}", self.code, self.message, detail)
            }
            _ => write!(f, "[{}] {}", self.code, self.message),
        }
    }
}

impl std::error::Error for CommandError {}

pub const fn ipc_error_code_str(code: IpcErrorCode) -> &'static str {
    match code {
        IpcErrorCode::ElevationCancelled => "elevation_cancelled",
        IpcErrorCode::HelperNotFound => "helper_not_found",
        IpcErrorCode::HelperStartTimeout => "helper_start_timeout",
        IpcErrorCode::AuthRejected => "auth_rejected",
        IpcErrorCode::ProtocolVersionMismatch => "protocol_version_mismatch",
        IpcErrorCode::InvalidRequest => "invalid_request",
        IpcErrorCode::ScanFailed => "scan_failed",
        IpcErrorCode::PipeBroken => "pipe_broken",
        IpcErrorCode::UnsupportedCommand => "unsupported_command",
        IpcErrorCode::OperationCancelled => "operation_cancelled",
        IpcErrorCode::InternalError => "internal_error",
    }
}

/// Tauri streaming progress event name shared across scan, migration, quarantine, direct delete,
/// and VHDX compaction operations (Spec 05 §5.2).
pub const OPERATION_PROGRESS_EVENT: &str = "operation-progress";

/// Minimum emission interval (ms) when consecutive events share the same `(task_id, phase)` and
/// `cancellable` state (Spec 05 §5.2).
pub const OPERATION_PROGRESS_MIN_INTERVAL_MS: u64 = 80;

/// Unified streaming progress event payload emitted over [`OPERATION_PROGRESS_EVENT`]
/// (Spec 05 §5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationProgressEventDto {
    pub task_id: String,
    /// `"scan_volume"` | `"junction_migrate"` | `"quarantine_move"` | `"direct_delete"` | `"compact_vhdx"` | `"command_exec"`
    pub operation_kind: String,
    pub target_label: String,
    pub phase: String,
    pub phase_label: String,
    pub files_done: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files_total: Option<u64>,
    pub bytes_done: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_total: Option<u64>,
    /// `0..=100`; `None` for phases without an exact total (e.g. `$MFT` / `diskpart`), where the UI
    /// renders an indeterminate pulse bar.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percent: Option<u8>,
    /// When `false`, UI must disable the Cancel button and indicate an atomic non-interruptible step.
    pub cancellable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_item: Option<String>,
    pub elapsed_ms: u64,
}

/// Per-task throttler enforcing Spec 05 §5.2:
/// - Same `(task_id, phase)` with unchanged `cancellable` emits at most once per `>= 80ms`;
/// - Phase changes, `cancellable` transitions (especially entering non-cancellable atomic steps),
///   and terminal phases (`done` | `cancelled` | `failed`) always emit immediately without dropping.
#[derive(Debug)]
pub struct ProgressThrottler {
    started_at: std::time::Instant,
    min_interval: std::time::Duration,
    last_emitted: Option<(std::time::Instant, String, bool)>,
}

impl Default for ProgressThrottler {
    fn default() -> Self {
        Self::new()
    }
}

impl ProgressThrottler {
    pub fn new() -> Self {
        Self::with_interval(std::time::Duration::from_millis(
            OPERATION_PROGRESS_MIN_INTERVAL_MS,
        ))
    }

    pub fn with_interval(min_interval: std::time::Duration) -> Self {
        Self {
            started_at: std::time::Instant::now(),
            min_interval,
            last_emitted: None,
        }
    }

    /// Milliseconds elapsed since this task's throttler was created.
    pub fn elapsed_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }

    /// Returns `true` if `event` should be emitted now, updating internal throttle state.
    pub fn should_emit_at(
        &mut self,
        event: &OperationProgressEventDto,
        now: std::time::Instant,
    ) -> bool {
        let is_terminal = matches!(event.phase.as_str(), "done" | "cancelled" | "failed");
        let must_emit = match &self.last_emitted {
            None => true,
            Some((last_at, last_phase, last_cancellable)) => {
                is_terminal
                    || *last_phase != event.phase
                    || *last_cancellable != event.cancellable
                    || now.duration_since(*last_at) >= self.min_interval
            }
        };
        if must_emit {
            self.last_emitted = Some((now, event.phase.clone(), event.cancellable));
        }
        must_emit
    }

    /// Convenience helper calling `emit` when [`Self::should_emit_at`] allows emission.
    pub fn emit_if_allowed<F>(&mut self, event: OperationProgressEventDto, emit: &mut F)
    where
        F: FnMut(OperationProgressEventDto),
    {
        if self.should_emit_at(&event, std::time::Instant::now()) {
            emit(event);
        }
    }
}

/// Runtime status of the optional V1.5 Windows Sentinel Service (`DiskPulseService`, Spec 07 §6.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentinelServiceStatusDto {
    pub service_name: String,
    pub installed: bool,
    pub running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_account: Option<String>,
    pub state_label: String,
    pub service_exe_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_exe_path: Option<String>,
    pub backend_kind: BackendKind,
    pub pipe_connected: bool,
    #[serde(default)]
    pub watched_volumes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_memory_working_set_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_uptime_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Startup bootstrap payload returned by `get_app_bootstrap` (Spec 03 §5.2, extended by Spec 07 §6.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppBootstrapDto {
    pub app_version: String,
    pub data_dir: DataDirResolution,
    pub db_path: String,
    pub config_path: String,
    pub user_rules_dir: String,
    pub is_ui_elevated: bool,
    pub user_profile: String,
    pub builtin_rule_count: usize,
    pub user_rule_count: usize,
    pub volumes: Vec<VolumeDriveInfo>,
    pub helper_status: HelperStatus,
    pub default_volume: String,
    pub theme: ThemeMode,
    pub preferences: UserPreferencesDto,
    #[serde(default)]
    pub ignored_path_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sentinel_status: Option<SentinelServiceStatusDto>,
}

/// Path-hash collision warning with `path_hash` strictly encoded as 16-char lowercase hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashCollisionWarningDto {
    pub path_hash: String,
    pub kind: HashCollisionKind,
    pub existing_path: String,
    pub colliding_path: String,
    pub existing_is_dir: bool,
    pub colliding_is_dir: bool,
    pub resolution: CollisionResolution,
}

impl From<HashCollisionWarning> for HashCollisionWarningDto {
    fn from(value: HashCollisionWarning) -> Self {
        Self {
            path_hash: encode_path_hash(value.path_hash),
            kind: value.kind,
            existing_path: value.existing_path,
            colliding_path: value.colliding_path,
            existing_is_dir: value.existing_is_dir,
            colliding_is_dir: value.colliding_is_dir,
            resolution: value.resolution,
        }
    }
}

/// Snapshot persistence report returned by `create_snapshot` and `scan_volume` (Spec 03 §5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveSnapshotReportDto {
    pub meta: SnapshotMeta,
    pub stored_node_count: usize,
    pub stored_dir_count: usize,
    pub stored_file_count: usize,
    pub pruned_file_count: usize,
    pub collisions: Vec<HashCollisionWarningDto>,
    pub duration_ms: u64,
}

impl From<SaveSnapshotReport> for SaveSnapshotReportDto {
    fn from(value: SaveSnapshotReport) -> Self {
        Self {
            meta: value.meta,
            stored_node_count: value.stored_node_count,
            stored_dir_count: value.stored_dir_count,
            stored_file_count: value.stored_file_count,
            pruned_file_count: value.pruned_file_count,
            collisions: value
                .collisions
                .into_iter()
                .map(HashCollisionWarningDto::from)
                .collect(),
            duration_ms: value.duration_ms,
        }
    }
}

/// Summary counts of Layer 1 rule / fingerprint / orphan matches for a scanned volume.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassificationCountsDto {
    pub safe: usize,
    pub command: usize,
    pub migrate: usize,
    pub forbidden: usize,
    pub yaml_match_count: usize,
    pub fingerprint_match_count: usize,
    pub orphan_match_count: usize,
}

/// Result returned by `scan_volume` (Spec 03 §5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSessionDto {
    pub summary: VolumeSummary,
    pub tree_stats: TreeStats,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_snapshot: Option<SaveSnapshotReportDto>,
    #[serde(default)]
    pub pruned_auto_snapshot_count: usize,
    pub classification_counts: ClassificationCountsDto,
    pub helper_status: HelperStatus,
}

/// Single chronological point on the 7-day / historical usage trend chart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrendPointDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<String>,
    pub label: String,
    pub timestamp_ms: i64,
    pub total_used: u64,
    pub file_allocated: u64,
    pub ghost_bytes: u64,
    pub is_live: bool,
}

/// Volume-level delta compared against the selected baseline snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomeDeltaDto {
    pub base_snapshot_id: String,
    pub base_label: String,
    pub base_created_at: i64,
    pub delta_total_used: i64,
    pub delta_file_allocated: i64,
    pub delta_ghost_bytes: i64,
}

/// Top growing node surfaced on the Home Radar view (compared against `active_base_snapshot_id`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomeGrowthItemDto {
    pub path_hash: String,
    pub name: String,
    pub full_path: String,
    pub is_dir: bool,
    pub allocated_bytes: u64,
    pub delta_bytes: i64,
    pub risk_state: RiskStateDto,
    pub identity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explain_summary: Option<String>,
}

/// High-confidence actionable candidate surfaced on the Home Radar view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomeQuickWinDto {
    pub path_hash: String,
    pub name: String,
    pub full_path: String,
    pub allocated_bytes: u64,
    pub risk_state: RiskStateDto,
    pub category: RuleCategory,
    pub explain_summary: String,
    pub explain_impact: String,
    pub action_labels: Vec<String>,
    pub origin_kind: String,
}

/// Read-only top-level directory/entry surfaced during cold-start snapshot preview (Spec 05 §4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotPreviewDirDto {
    pub path_hash: String,
    pub name: String,
    pub full_path: String,
    pub allocated_bytes: u64,
    pub file_count: u64,
    pub is_dir: bool,
}

/// Normal-privilege per-volume Recycle Bin usage summary from Win32 `SHQueryRecycleBinW` (Spec 06 §6.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecycleBinSummaryDto {
    pub volume: String,
    pub size_bytes: u64,
    pub item_count: u64,
}

/// Aggregated recommendation hint for stale installers/archives under `%USERPROFILE%\Downloads`
/// (Spec 06 §6.3; read-only pointer to Large Files review, never enrolled into auto batch clean).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaleDownloadsHintDto {
    pub downloads_path: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub min_age_days: u32,
}

/// Aggregated payload returned by `get_home_overview` (Spec 03 §5.2, extended by Spec 05 §4.2 & Spec 06 §6.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomeOverviewDto {
    pub volume: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive_info: Option<VolumeDriveInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<VolumeSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_stats: Option<TreeStats>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    pub snapshots: Vec<SnapshotMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_base_snapshot_id: Option<String>,
    pub trend_points: Vec<TrendPointDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_vs_base: Option<HomeDeltaDto>,
    pub top_growth: Vec<HomeGrowthItemDto>,
    pub quick_wins: Vec<HomeQuickWinDto>,
    pub unknown_heavyweights_count: usize,
    pub unknown_heavyweights_bytes: u64,
    pub reclaimable_estimate_bytes: u64,
    #[serde(default)]
    pub is_snapshot_preview: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_snapshot: Option<SnapshotMeta>,
    #[serde(default)]
    pub preview_top_dirs: Vec<SnapshotPreviewDirDto>,
    #[serde(default)]
    pub ignored_count_on_volume: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recycle_bin: Option<RecycleBinSummaryDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_downloads_hint: Option<StaleDownloadsHintDto>,
}

/// Returns a concise origin tag string for a Layer 1 [`MatchOrigin`].
pub const fn match_origin_kind(origin: &MatchOrigin) -> &'static str {
    match origin {
        MatchOrigin::YamlRule { .. } => "yaml_rule",
        MatchOrigin::StructuralFingerprint { .. } => "structural_fingerprint",
        MatchOrigin::OrphanLeftover { .. } => "orphan_leftover",
    }
}

/// Active visualization mode for the Explorer page (Spec 03 §5.2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplorerMode {
    #[default]
    Stock,
    Diff,
}

/// Filter chip selection for the Explorer page (all / 5-state risks / positive growth only).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplorerRiskFilter {
    #[default]
    All,
    Safe,
    Command,
    Migrate,
    Forbidden,
    Unknown,
    Changed,
}

/// Single ancestor breadcrumb item with `path_hash` strictly encoded as 16-char lowercase hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreadcrumbItemDto {
    pub path_hash: String,
    pub name: String,
    pub full_path: String,
}

/// Aggregated actionable governance breakdown for descendant nodes inside a directory (e.g. `C:\Users`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubtreeGovernanceSummaryDto {
    pub safe_bytes: u64,
    pub safe_count: usize,
    pub command_bytes: u64,
    pub command_count: usize,
    pub migrate_bytes: u64,
    pub migrate_count: usize,
}

impl SubtreeGovernanceSummaryDto {
    pub fn is_empty(&self) -> bool {
        self.safe_count == 0 && self.command_count == 0 && self.migrate_count == 0
    }
}

/// Highlighted actionable or heavyweight child entry surfaced inside a structural container's
/// Inspector Drawer for quick one-click navigation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerHighlightItemDto {
    pub path_hash: String,
    pub name: String,
    pub full_path: String,
    pub relative_path: String,
    pub allocated_bytes: u64,
    pub risk_state: RiskStateDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    pub is_dir: bool,
    #[serde(default)]
    pub is_container: bool,
}

/// Positive installed-software attribution metadata exposed on explorer rows and inspector targets
/// (Spec 04 §6.3).
///
/// Hard safety invariant: this metadata only explains software ownership and must never alter
/// `risk_state` or promote an unknown directory into 🟢 `safe` cleanup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwareAttributionDto {
    pub software_id: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    pub source_kind: SoftwareInstallKind,
    pub confidence: AttributionConfidence,
    pub reason: String,
}

impl From<SoftwareAttribution> for SoftwareAttributionDto {
    fn from(value: SoftwareAttribution) -> Self {
        Self {
            software_id: value.software_id,
            display_name: value.display_name,
            publisher: value.publisher,
            source_kind: value.source_kind,
            confidence: value.confidence,
            reason: value.reason,
        }
    }
}

impl From<&SoftwareAttribution> for SoftwareAttributionDto {
    fn from(value: &SoftwareAttribution) -> Self {
        Self {
            software_id: value.software_id.clone(),
            display_name: value.display_name.clone(),
            publisher: value.publisher.clone(),
            source_kind: value.source_kind,
            confidence: value.confidence,
            reason: value.reason.clone(),
        }
    }
}

/// Unified row DTO shared by nested directory tree lazy-loading and flat search results in both
/// Stock and Snapshot Diff modes (Spec 03 §5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplorerRowDto {
    pub path_hash: String,
    pub parent_hash: String,
    pub name: String,
    pub full_path: String,
    pub is_dir: bool,
    pub has_children: bool,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_bytes: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_kind: Option<DiffKind>,
    pub risk_state: RiskStateDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<RuleCategory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explain_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explain_impact: Option<String>,
    pub action_labels: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributed_software: Option<SoftwareAttributionDto>,
    #[serde(default)]
    pub is_container: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtree_summary: Option<SubtreeGovernanceSummaryDto>,
    pub is_reparse_point: bool,
    pub is_cloud_placeholder: bool,
    pub is_meta: bool,
    #[serde(default)]
    pub is_ignored: bool,
}

/// Paginated lazy-load response returned by `get_explorer_children` (Spec 03 §5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplorerChildrenResponse {
    pub volume: String,
    pub mode: ExplorerMode,
    pub parent_path_hash: String,
    pub parent_path: String,
    pub breadcrumbs: Vec<BreadcrumbItemDto>,
    pub total_children: usize,
    pub parent_metric_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_snapshot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_snapshot_id: Option<String>,
    pub items: Vec<ExplorerRowDto>,
}

/// Single tile in the Squarified Treemap response (with tail bucket aggregation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreemapTileDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_hash: Option<String>,
    pub name: String,
    pub full_path: String,
    pub is_dir: bool,
    pub is_other_bucket: bool,
    pub other_count: usize,
    pub metric_bytes: u64,
    pub allocated_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_bytes: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_kind: Option<DiffKind>,
    pub risk_state: RiskStateDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    #[serde(default)]
    pub is_container: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtree_summary: Option<SubtreeGovernanceSummaryDto>,
}

/// Response returned by `get_treemap_tiles` (Spec 03 §5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreemapResponse {
    pub volume: String,
    pub mode: ExplorerMode,
    pub root_path_hash: String,
    pub root_path: String,
    pub breadcrumbs: Vec<BreadcrumbItemDto>,
    pub total_metric_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_snapshot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_snapshot_id: Option<String>,
    pub tiles: Vec<TreemapTileDto>,
}

/// Maximum bounded search window for `search_explorer_nodes` pagination (Spec 06 §3.2).
pub const MAX_SEARCH_WINDOW: usize = 2_000;

/// Response returned by `search_explorer_nodes` (Spec 03 §5.2, extended in Spec 06 §3.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchNodesResponse {
    pub volume: String,
    pub mode: ExplorerMode,
    pub query: String,
    pub total_matched: usize,
    #[serde(default)]
    pub offset: usize,
    #[serde(default)]
    pub limit: usize,
    #[serde(default)]
    pub has_more: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capped_at: Option<usize>,
    pub items: Vec<ExplorerRowDto>,
}

/// Multi-dimensional sorting mode for `get_large_files` (Spec 06 §3.3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LargeFileSortBy {
    #[default]
    SizeDesc,
    MtimeDesc,
    MtimeAsc,
    NameAsc,
}

/// Default minimum physical file size (`100 MiB`) for `get_large_files` (Spec 05 §7.1).
pub const DEFAULT_LARGE_FILE_MIN_BYTES: u64 = 104_857_600;
/// Default Top N limit for `get_large_files` (Spec 05 §7.1).
pub const DEFAULT_LARGE_FILES_LIMIT: usize = 100;
/// Maximum Top N limit for `get_large_files` (Spec 05 §7.1).
pub const MAX_LARGE_FILES_LIMIT: usize = 500;

/// High-frequency file extension preset groups for the "Large Files Top N" view (Spec 05 §7.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LargeFileExtensionGroup {
    #[default]
    All,
    VirtualDisk,
    AiModel,
    ArchiveInstaller,
    Media,
    LogsDump,
}

impl LargeFileExtensionGroup {
    /// Returns the canonical lowercase dot-prefixed extensions belonging to this group (`None` for
    /// [`Self::All`], which matches every extension).
    pub const fn extensions(self) -> Option<&'static [&'static str]> {
        match self {
            Self::All => None,
            Self::VirtualDisk => Some(&[".vhdx", ".vhd", ".vmdk", ".vdi", ".qcow2"]),
            Self::AiModel => Some(&[
                ".gguf",
                ".safetensors",
                ".ckpt",
                ".pt",
                ".pth",
                ".bin",
                ".onnx",
            ]),
            Self::ArchiveInstaller => Some(&[
                ".iso", ".zip", ".7z", ".rar", ".tar", ".gz", ".exe", ".msi", ".msix", ".appx",
            ]),
            Self::Media => Some(&[
                ".mp4", ".mkv", ".mov", ".avi", ".wmv", ".flv", ".psd", ".prproj", ".aep",
            ]),
            Self::LogsDump => Some(&[".dmp", ".log", ".etl", ".evtx"]),
        }
    }

    /// Returns `true` when `ext_lower` (lowercase with leading `.` or `""`) matches this group.
    pub fn matches_extension(self, ext_lower: &str) -> bool {
        match self.extensions() {
            None => true,
            Some(list) => list.contains(&ext_lower),
        }
    }
}

/// Single large file item returned by `get_large_files` (Spec 05 §7.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LargeFileItemDto {
    pub path_hash: String,
    pub name: String,
    pub full_path: String,
    pub parent_path: String,
    pub extension: String,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub modified_time_ms: i64,
    pub risk_state: RiskStateDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributed_software: Option<SoftwareAttributionDto>,
    #[serde(default)]
    pub is_ignored: bool,
    pub is_compressed_or_sparse: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compactable_hole_bytes: Option<u64>,
}

/// Response payload returned by `get_large_files` (Spec 05 §7.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LargeFilesResponse {
    pub volume: String,
    pub min_bytes: u64,
    pub total_matched_count: usize,
    pub total_matched_bytes: u64,
    pub items: Vec<LargeFileItemDto>,
}

/// Single file extension share entry inside [`DirectoryProfileDto`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionShareDto {
    pub extension: String,
    pub bytes: u64,
    pub file_count: u64,
    pub share_bps: u16,
    pub label: String,
}

impl From<ExtensionShare> for ExtensionShareDto {
    fn from(value: ExtensionShare) -> Self {
        let label = value.format_label();
        Self {
            extension: value.extension,
            bytes: value.bytes,
            file_count: value.file_count,
            share_bps: value.share_bps,
            label,
        }
    }
}

/// Layer 2 offline local structural profile DTO returned by `get_node_profile` (Spec 03 §5.2).
///
/// Mirrors `core_rules::DirectoryProfile` and strictly guarantees `file_contents_read == false`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryProfileDto {
    pub path_hash: String,
    pub path: String,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub depth2_subdirs: Vec<String>,
    pub extensions_top: Vec<ExtensionShareDto>,
    pub other_extensions_bytes: u64,
    pub latest_modified_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_modified_days_ago: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub associated_executable: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticode: Option<AuthenticodeInfo>,
    pub signer_summary: String,
    pub file_contents_read: bool,
}

impl DirectoryProfileDto {
    pub fn from_profile(path_hash: u64, profile: DirectoryProfile) -> Self {
        Self {
            path_hash: encode_path_hash(path_hash),
            path: profile.path,
            allocated_bytes: profile.allocated_bytes,
            logical_bytes: profile.logical_bytes,
            file_count: profile.file_count,
            dir_count: profile.dir_count,
            depth2_subdirs: profile.depth2_subdirs,
            extensions_top: profile
                .extensions_top
                .into_iter()
                .map(ExtensionShareDto::from)
                .collect(),
            other_extensions_bytes: profile.other_extensions_bytes,
            latest_modified_ms: profile.latest_modified_ms,
            last_modified_days_ago: profile.last_modified_days_ago,
            associated_executable: profile.associated_executable,
            authenticode: profile.authenticode,
            signer_summary: profile.signer_summary,
            file_contents_read: profile.file_contents_read,
        }
    }
}

/// Encodes a 64-bit `xxh3_64` path hash as a fixed 16-character lowercase hexadecimal string.
///
/// Required by Spec 03 §5.1 because JavaScript `number` loses integer precision above `2^53 - 1`.
#[inline]
pub fn encode_path_hash(hash: u64) -> String {
    format!("{hash:016x}")
}

/// Decodes a fixed 16-character lowercase hexadecimal `PathHashHex` back into `u64`.
pub fn decode_path_hash(hex: &str) -> Result<u64, String> {
    if hex.len() != 16 {
        return Err(format!(
            "invalid path_hash length: expected 16 lowercase hex chars, got {}",
            hex.len()
        ));
    }
    if !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(format!(
            "invalid path_hash '{hex}': must contain only lowercase hexadecimal digits [0-9a-f]"
        ));
    }
    u64::from_str_radix(hex, 16).map_err(|err| format!("failed to parse path_hash '{hex}': {err}"))
}

/// Minimal software-level remediation recipe kind (Spec 08 §3.1, extended in Spec 09 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecipeKind {
    SoftwareSafeCache,
    DormantProjectArtifacts,
    DockerWslSlim,
    WofInPlaceCompress,
    WofBatchUndo,
    /// Official OneDrive cloud placeholder dehydration (E5.2a).
    #[serde(rename = "onedrive_dehydrate", alias = "one_drive_dehydrate")]
    OneDriveDehydrate,
    /// Windows Known Folder native redirection via `IKnownFolderManager::Redirect` (E5.2b).
    KnownFolderRedirect,
    /// Config-aware AI model / toolchain / package manager relocation (E5.3a–b).
    ConfigAwareRelocate,
    /// WeChat / QQ cold media cross-drive archiving (E5.4a–b).
    ImColdMediaArchive,
    /// Multi-version software family old-version quarantine cleanup (E5.5a).
    VersionFamilyQuarantine,
    /// MSIX / Store package native volume move via `PackageManager` (E5.5b).
    MsixNativeMove,
    /// Post-uninstall leftover review & quarantine-only reclamation (E6.1a/E6.2b).
    UninstallResidueReclaim,
    /// Verified non-primary duplicate files quarantine reclamation (E6.1a/E6.3b).
    DuplicateQuarantine,
    /// User-defined YAML playbook compiled into a standard sequential ActionPlan (E6.1a/E6.6b).
    CustomPlaybook,
    /// Controlled autopilot scheduled run compiled into a standard low-risk ActionPlan (E6.1a/E6.5b).
    AutopilotScheduledRun,
}

/// Confidence tier for estimated reclaim ranges and measured space deltas (Spec 08 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstimateConfidence {
    Low,
    Medium,
    High,
}

/// Honest reclaim estimate range; absent (`None`) means unmeasured and must never fall back to
/// `total_bytes` or `safe_bytes` (Spec 08 §1.2 & §3.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstimatedReclaimRange {
    pub min_bytes: u64,
    pub max_bytes: u64,
    pub confidence: EstimateConfidence,
    pub basis: String,
}

#[cfg(test)]
mod tests {
    use core_protocol::{compute_path_hash, SnapshotTrigger, ROOT_PARENT_HASH};

    use super::*;

    #[test]
    fn path_hash_hex_roundtrips_and_rejects_malformed_inputs() {
        assert_eq!(encode_path_hash(ROOT_PARENT_HASH), "0000000000000000");
        assert_eq!(decode_path_hash("0000000000000000").unwrap(), 0);

        let sample = compute_path_hash(r"C:\Users\Alice\AppData\Local\Temp");
        let encoded = encode_path_hash(sample);
        assert_eq!(encoded.len(), 16);
        assert_eq!(decode_path_hash(&encoded).unwrap(), sample);

        // Full 64-bit upper bits preserved beyond JS MAX_SAFE_INTEGER (2^53 - 1)
        let high = 0xfedc_ba98_7654_3210_u64;
        let encoded_high = encode_path_hash(high);
        assert_eq!(encoded_high, "fedcba9876543210");
        assert_eq!(decode_path_hash(&encoded_high).unwrap(), high);

        // Reject uppercase, short strings, prefixes, and non-hex characters
        assert!(decode_path_hash("FEDCBA9876543210").is_err());
        assert!(decode_path_hash("1234").is_err());
        assert!(decode_path_hash("0x00000000000000").is_err());
        assert!(decode_path_hash("000000000000000g").is_err());
    }

    #[test]
    fn app_config_defaults_to_dark_theme() {
        let cfg: AppConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(cfg.theme, ThemeMode::Dark);
        assert_eq!(cfg.preferences, UserPreferencesConfig::default());
        assert!(cfg.ignored_paths.is_empty());
        assert!(cfg.preferences.auto_snapshot_enabled);
        assert_eq!(
            cfg.preferences.auto_snapshot_interval_hours,
            DEFAULT_AUTO_SNAPSHOT_INTERVAL_HOURS
        );
        assert_eq!(
            cfg.preferences.auto_snapshot_max_unpinned_per_volume,
            DEFAULT_AUTO_SNAPSHOT_MAX_UNPINNED
        );
    }

    #[test]
    fn legacy_v1_config_json_deserializes_with_v13_preference_defaults() {
        let legacy_json =
            r#"{"theme":"light","ai":{"provider":"ollama","ollama_model":"qwen2.5:14b"}}"#;
        let cfg: AppConfig = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(cfg.theme, ThemeMode::Light);
        assert_eq!(cfg.preferences.default_clean_mode, None);
        assert_eq!(
            cfg.preferences.default_quarantine_policy,
            QuarantineModePolicy::Auto
        );
        assert!(cfg.preferences.auto_snapshot_enabled);
        assert_eq!(
            cfg.preferences.default_scan_mode,
            DefaultScanMode::MftPreferred
        );
        assert!(!cfg.preferences.auto_scan_on_startup);
        assert!(cfg.preferences.desktop_notifications_enabled);
        assert!(cfg.preferences.notify_only_when_background);
        assert!(cfg.preferences.remember_window_bounds);
        assert_eq!(cfg.preferences.window_bounds, None);
        assert!(cfg.ignored_paths.is_empty());
    }

    #[test]
    fn e34_window_bounds_sanitizes_clamps_and_v14_preferences_roundtrip() {
        let clamped = WindowBoundsConfig {
            width: 320,
            height: 240,
            x: Some(-100),
            y: Some(40),
            maximized: false,
        }
        .sanitized();
        assert_eq!(clamped.width, MIN_WINDOW_WIDTH);
        assert_eq!(clamped.height, MIN_WINDOW_HEIGHT);
        assert_eq!(clamped.x, Some(-100));
        assert_eq!(clamped.y, Some(40));

        let req: UpdateUserPreferencesRequest = serde_json::from_str(
            r#"{
                "default_scan_mode": "walk_fallback",
                "auto_scan_on_startup": true,
                "desktop_notifications_enabled": false,
                "notify_only_when_background": false,
                "remember_window_bounds": true,
                "window_bounds": {"width": 1440, "height": 900, "x": 120, "y": 80, "maximized": false}
            }"#,
        )
        .unwrap();
        assert_eq!(req.default_scan_mode, Some(DefaultScanMode::WalkFallback));
        assert_eq!(req.auto_scan_on_startup, Some(true));
        assert_eq!(req.desktop_notifications_enabled, Some(false));
        assert_eq!(req.notify_only_when_background, Some(false));
        assert_eq!(req.remember_window_bounds, Some(true));
        assert_eq!(
            req.window_bounds,
            Some(Some(WindowBoundsConfig {
                width: 1440,
                height: 900,
                x: Some(120),
                y: Some(80),
                maximized: false,
            }))
        );
    }

    #[test]
    fn update_user_preferences_request_distinguishes_omitted_vs_explicit_null() {
        let omitted: UpdateUserPreferencesRequest =
            serde_json::from_str(r#"{"auto_snapshot_enabled":false}"#).unwrap();
        assert_eq!(omitted.default_clean_mode, None);
        assert_eq!(omitted.default_migrate_drive, None);
        assert_eq!(omitted.auto_snapshot_enabled, Some(false));

        let reset_null: UpdateUserPreferencesRequest =
            serde_json::from_str(r#"{"default_clean_mode":null,"default_migrate_drive":null}"#)
                .unwrap();
        assert_eq!(reset_null.default_clean_mode, Some(None));
        assert_eq!(reset_null.default_migrate_drive, Some(None));

        let set_val: UpdateUserPreferencesRequest = serde_json::from_str(
            r#"{"default_clean_mode":"quarantine","default_migrate_drive":"D:"}"#,
        )
        .unwrap();
        assert_eq!(
            set_val.default_clean_mode,
            Some(Some(BatchCleanMode::Quarantine))
        );
        assert_eq!(set_val.default_migrate_drive, Some(Some("D:".to_string())));
    }

    #[test]
    fn resolve_effective_default_clean_mode_honors_multi_drive_single_drive_and_explicit_override()
    {
        let fixed_c = VolumeDriveInfo {
            volume: "C:".to_string(),
            label: Some("Windows".to_string()),
            filesystem: Some("NTFS".to_string()),
            drive_type: "fixed".to_string(),
            total_capacity: 500_000,
            free_bytes: 100_000,
            total_used: 400_000,
            is_ntfs: true,
            is_system_drive: true,
        };
        let fixed_d = VolumeDriveInfo {
            volume: "D:".to_string(),
            label: Some("Data".to_string()),
            filesystem: Some("NTFS".to_string()),
            drive_type: "fixed".to_string(),
            total_capacity: 1_000_000,
            free_bytes: 600_000,
            total_used: 400_000,
            is_ntfs: true,
            is_system_drive: false,
        };
        let removable_e = VolumeDriveInfo {
            volume: "E:".to_string(),
            label: Some("USB".to_string()),
            filesystem: Some("exFAT".to_string()),
            drive_type: "removable".to_string(),
            total_capacity: 64_000,
            free_bytes: 60_000,
            total_used: 4_000,
            is_ntfs: false,
            is_system_drive: false,
        };
        let full_d = VolumeDriveInfo {
            free_bytes: 0,
            ..fixed_d.clone()
        };

        // Multi-drive fixed with free space -> smart default = Quarantine
        assert_eq!(
            resolve_effective_default_clean_mode(None, "C:", &[fixed_c.clone(), fixed_d.clone()]),
            (BatchCleanMode::Quarantine, true)
        );
        // Explicit user override DirectDelete wins even on multi-drive
        assert_eq!(
            resolve_effective_default_clean_mode(
                Some(BatchCleanMode::DirectDelete),
                "C:",
                &[fixed_c.clone(), fixed_d.clone()]
            ),
            (BatchCleanMode::DirectDelete, true)
        );
        // Single fixed drive -> smart default = DirectDelete
        assert_eq!(
            resolve_effective_default_clean_mode(None, "C:", std::slice::from_ref(&fixed_c)),
            (BatchCleanMode::DirectDelete, false)
        );
        // Fixed C: + removable USB or full D: -> no cross-drive fixed target -> DirectDelete
        assert_eq!(
            resolve_effective_default_clean_mode(
                None,
                "C:",
                &[fixed_c.clone(), removable_e, full_d]
            ),
            (BatchCleanMode::DirectDelete, false)
        );
        // Explicit user override Quarantine wins even on single-drive
        assert_eq!(
            resolve_effective_default_clean_mode(
                Some(BatchCleanMode::Quarantine),
                "C:",
                &[fixed_c]
            ),
            (BatchCleanMode::Quarantine, false)
        );
    }

    #[test]
    fn save_snapshot_report_dto_encodes_collision_path_hashes_as_16_char_hex() {
        let report = SaveSnapshotReport {
            meta: SnapshotMeta {
                id: "snap-1".to_string(),
                volume: "C:".to_string(),
                created_at: 1_765_100_000_000,
                trigger_type: SnapshotTrigger::Manual,
                label: "基线".to_string(),
                total_used: 1000,
                file_allocated: 900,
                ghost_bytes: 100,
                is_pinned: true,
            },
            stored_node_count: 10,
            stored_dir_count: 4,
            stored_file_count: 6,
            pruned_file_count: 100,
            collisions: vec![HashCollisionWarning {
                path_hash: 0x0123_4567_89ab_cdef,
                kind: HashCollisionKind::TrueHashCollision,
                existing_path: r"C:\A".to_string(),
                colliding_path: r"C:\B".to_string(),
                existing_is_dir: true,
                colliding_is_dir: false,
                resolution: CollisionResolution::KeptExisting,
            }],
            duration_ms: 42,
        };

        let dto = SaveSnapshotReportDto::from(report);
        assert_eq!(dto.collisions.len(), 1);
        assert_eq!(dto.collisions[0].path_hash, "0123456789abcdef");
    }

    #[test]
    fn command_error_maps_ipc_and_snapshot_error_codes() {
        let ipc = CommandError::from_ipc(IpcError::new(
            IpcErrorCode::ElevationCancelled,
            "user cancelled UAC",
        ));
        assert_eq!(ipc.code, "elevation_cancelled");

        let pinned = CommandError::from_snapshot(SnapshotError::SnapshotPinned {
            id: "snap-pinned".to_string(),
        });
        assert_eq!(pinned.code, "snapshot_pinned");

        let cancelled =
            CommandError::from_ipc(IpcError::new(IpcErrorCode::OperationCancelled, "cancelled"));
        assert_eq!(cancelled.code, "operation_cancelled");
    }

    #[test]
    fn progress_throttler_enforces_80ms_within_same_phase_and_flushes_transitions() {
        let mut throttler = ProgressThrottler::new();
        let t0 = std::time::Instant::now();
        let make = |phase: &str, cancellable: bool, files_done: u64| OperationProgressEventDto {
            task_id: "task-1".to_string(),
            operation_kind: "junction_migrate".to_string(),
            target_label: "Ollama".to_string(),
            phase: phase.to_string(),
            phase_label: phase.to_string(),
            files_done,
            files_total: Some(10),
            bytes_done: files_done * 100,
            bytes_total: Some(1000),
            percent: Some((files_done * 10) as u8),
            cancellable,
            current_item: None,
            elapsed_ms: 10,
        };

        // First event always emits
        assert!(throttler.should_emit_at(&make("copying", true, 1), t0));
        // Within 80ms on same phase + same cancellable -> throttled
        assert!(!throttler.should_emit_at(
            &make("copying", true, 2),
            t0 + std::time::Duration::from_millis(30)
        ));
        // At >= 80ms on same phase -> emits
        assert!(throttler.should_emit_at(
            &make("copying", true, 3),
            t0 + std::time::Duration::from_millis(85)
        ));
        // Entering non-cancellable atomic step -> emits immediately even < 80ms
        assert!(throttler.should_emit_at(
            &make("copying", false, 4),
            t0 + std::time::Duration::from_millis(90)
        ));
        // Phase switch -> emits immediately even < 80ms
        assert!(throttler.should_emit_at(
            &make("swapping", false, 4),
            t0 + std::time::Duration::from_millis(95)
        ));
        // Terminal state -> emits immediately even < 80ms
        assert!(throttler.should_emit_at(
            &make("cancelled", false, 4),
            t0 + std::time::Duration::from_millis(96)
        ));
    }

    #[test]
    fn is_path_ignored_matches_exact_and_strict_ancestors_without_prefix_false_positives() {
        let ignored = vec![IgnoredPathEntry {
            normalized_path: normalize_path_for_hash(r"C:\Users\Alice\Downloads\BigISO"),
            display_path: r"C:\Users\Alice\Downloads\BigISO".to_string(),
            volume: "C:".to_string(),
            note: None,
            created_at_ms: 1_765_000_000_000,
        }];

        assert!(is_path_ignored(
            r"C:\Users\Alice\Downloads\BigISO",
            &ignored
        ));
        assert!(is_path_ignored(
            r"c:\users\alice\downloads\bigiso\",
            &ignored
        ));
        assert!(is_path_ignored(
            r"C:\Users\Alice\Downloads\BigISO\ubuntu.iso",
            &ignored
        ));
        assert!(!is_path_ignored(
            r"C:\Users\Alice\Downloads\BigISO2\ubuntu.iso",
            &ignored
        ));
        assert!(!is_path_ignored(r"C:\Users\Alice\Downloads", &ignored));

        assert_eq!(
            find_ignored_descendants(r"C:\Users\Alice\Downloads", &ignored),
            vec![r"C:\Users\Alice\Downloads\BigISO".to_string()]
        );
        assert!(find_ignored_descendants(r"C:\Users\Alice\Downloads\BigISO", &ignored).is_empty());
        assert!(find_ignored_descendants(r"C:\Users\Alice\Down", &ignored).is_empty());
    }

    #[test]
    fn validate_and_normalize_ignored_path_enforces_drive_root_and_absolute_path_guards() {
        let (norm, display, vol) =
            validate_and_normalize_ignored_path(r"  c:/Users/Alice//Downloads/KeepMe/  ").unwrap();
        assert_eq!(vol, "C:");
        assert_eq!(display, r"C:\Users\Alice\Downloads\KeepMe");
        assert_eq!(norm, r"c:\users\alice\downloads\keepme");

        // Reject empty, pure drive root, relative, UNC, and traversal inputs
        for bad in [
            "",
            "   ",
            "C:",
            r"C:\",
            "c:/",
            r"C:\\\\",
            r"relative\path",
            r"C:relative",
            r"\\server\share\dir",
            r"C:\Users\..\Windows",
            r"C:\Users\Alice\*bad*",
        ] {
            let err = validate_and_normalize_ignored_path(bad).unwrap_err();
            assert_eq!(
                err.code, "invalid_request",
                "expected rejection for '{bad}'"
            );
        }

        assert_eq!(sanitize_ignored_note(Some("  ")), None);
        assert_eq!(
            sanitize_ignored_note(Some("  保留项目缓存  ")),
            Some("保留项目缓存".to_string())
        );
    }

    #[test]
    fn large_file_extension_groups_cover_high_frequency_formats() {
        assert!(LargeFileExtensionGroup::All.matches_extension(".anything"));
        assert!(LargeFileExtensionGroup::VirtualDisk.matches_extension(".vhdx"));
        assert!(LargeFileExtensionGroup::VirtualDisk.matches_extension(".vmdk"));
        assert!(!LargeFileExtensionGroup::VirtualDisk.matches_extension(".mp4"));
        assert!(LargeFileExtensionGroup::AiModel.matches_extension(".gguf"));
        assert!(LargeFileExtensionGroup::AiModel.matches_extension(".safetensors"));
        assert!(LargeFileExtensionGroup::ArchiveInstaller.matches_extension(".iso"));
        assert!(LargeFileExtensionGroup::ArchiveInstaller.matches_extension(".zip"));
        assert!(LargeFileExtensionGroup::ArchiveInstaller.matches_extension(".exe"));
        assert!(LargeFileExtensionGroup::Media.matches_extension(".mp4"));
        assert!(LargeFileExtensionGroup::LogsDump.matches_extension(".dmp"));
    }

    #[test]
    fn p53_legacy_config_json_defaults_and_sentinel_preference_clamping() {
        let legacy_json = r#"{"theme":"dark","preferences":{"auto_snapshot_enabled":true}}"#;
        let cfg: AppConfig = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(
            cfg.preferences.sentinel_poll_interval_secs,
            DEFAULT_SENTINEL_POLL_INTERVAL_SECS
        );
        assert!(!cfg.preferences.minimize_to_tray_on_close);
        assert!(cfg.preferences.surge_alert_toast_enabled);
        assert_eq!(
            cfg.preferences.surge_10m_threshold_mb,
            DEFAULT_SURGE_10M_THRESHOLD_MB
        );
        assert_eq!(
            cfg.preferences.surge_1h_threshold_mb,
            DEFAULT_SURGE_1H_THRESHOLD_MB
        );

        let extreme = UserPreferencesConfig {
            sentinel_poll_interval_secs: 1,
            minimize_to_tray_on_close: true,
            surge_alert_toast_enabled: false,
            surge_10m_threshold_mb: 10,
            surge_1h_threshold_mb: 999_999_999,
            ..UserPreferencesConfig::default()
        }
        .sanitized();
        assert_eq!(
            extreme.sentinel_poll_interval_secs,
            MIN_SENTINEL_POLL_INTERVAL_SECS
        );
        assert!(extreme.minimize_to_tray_on_close);
        assert!(!extreme.surge_alert_toast_enabled);
        assert_eq!(extreme.surge_10m_threshold_mb, MIN_SURGE_10M_THRESHOLD_MB);
        assert_eq!(extreme.surge_1h_threshold_mb, MAX_SURGE_1H_THRESHOLD_MB);
    }
}
