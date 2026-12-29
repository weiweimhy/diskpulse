//! WeChat / QQ cold media cross-drive archive and exact in-place restore engine
//! (`E5.4a`, Spec 09 §7.1 & §7.2).
//!
//! **Execution context invariant**: IM cold media discovery, preflight, archiving, and restoration
//! MUST ONLY execute inside the normal-privilege real interactive user process (`diskpulse.exe`),
//! NEVER routed to Helper or Service.
//!
//! Core safety & durability invariants:
//! 1. **Strict media whitelist + hardcoded DB/config forbidden zones (`Spec 09 §7.1`)**:
//!    - **WeChat 3.x** (`WeChat Files\<wxid>`): only `FileStorage\Video\YYYY-MM\*`,
//!      `FileStorage\File\YYYY-MM\*`, `FileStorage\Image\YYYY-MM\*`, and
//!      `FileStorage\MsgAttach\*\(Video|File|Image)\YYYY-MM\*`.
//!    - **WeChat 4.0** (`xwechat_files\<wxid>`): only `msg\video\YYYY-MM\*`,
//!      `msg\file\YYYY-MM\*`, and `msg\attach\*\YYYY-MM\*`.
//!    - **NTQQ** (`Tencent Files\<qq>`): only `nt_qq\nt_data\Video\YYYY-MM\*`,
//!      `nt_qq\nt_data\File\YYYY-MM\*`, and `nt_qq\nt_data\Pic\YYYY-MM\Ori\*`.
//!    - **Legacy QQ** (`Tencent Files\<qq>`): only `FileRecv\*` and `Video\*`.
//!    - Engine-level hardcoded rejection of ALL `*.db*`, `*.sqlite*`, `*.ini`, `*.cfg`,
//!      `Msg\*` (WeChat 3.x), `db_storage\*`, `nt_db\*`, `Config*`, `All Users`/`all_users`,
//!      `Applet`, `CustomEmotion`, `Fav`, `Sns`, `Audio`, and any symlink/reparse point.
//! 2. **Mandatory client-closed gate (`Spec 09 §7.2`)**:
//!    - Combines process-name probing (`WeChat.exe` / `Weixin.exe` / `QQ.exe` etc.) with Windows
//!      Restart Manager occupancy inspection; blocks execution with [`ActionError::LockedByProcesses`]
//!      whenever the client is running or any candidate media file is locked.
//! 3. **Cross-drive local fixed NTFS/exFAT target & honest accounting**:
//!    - Refuses same-drive targets, removable/network volumes, and non-NTFS/non-exFAT filesystems.
//!    - Preserves human-readable directory hierarchy under
//!      `<target>\DiskPulseArchive\<app_kind>\<account_hash8>\<batch_id>\<rel_path>`.
//!    - Reports moved volume strictly as `cross_volume_moved_bytes` (never global net deletion).
//! 4. **Zero-loss bounded sub-batch pipeline (`<= 128` files per commit) + standalone `manifest.json`**:
//!    - Verifies non-reparse & whitelist per file, streams copy to sibling temp file preserving
//!      `mtime`, independently re-hashes destination SHA-256, verifies 100% match and unchanged
//!      source metadata, commits `<= 128` entries to SQLite + atomic `manifest.json`, and ONLY
//!      THEN removes the verified source files (rolling back entry status to `failed` and cleaning
//!      the copy if source removal fails so bytes are never overstated).
//! 5. **One-click exact in-place restore (`Spec 09 §7.2`)**:
//!    - Preflights source volume free space `>= restore_bytes + 64 MiB`.
//!    - Verifies archived file SHA-256 against the SQLite ledger before touching the source volume
//!      (corrupted copy -> `restore_failed`, never writes garbage).
//!    - Skips any existing file at `orig_full_path` (`restore_skipped_conflict`, atomic no-overwrite
//!      placement) so newly received chat media is NEVER clobbered.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use core_protocol::CancelToken;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config_relocate::{ProcessNameProbe, WindowsProcessNameProbe};
use crate::error::ActionError;
use crate::guardrails::{
    canonicalize_action_path, is_exact_or_under, is_metadata_reparse_point,
    resolve_real_path_if_exists, PathGuard,
};
use crate::im_archive_ledger::{
    generate_im_archive_batch_id, ImArchiveAppKind, ImArchiveBatchEntryCounts,
    ImArchiveBatchRecord, ImArchiveBatchStatus, ImArchiveEntryRecord, ImArchiveEntryStatus,
    ImArchiveLedgerStore, ImArchiveMediaCategory, ImArchiveRestoreUpdate, NewImArchiveBatch,
    IM_ARCHIVE_COMMIT_CHUNK_SIZE,
};
use crate::known_folders::compute_required_space_with_margin;
use crate::quarantine::{
    current_epoch_ms, normalize_display_path, paths_on_same_drive, physical_file_size, VolumeProbe,
    WindowsVolumeProbe, MILLIS_PER_DAY,
};
use crate::restart_manager::{
    LockCheckOptions, LockInspector, LockingAppType, LockingProcess, WindowsRestartManager,
};
use crate::ActionProgress;

/// Mandatory explicit confirmation key for IM cold media cross-drive archiving (Spec 09 §7.2).
pub const CONFIRM_IM_COLD_ARCHIVE: &str = "confirm_im_cold_archive";

/// Top-level folder name created on the destination drive (`D:\DiskPulseArchive\...`).
pub const IM_ARCHIVE_DIR_NAME: &str = "DiskPulseArchive";

/// Standalone human-readable manifest filename written inside each batch root.
pub const IM_ARCHIVE_MANIFEST_FILE_NAME: &str = "manifest.json";

/// Schema version stamped into standalone `manifest.json`.
pub const IM_ARCHIVE_MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Default minimum age threshold in days for cold media candidates (Spec 09 §7.2).
pub const DEFAULT_IM_ARCHIVE_MIN_AGE_DAYS: u32 = 90;

/// Supported cold-age presets exposed to the UI (Spec 09 §7.2).
pub const IM_ARCHIVE_AGE_PRESET_DAYS: [u32; 5] = [30, 60, 90, 180, 365];

/// Default minimum file size (`1 MiB`, adjustable down to `0`, Spec 09 §7.2).
pub const DEFAULT_IM_ARCHIVE_MIN_FILE_BYTES: u64 = 1024 * 1024;

/// Free-space safety margin percentage required on the destination drive during archiving.
pub const IM_ARCHIVE_FREE_SPACE_MARGIN_PERCENT: u64 = 10;

/// Extra headroom (`64 MiB`) required on the source volume before restoring archived files (Spec 09 §7.2).
pub const IM_ARCHIVE_RESTORE_FREE_SPACE_HEADROOM_BYTES: u64 = 64 * 1024 * 1024;

/// Default recursive walk depth cap inside whitelisted IM media subtrees.
pub const DEFAULT_IM_ARCHIVE_MAX_WALK_DEPTH: usize = 12;

/// Honest expectation notice presented in preflight and confirmation prompts (Spec 09 §7.2).
pub const IM_ARCHIVE_TRANSPARENCY_NOTICE: &str =
    "归档后旧视频/文件将移至目标盘 DiskPulseArchive 目录，可直接在资源管理器查看或一键精确原位恢复；未恢复前在微信/QQ 聊天窗口内将无法直接点击播放。";

const STREAM_BUFFER_BYTES: usize = 64 * 1024;
static IM_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

const WECHAT_V3_PROCESS_NAMES: &[&str] = &[
    "WeChat.exe",
    "WeChatAppEx.exe",
    "WeChatPlayer.exe",
    "Weixin.exe",
];

const WECHAT_V4_PROCESS_NAMES: &[&str] = &["Weixin.exe", "WeChat.exe", "WeChatAppEx.exe"];

const QQ_PROCESS_NAMES: &[&str] = &["QQ.exe", "QQNT.exe", "QQScLauncher.exe"];

const VIDEO_EXTENSIONS: &[&str] = &[
    "mp4", "mov", "mkv", "avi", "wmv", "flv", "webm", "m4v", "3gp", "ts", "mpg", "mpeg",
];

const IMAGE_EXTENSIONS: &[&str] = &[
    "jpg", "jpeg", "png", "gif", "webp", "bmp", "heic", "heif", "tif", "tiff", "dat",
];

/// Returns the default checked media categories (`video` + `file`; `image` unchecked by default,
/// Spec 09 §7.1).
pub fn default_im_archive_categories() -> Vec<ImArchiveMediaCategory> {
    vec![ImArchiveMediaCategory::Video, ImArchiveMediaCategory::File]
}

/// Returns the client process executable names that MUST be closed before archiving or restoring
/// data for `app_kind` (Spec 09 §7.2 item 1).
pub const fn im_client_process_names(app_kind: ImArchiveAppKind) -> &'static [&'static str] {
    match app_kind {
        ImArchiveAppKind::WechatV3 => WECHAT_V3_PROCESS_NAMES,
        ImArchiveAppKind::WechatV4 => WECHAT_V4_PROCESS_NAMES,
        ImArchiveAppKind::Ntqq | ImArchiveAppKind::QqLegacy => QQ_PROCESS_NAMES,
    }
}

/// Returns `true` when `dir_name` under an IM multi-account container (`WeChat Files`,
/// `xwechat_files`, `Tencent Files`) is a shared/system/config folder rather than an account root.
pub fn is_non_account_dir_name(app_kind: ImArchiveAppKind, dir_name: &str) -> bool {
    let lower = dir_name.trim().to_ascii_lowercase();
    if lower.is_empty() || lower.starts_with('.') {
        return true;
    }
    if matches!(
        lower.as_str(),
        "all users"
            | "all_users"
            | "applet"
            | "wmpf"
            | "config"
            | "xwechat_config"
            | "global"
            | "common"
            | "log"
            | "logs"
            | "temp"
            | "tmp"
            | "cache"
            | "crash"
            | "crashpad"
            | "nt_db"
            | "db_storage"
    ) {
        return true;
    }
    if lower.starts_with("config") {
        return true;
    }
    match app_kind {
        ImArchiveAppKind::Ntqq | ImArchiveAppKind::QqLegacy => {
            matches!(lower.as_str(), "all users" | "qq" | "nt_qq" | "misc")
        }
        ImArchiveAppKind::WechatV3 | ImArchiveAppKind::WechatV4 => false,
    }
}

/// Produces a redacted human-readable display label for an IM account folder name (never stores
/// raw credentials or full account identifiers verbatim when long enough to mask).
pub fn redact_im_account_label(account_dir_name: &str) -> String {
    let trimmed = account_dir_name.trim();
    if trimmed.is_empty() {
        return "account".to_string();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 4 {
        return format!("{}***", chars[0]);
    }
    let prefix_len = if trimmed.to_ascii_lowercase().starts_with("wxid_") && chars.len() >= 9 {
        7
    } else if chars.len() >= 8 {
        3
    } else {
        2
    };
    let suffix_len = 2.min(chars.len().saturating_sub(prefix_len));
    let prefix: String = chars[..prefix_len].iter().collect();
    let suffix: String = chars[chars.len() - suffix_len..].iter().collect();
    format!("{prefix}***{suffix}")
}

/// Computes a deterministic 8-hex-character privacy-safe hash for `<account_hash8>` in the
/// archive directory layout `<target>\DiskPulseArchive\<app_kind>\<account_hash8>\<batch_id>`.
pub fn compute_im_account_hash8(app_kind: ImArchiveAppKind, canonical_source_root: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(app_kind.as_str().as_bytes());
    hasher.update(b":");
    hasher.update(canonical_source_root.trim().to_ascii_lowercase().as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(8);
    for b in &digest[..4] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Returns `true` when `file_name` matches any engine-level hardcoded forbidden database, config,
/// lock, or desktop metadata filename (Spec 09 §7.1).
pub fn is_forbidden_im_file_name(file_name: &str) -> bool {
    let trimmed = file_name.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();

    // Explicit high-risk DB & system metadata files
    if matches!(
        lower.as_str(),
        "registry2.0.db"
            | "msg3.0.db"
            | "desktop.ini"
            | "thumbs.db"
            | ".ds_store"
            | "accinfo.dat"
            | "config.data"
    ) {
        return true;
    }

    // Any SQLite / DB family file including WAL / SHM / journal / backup suffixes
    if lower.ends_with(".db")
        || lower.contains(".db-")
        || lower.contains(".db.")
        || lower.ends_with(".sqlite")
        || lower.ends_with(".sqlite3")
        || lower.contains(".sqlite-")
        || lower.contains(".sqlite.")
        || lower.ends_with(".sdb")
        || lower.ends_with(".mdb")
        || lower.ends_with(".ldb")
    {
        return true;
    }

    // Any INI / CFG / configuration / lock files
    if lower.ends_with(".ini")
        || lower.ends_with(".cfg")
        || lower.ends_with(".conf")
        || lower.ends_with(".lck")
        || lower.ends_with(".lock")
    {
        return true;
    }

    false
}

/// Returns `true` when a directory segment inside an IM account root belongs to a hardcoded
/// forbidden database or configuration subtree (Spec 09 §7.1).
pub fn is_forbidden_im_dir_segment(
    app_kind: ImArchiveAppKind,
    segment: &str,
    depth_from_account_root: usize,
) -> bool {
    let lower = segment.trim().to_ascii_lowercase();
    if lower.is_empty() || lower == "." || lower == ".." {
        return true;
    }

    // Universal forbidden DB / config / non-media segments
    if matches!(
        lower.as_str(),
        "db_storage"
            | "nt_db"
            | "all users"
            | "all_users"
            | "config"
            | "applet"
            | "customemotion"
            | "fav"
            | "sns"
            | "audio"
            | "thumb"
            | "thumbs"
            | "cache"
            | "temp"
            | "tmp"
    ) || lower.starts_with("config")
    {
        return true;
    }

    match app_kind {
        ImArchiveAppKind::WechatV3 => {
            // WeChat 3.x stores encrypted SQLite chat databases under `<wxid>\Msg\*`.
            // Note: `<wxid>\FileStorage\MsgAttach\...` is a distinct segment at depth 1.
            depth_from_account_root == 0 && lower == "msg"
        }
        ImArchiveAppKind::WechatV4 => {
            // WeChat 4.0 stores databases under `db_storage\*`, never under `msg\video|file|attach`.
            matches!(lower.as_str(), "db" | "emoticon" | "wmpf")
        }
        ImArchiveAppKind::Ntqq | ImArchiveAppKind::QqLegacy => {
            matches!(lower.as_str(), "ptt" | "emoji" | "marketface" | "userdata")
        }
    }
}

/// Parses a strict `YYYY-MM` month directory name (`2000..=2199`, `01..=12`).
pub fn parse_yyyy_mm(segment: &str) -> Option<(i32, u32)> {
    let bytes = segment.as_bytes();
    if bytes.len() != 7 || bytes[4] != b'-' {
        return None;
    }
    if !bytes[0..4].iter().all(|b| b.is_ascii_digit())
        || !bytes[5..7].iter().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let year: i32 = segment[0..4].parse().ok()?;
    let month: u32 = segment[5..7].parse().ok()?;
    if !(2000..=2199).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    Some((year, month))
}

/// Computes the exact Unix epoch millisecond timestamp of the last millisecond
/// (`YYYY-MM-<last_day>T23:59:59.999Z`) of the given Gregorian year and month.
pub fn month_end_epoch_ms(year: i32, month: u32) -> Option<i64> {
    if !(1970..=2199).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let (next_year, next_month) = if month == 12 {
        (year + 1, 1u32)
    } else {
        (year, month + 1)
    };
    let next_month_start_days = days_from_civil(next_year, next_month, 1);
    let next_month_start_ms = next_month_start_days.checked_mul(MILLIS_PER_DAY)?;
    next_month_start_ms.checked_sub(1)
}

/// Howard Hinnant's civil-from-days inverse: days since 1970-01-01 UTC.
fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = i64::from(year) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe - 719_468
}

/// Dual coldness gate (Spec 09 §7.2 item 1):
/// 1. File `mtime_ms` must not be in the future (`mtime_ms <= now_ms`) and must be at least
///    `min_age_days` older than `now_ms`.
/// 2. When `min_age_days > 0` and the whitelisted path carries a `YYYY-MM` month folder, the end of
///    that month (`month_end_epoch_ms`) must ALSO be at least `min_age_days` older than `now_ms`.
pub fn is_file_cold_enough(
    mtime_ms: i64,
    month_ym: Option<&str>,
    min_age_days: u32,
    now_ms: i64,
) -> bool {
    if mtime_ms > now_ms {
        return false;
    }
    let min_age_ms = i64::from(min_age_days).saturating_mul(MILLIS_PER_DAY);
    if now_ms.saturating_sub(mtime_ms) < min_age_ms {
        return false;
    }
    if min_age_days > 0 {
        if let Some(ym) = month_ym {
            let Some((year, month)) = parse_yyyy_mm(ym) else {
                return false;
            };
            let Some(end_ms) = month_end_epoch_ms(year, month) else {
                return false;
            };
            if now_ms.saturating_sub(end_ms) < min_age_ms {
                return false;
            }
        }
    }
    true
}

/// Positive whitelist match for a relative file path under an IM account root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImWhitelistMatch {
    /// Canonical backslash-separated relative path (e.g. `FileStorage\Video\2025-01\clip.mp4`).
    pub normalized_rel_path: String,
    pub media_category: ImArchiveMediaCategory,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub month_ym: Option<String>,
}

/// Classification outcome for any relative file path evaluated against the IM whitelist &
/// hardcoded forbidden DB/config zones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImWhitelistDecision {
    Allowed(ImWhitelistMatch),
    Forbidden { reason: String },
    OutsideWhitelist { reason: String },
}

impl ImWhitelistDecision {
    pub fn as_allowed(&self) -> Option<&ImWhitelistMatch> {
        match self {
            Self::Allowed(m) => Some(m),
            _ => None,
        }
    }

    pub const fn is_forbidden(&self) -> bool {
        matches!(self, Self::Forbidden { .. })
    }
}

/// Strictly classifies a file path relative to an IM account root against Spec 09 §7.1 whitelist
/// subtrees and hardcoded DB/config forbidden zones.
///
/// Any malformed path, path traversal (`..`), absolute path, ADS (`:`), wildcard, database file,
/// config file, or forbidden directory is fail-closed rejected.
pub fn classify_im_media_rel_path(
    app_kind: ImArchiveAppKind,
    rel_path: &str,
) -> ImWhitelistDecision {
    let trimmed = rel_path.trim();
    if trimmed.is_empty() {
        return ImWhitelistDecision::Forbidden {
            reason: "empty relative path".to_string(),
        };
    }
    if trimmed.starts_with('\\')
        || trimmed.starts_with('/')
        || trimmed.contains(':')
        || trimmed.contains('*')
        || trimmed.contains('?')
        || trimmed.chars().any(|c| c == '\0' || (c as u32) < 0x20)
    {
        return ImWhitelistDecision::Forbidden {
            reason: format!(
                "relative path '{trimmed}' contains absolute prefix, ADS, wildcard, or control characters"
            ),
        };
    }

    let mut segments: Vec<&str> = Vec::new();
    for raw_seg in trimmed.split(['\\', '/']) {
        if raw_seg.is_empty() {
            return ImWhitelistDecision::Forbidden {
                reason: format!("relative path '{trimmed}' contains empty path segment"),
            };
        }
        if raw_seg == "." || raw_seg == ".." {
            return ImWhitelistDecision::Forbidden {
                reason: format!("relative path '{trimmed}' attempts path traversal"),
            };
        }
        if raw_seg.ends_with('.') || raw_seg.ends_with(' ') {
            return ImWhitelistDecision::Forbidden {
                reason: format!("relative path '{trimmed}' contains trailing dot/space segment"),
            };
        }
        segments.push(raw_seg);
    }

    if segments.len() < 2 {
        return ImWhitelistDecision::OutsideWhitelist {
            reason: format!("path '{trimmed}' is directly in account root, not a media subtree"),
        };
    }

    let file_name = *segments.last().unwrap_or(&"");
    let dir_segments = &segments[..segments.len() - 1];

    // 1. Check forbidden directory segments BEFORE whitelist matching so DB/config zones always
    //    surface explicit `Forbidden` verdicts.
    for (depth, seg) in dir_segments.iter().enumerate() {
        if is_forbidden_im_dir_segment(app_kind, seg, depth) {
            return ImWhitelistDecision::Forbidden {
                reason: format!(
                    "directory segment '{seg}' is hardcoded forbidden for {}",
                    app_kind.as_str()
                ),
            };
        }
    }

    // 2. Check forbidden database / config / metadata file names everywhere (even inside a
    //    whitelisted media folder!).
    if is_forbidden_im_file_name(file_name) {
        return ImWhitelistDecision::Forbidden {
            reason: format!(
                "file '{file_name}' matches hardcoded forbidden database/config/metadata denylist"
            ),
        };
    }

    let normalized_rel_path = segments.join(r"\");

    // 3. Strict per-client whitelist subtree matching (Spec 09 §7.1).
    match app_kind {
        ImArchiveAppKind::WechatV3 => {
            // Allowed:
            // - FileStorage\Video\YYYY-MM\<file...>
            // - FileStorage\File\YYYY-MM\<file...>
            // - FileStorage\Image\YYYY-MM\<file...>
            // - FileStorage\MsgAttach\<attach_id>\(Video|File|Image)\YYYY-MM\<file...>
            if !segments[0].eq_ignore_ascii_case("FileStorage") {
                return ImWhitelistDecision::OutsideWhitelist {
                    reason: format!(
                        "WeChat 3.x path '{normalized_rel_path}' is outside FileStorage whitelist"
                    ),
                };
            }
            if segments.len() >= 4 {
                let direct_cat = if segments[1].eq_ignore_ascii_case("Video") {
                    Some(ImArchiveMediaCategory::Video)
                } else if segments[1].eq_ignore_ascii_case("File") {
                    Some(ImArchiveMediaCategory::File)
                } else if segments[1].eq_ignore_ascii_case("Image") {
                    Some(ImArchiveMediaCategory::Image)
                } else {
                    None
                };
                if let Some(cat) = direct_cat {
                    if parse_yyyy_mm(segments[2]).is_some() {
                        return ImWhitelistDecision::Allowed(ImWhitelistMatch {
                            normalized_rel_path,
                            media_category: cat,
                            month_ym: Some(segments[2].to_string()),
                        });
                    }
                    return ImWhitelistDecision::OutsideWhitelist {
                        reason: format!(
                            "WeChat 3.x path '{normalized_rel_path}' is missing YYYY-MM month directory"
                        ),
                    };
                }
            }
            if segments.len() >= 6 && segments[1].eq_ignore_ascii_case("MsgAttach") {
                let attach_cat = if segments[3].eq_ignore_ascii_case("Video") {
                    Some(ImArchiveMediaCategory::Video)
                } else if segments[3].eq_ignore_ascii_case("File") {
                    Some(ImArchiveMediaCategory::File)
                } else if segments[3].eq_ignore_ascii_case("Image") {
                    Some(ImArchiveMediaCategory::Image)
                } else {
                    None
                };
                if let Some(cat) = attach_cat {
                    if parse_yyyy_mm(segments[4]).is_some() {
                        return ImWhitelistDecision::Allowed(ImWhitelistMatch {
                            normalized_rel_path,
                            media_category: cat,
                            month_ym: Some(segments[4].to_string()),
                        });
                    }
                }
            }
            ImWhitelistDecision::OutsideWhitelist {
                reason: format!(
                    "WeChat 3.x path '{normalized_rel_path}' does not match any allowed cold media subtree"
                ),
            }
        }
        ImArchiveAppKind::WechatV4 => {
            // Allowed:
            // - msg\video\YYYY-MM\<file...>
            // - msg\file\YYYY-MM\<file...>
            // - msg\attach\<attach_id>\YYYY-MM\<file...>
            if !segments[0].eq_ignore_ascii_case("msg") {
                return ImWhitelistDecision::OutsideWhitelist {
                    reason: format!(
                        "WeChat 4.0 path '{normalized_rel_path}' is outside msg whitelist"
                    ),
                };
            }
            if segments.len() >= 4
                && (segments[1].eq_ignore_ascii_case("video")
                    || segments[1].eq_ignore_ascii_case("file"))
            {
                let cat = if segments[1].eq_ignore_ascii_case("video") {
                    ImArchiveMediaCategory::Video
                } else {
                    ImArchiveMediaCategory::File
                };
                if parse_yyyy_mm(segments[2]).is_some() {
                    return ImWhitelistDecision::Allowed(ImWhitelistMatch {
                        normalized_rel_path,
                        media_category: cat,
                        month_ym: Some(segments[2].to_string()),
                    });
                }
                return ImWhitelistDecision::OutsideWhitelist {
                    reason: format!(
                        "WeChat 4.0 path '{normalized_rel_path}' is missing YYYY-MM month directory"
                    ),
                };
            }
            if segments.len() >= 5
                && segments[1].eq_ignore_ascii_case("attach")
                && parse_yyyy_mm(segments[3]).is_some()
            {
                let cat = infer_wechat_v4_attach_category(&segments[4..], file_name);
                return ImWhitelistDecision::Allowed(ImWhitelistMatch {
                    normalized_rel_path,
                    media_category: cat,
                    month_ym: Some(segments[3].to_string()),
                });
            }
            ImWhitelistDecision::OutsideWhitelist {
                reason: format!(
                    "WeChat 4.0 path '{normalized_rel_path}' does not match any allowed cold media subtree"
                ),
            }
        }
        ImArchiveAppKind::Ntqq => {
            // Allowed:
            // - nt_qq\nt_data\Video\YYYY-MM\<file...>
            // - nt_qq\nt_data\File\YYYY-MM\<file...>
            // - nt_qq\nt_data\Pic\YYYY-MM\Ori\<file...>
            if segments.len() < 5
                || !segments[0].eq_ignore_ascii_case("nt_qq")
                || !segments[1].eq_ignore_ascii_case("nt_data")
            {
                return ImWhitelistDecision::OutsideWhitelist {
                    reason: format!(
                        "NTQQ path '{normalized_rel_path}' is outside nt_qq\\nt_data whitelist"
                    ),
                };
            }
            if segments[2].eq_ignore_ascii_case("Video") && parse_yyyy_mm(segments[3]).is_some() {
                return ImWhitelistDecision::Allowed(ImWhitelistMatch {
                    normalized_rel_path,
                    media_category: ImArchiveMediaCategory::Video,
                    month_ym: Some(segments[3].to_string()),
                });
            }
            if segments[2].eq_ignore_ascii_case("File") && parse_yyyy_mm(segments[3]).is_some() {
                return ImWhitelistDecision::Allowed(ImWhitelistMatch {
                    normalized_rel_path,
                    media_category: ImArchiveMediaCategory::File,
                    month_ym: Some(segments[3].to_string()),
                });
            }
            if segments.len() >= 6
                && segments[2].eq_ignore_ascii_case("Pic")
                && parse_yyyy_mm(segments[3]).is_some()
                && segments[4].eq_ignore_ascii_case("Ori")
            {
                return ImWhitelistDecision::Allowed(ImWhitelistMatch {
                    normalized_rel_path,
                    media_category: ImArchiveMediaCategory::Image,
                    month_ym: Some(segments[3].to_string()),
                });
            }
            ImWhitelistDecision::OutsideWhitelist {
                reason: format!(
                    "NTQQ path '{normalized_rel_path}' does not match allowed Video/File/Pic\\YYYY-MM\\Ori subtree"
                ),
            }
        }
        ImArchiveAppKind::QqLegacy => {
            // Allowed:
            // - FileRecv\<file...>
            // - Video\<file...>
            let cat = if segments[0].eq_ignore_ascii_case("FileRecv") {
                ImArchiveMediaCategory::File
            } else if segments[0].eq_ignore_ascii_case("Video") {
                ImArchiveMediaCategory::Video
            } else {
                return ImWhitelistDecision::OutsideWhitelist {
                    reason: format!(
                        "Legacy QQ path '{normalized_rel_path}' is outside FileRecv/Video whitelist"
                    ),
                };
            };
            let month_ym = dir_segments[1..]
                .iter()
                .find(|s| parse_yyyy_mm(s).is_some())
                .map(|s| (*s).to_string());
            ImWhitelistDecision::Allowed(ImWhitelistMatch {
                normalized_rel_path,
                media_category: cat,
                month_ym,
            })
        }
    }
}

fn infer_wechat_v4_attach_category(
    tail_segments: &[&str],
    file_name: &str,
) -> ImArchiveMediaCategory {
    for seg in tail_segments
        .iter()
        .take(tail_segments.len().saturating_sub(1))
    {
        if seg.eq_ignore_ascii_case("img")
            || seg.eq_ignore_ascii_case("image")
            || seg.eq_ignore_ascii_case("pic")
        {
            return ImArchiveMediaCategory::Image;
        }
        if seg.eq_ignore_ascii_case("video") {
            return ImArchiveMediaCategory::Video;
        }
        if seg.eq_ignore_ascii_case("file") {
            return ImArchiveMediaCategory::File;
        }
    }
    if let Some(ext) = Path::new(file_name).extension().and_then(|e| e.to_str()) {
        let lower = ext.to_ascii_lowercase();
        if VIDEO_EXTENSIONS.contains(&lower.as_str()) {
            return ImArchiveMediaCategory::Video;
        }
        if IMAGE_EXTENSIONS.contains(&lower.as_str()) {
            return ImArchiveMediaCategory::Image;
        }
    }
    ImArchiveMediaCategory::File
}

/// Returns the fixed whitelisted root subdirectories under an account root that discovery is
/// permitted to enter. Non-whitelisted roots (such as `Msg`, `db_storage`, `nt_db`, `Config`) are
/// never even opened by directory enumeration.
fn whitelisted_walk_entry_dirs(app_kind: ImArchiveAppKind) -> &'static [&'static str] {
    match app_kind {
        ImArchiveAppKind::WechatV3 => &[
            r"FileStorage\Video",
            r"FileStorage\File",
            r"FileStorage\Image",
            r"FileStorage\MsgAttach",
        ],
        ImArchiveAppKind::WechatV4 => &[r"msg\video", r"msg\file", r"msg\attach"],
        ImArchiveAppKind::Ntqq => &[
            r"nt_qq\nt_data\Video",
            r"nt_qq\nt_data\File",
            r"nt_qq\nt_data\Pic",
        ],
        ImArchiveAppKind::QqLegacy => &["FileRecv", "Video"],
    }
}

/// Abstraction verifying archive target volume filesystem (`DRIVE_FIXED` + `NTFS` or `exFAT`) and
/// cross-drive separation (`source` and `target` MUST reside on different volumes, Spec 09 §7.2).
pub trait ImVolumeFsProbe: Send + Sync {
    /// Verifies `target_path` resides on a local fixed `NTFS` or `exFAT` volume and returns the
    /// filesystem name (`"NTFS"` or `"exFAT"`).
    fn verify_archive_target_volume(&self, target_path: &Path) -> Result<String, ActionError>;

    /// Returns `true` when `source_path` and `target_path` live on the same volume.
    fn is_same_volume(&self, source_path: &Path, target_path: &Path) -> Result<bool, ActionError>;
}

/// Real Windows [`ImVolumeFsProbe`] powered by `GetDriveTypeW` (`DRIVE_FIXED`) and
/// `GetVolumeInformationW` (`NTFS` | `exFAT`).
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsImVolumeFsProbe;

impl WindowsImVolumeFsProbe {
    pub const fn new() -> Self {
        Self
    }
}

impl ImVolumeFsProbe for WindowsImVolumeFsProbe {
    fn verify_archive_target_volume(&self, target_path: &Path) -> Result<String, ActionError> {
        verify_local_fixed_ntfs_or_exfat_volume(target_path)
    }

    fn is_same_volume(&self, source_path: &Path, target_path: &Path) -> Result<bool, ActionError> {
        Ok(paths_on_same_drive(source_path, target_path))
    }
}

/// Deterministic mock [`ImVolumeFsProbe`] for unit tests (supports testing same-drive rejection,
/// FAT32/removable rejection, and cross-drive end-to-end filesystem I/O on single-drive test hosts).
#[derive(Debug, Clone)]
pub struct MockImVolumeFsProbe {
    pub filesystem: String,
    pub is_fixed: bool,
    pub same_volume: bool,
}

impl MockImVolumeFsProbe {
    /// Cross-drive fixed NTFS target.
    pub fn cross_drive_ntfs() -> Self {
        Self {
            filesystem: "NTFS".to_string(),
            is_fixed: true,
            same_volume: false,
        }
    }

    /// Cross-drive fixed exFAT target.
    pub fn cross_drive_exfat() -> Self {
        Self {
            filesystem: "exFAT".to_string(),
            is_fixed: true,
            same_volume: false,
        }
    }

    /// Simulates a same-drive target (must be rejected by preflight/execute).
    pub fn same_drive_ntfs() -> Self {
        Self {
            filesystem: "NTFS".to_string(),
            is_fixed: true,
            same_volume: true,
        }
    }

    /// Simulates an unsupported filesystem (e.g. FAT32) or non-fixed removable drive.
    pub fn unsupported(filesystem: impl Into<String>, is_fixed: bool) -> Self {
        Self {
            filesystem: filesystem.into(),
            is_fixed,
            same_volume: false,
        }
    }
}

impl ImVolumeFsProbe for MockImVolumeFsProbe {
    fn verify_archive_target_volume(&self, target_path: &Path) -> Result<String, ActionError> {
        if !self.is_fixed {
            return Err(ActionError::UnsupportedFilesystem {
                path: target_path.to_path_buf(),
                filesystem: "removable".to_string(),
                reason:
                    "IM cold media archive target must reside on a local fixed disk (DRIVE_FIXED)"
                        .to_string(),
            });
        }
        if !self.filesystem.eq_ignore_ascii_case("NTFS")
            && !self.filesystem.eq_ignore_ascii_case("exFAT")
        {
            return Err(ActionError::UnsupportedFilesystem {
                path: target_path.to_path_buf(),
                filesystem: self.filesystem.clone(),
                reason: format!(
                    "IM cold media archive target filesystem '{}' is unsupported (only NTFS or exFAT allowed)",
                    self.filesystem
                ),
            });
        }
        Ok(self.filesystem.clone())
    }

    fn is_same_volume(
        &self,
        _source_path: &Path,
        _target_path: &Path,
    ) -> Result<bool, ActionError> {
        Ok(self.same_volume)
    }
}

/// Verifies `path` resides on a local fixed (`DRIVE_FIXED`) NTFS or exFAT volume (Spec 09 §7.2).
pub fn verify_local_fixed_ntfs_or_exfat_volume(path: &Path) -> Result<String, ActionError> {
    let raw = path_to_utf8(path)?;
    let canon = canonicalize_action_path(&raw)?;
    let bytes = canon.as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return Err(ActionError::UnsupportedFilesystem {
            path: path.to_path_buf(),
            filesystem: "unknown".to_string(),
            reason: "IM cold media archive target must be a local drive path".to_string(),
        });
    }
    let drive_upper = format!("{}:", (bytes[0] as char).to_ascii_uppercase());

    #[cfg(windows)]
    {
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetVolumeInformationW};

        const DRIVE_FIXED: u32 = 3;
        let root_str = format!(r"{drive_upper}\");
        let root_w: Vec<u16> = root_str.encode_utf16().chain(std::iter::once(0)).collect();

        // SAFETY: `root_w` is a NUL-terminated UTF-16 drive root (`X:\`).
        let drive_type = unsafe { GetDriveTypeW(PCWSTR(root_w.as_ptr())) };
        if drive_type != DRIVE_FIXED {
            return Err(ActionError::UnsupportedFilesystem {
                path: path.to_path_buf(),
                filesystem: format!("drive_type_{drive_type}"),
                reason: format!(
                    "IM cold media archive target volume '{drive_upper}' is not a local fixed disk (drive_type={drive_type})"
                ),
            });
        }

        let mut fs_buf = [0u16; 64];
        // SAFETY: `root_w` is NUL-terminated and `fs_buf` is a writable UTF-16 buffer.
        let ok = unsafe {
            GetVolumeInformationW(
                PCWSTR(root_w.as_ptr()),
                None,
                None,
                None,
                None,
                Some(&mut fs_buf),
            )
        };
        if let Err(err) = ok {
            return Err(ActionError::UnsupportedFilesystem {
                path: path.to_path_buf(),
                filesystem: "unknown".to_string(),
                reason: format!("GetVolumeInformationW failed on '{drive_upper}': {err}"),
            });
        }
        let nul_pos = fs_buf.iter().position(|&c| c == 0).unwrap_or(fs_buf.len());
        let fs_name = String::from_utf16_lossy(&fs_buf[..nul_pos]);
        if !fs_name.eq_ignore_ascii_case("NTFS") && !fs_name.eq_ignore_ascii_case("exFAT") {
            return Err(ActionError::UnsupportedFilesystem {
                path: path.to_path_buf(),
                filesystem: fs_name.clone(),
                reason: format!(
                    "IM cold media archive target volume '{drive_upper}' uses '{fs_name}' (only NTFS or exFAT allowed)"
                ),
            });
        }
        Ok(fs_name)
    }

    #[cfg(not(windows))]
    {
        let _ = drive_upper;
        Ok("NTFS".to_string())
    }
}

/// Resolves the canonical batch archive root path:
/// `<target_base>\DiskPulseArchive\<app_kind>\<account_hash8>\<batch_id>`
/// (avoiding duplicate `DiskPulseArchive` nesting if the caller already passed `D:\DiskPulseArchive`).
pub fn resolve_im_archive_batch_root(
    target_base_dir: &Path,
    app_kind: ImArchiveAppKind,
    account_hash8: &str,
    batch_id: &str,
) -> Result<PathBuf, ActionError> {
    let parent = resolve_im_archive_parent_root(target_base_dir, app_kind, account_hash8)?;
    let bid = batch_id.trim();
    if bid.is_empty()
        || bid.contains('\\')
        || bid.contains('/')
        || bid.contains(':')
        || bid.contains("..")
    {
        return Err(ActionError::ImArchiveTargetInvalid {
            path: target_base_dir.display().to_string(),
            reason: format!("invalid batch_id '{bid}'"),
        });
    }
    Ok(parent.join(bid))
}

/// Resolves `<target_base>\DiskPulseArchive\<app_kind>\<account_hash8>`.
pub fn resolve_im_archive_parent_root(
    target_base_dir: &Path,
    app_kind: ImArchiveAppKind,
    account_hash8: &str,
) -> Result<PathBuf, ActionError> {
    let raw = path_to_utf8(target_base_dir)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ActionError::ImArchiveTargetInvalid {
            path: raw,
            reason: "target archive drive or directory must not be empty".to_string(),
        });
    }
    // Accept bare drive specifier like `D:` by normalizing to `D:\`.
    let normalized_input = if trimmed.len() == 2
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
    {
        format!(r"{trimmed}\")
    } else {
        trimmed.to_string()
    };
    let canon = canonicalize_action_path(&normalized_input)?;
    let hash8 = account_hash8.trim();
    if hash8.is_empty() || hash8.len() > 16 || !hash8.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ActionError::ImArchiveTargetInvalid {
            path: canon,
            reason: format!("invalid account_hash8 '{hash8}'"),
        });
    }

    let base_path = PathBuf::from(&canon);
    let already_archive_dir = base_path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case(IM_ARCHIVE_DIR_NAME));
    let archive_base = if already_archive_dir {
        base_path
    } else {
        base_path.join(IM_ARCHIVE_DIR_NAME)
    };
    Ok(archive_base.join(app_kind.as_str()).join(hash8))
}

/// Descriptor for a single IM account data root discovered from config probes or default folders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImAccountRootInput {
    pub app_kind: ImArchiveAppKind,
    pub source_root: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_source: Option<String>,
}

/// Read-only helper that enumerates account subdirectories inside a multi-account IM container
/// directory (e.g. `Documents\WeChat Files`, `Documents\xwechat_files`, `Documents\Tencent Files`),
/// skipping reparse points and non-account shared folders (`All Users`, `Applet`, `config`, etc.)
/// and keeping only directories that actually contain at least one whitelisted media subtree root.
pub fn enumerate_im_account_roots(
    app_kind: ImArchiveAppKind,
    container_root: &Path,
    probe_source: Option<&str>,
) -> Vec<ImAccountRootInput> {
    let Ok(container_meta) = fs::symlink_metadata(container_root) else {
        return Vec::new();
    };
    if !container_meta.is_dir() || is_metadata_reparse_point(&container_meta) {
        return Vec::new();
    }

    let Ok(entries) = fs::read_dir(container_root) else {
        return Vec::new();
    };
    let mut results = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_dir() || is_metadata_reparse_point(&meta) {
            continue;
        }
        let dir_name = entry.file_name().to_string_lossy().into_owned();
        if is_non_account_dir_name(app_kind, &dir_name) {
            continue;
        }
        let has_whitelisted_subdir = whitelisted_walk_entry_dirs(app_kind).iter().any(|sub| {
            let candidate = path.join(sub);
            fs::symlink_metadata(&candidate)
                .map(|m| m.is_dir() && !is_metadata_reparse_point(&m))
                .unwrap_or(false)
        });
        if !has_whitelisted_subdir {
            continue;
        }
        results.push(ImAccountRootInput {
            app_kind,
            source_root: path,
            account_label: Some(redact_im_account_label(&dir_name)),
            probe_source: probe_source.map(ToString::to_string),
        });
    }
    results.sort_by(|a, b| {
        a.source_root
            .to_string_lossy()
            .to_ascii_lowercase()
            .cmp(&b.source_root.to_string_lossy().to_ascii_lowercase())
    });
    results
}

/// Filter options for read-only cold media candidate discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImColdMediaDiscoveryOptions {
    pub min_age_days: u32,
    pub min_file_bytes: u64,
    pub categories: Vec<ImArchiveMediaCategory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now_ms: Option<i64>,
    pub max_walk_depth: usize,
}

impl Default for ImColdMediaDiscoveryOptions {
    fn default() -> Self {
        Self {
            min_age_days: DEFAULT_IM_ARCHIVE_MIN_AGE_DAYS,
            min_file_bytes: DEFAULT_IM_ARCHIVE_MIN_FILE_BYTES,
            categories: default_im_archive_categories(),
            now_ms: None,
            max_walk_depth: DEFAULT_IM_ARCHIVE_MAX_WALK_DEPTH,
        }
    }
}

/// A single verified cold media file eligible for cross-drive archiving.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImColdMediaCandidateFile {
    pub rel_path: String,
    pub full_path: PathBuf,
    pub media_category: ImArchiveMediaCategory,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub month_ym: Option<String>,
    pub file_size: u64,
    pub physical_bytes: u64,
    pub mtime_ms: i64,
}

/// Monthly + category rollup bucket for UI display (Spec 09 §10.1 `discover_im_cold_media`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImColdMediaMonthBucket {
    pub month_ym: String,
    pub media_category: ImArchiveMediaCategory,
    pub file_count: u64,
    pub total_logical_bytes: u64,
    pub total_physical_bytes: u64,
}

/// Discovery summary for a single IM account root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImColdMediaAccountDiscovery {
    pub app_kind: ImArchiveAppKind,
    pub account_label: String,
    pub account_hash8: String,
    pub source_root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_source: Option<String>,
    pub min_age_days: u32,
    pub min_file_bytes: u64,
    pub total_candidate_files: u64,
    pub total_logical_bytes: u64,
    pub total_physical_bytes: u64,
    pub skipped_forbidden_count: u64,
    pub skipped_reparse_count: u64,
    pub skipped_too_recent_count: u64,
    pub skipped_too_small_count: u64,
    pub skipped_category_count: u64,
    pub month_buckets: Vec<ImColdMediaMonthBucket>,
    pub files: Vec<ImColdMediaCandidateFile>,
    pub warnings: Vec<String>,
}

/// Performs read-only cold media candidate discovery strictly inside whitelisted media subtrees of
/// a validated IM account root. Never reads or traverses chat database or configuration directories.
pub fn discover_im_cold_media_for_account(
    account: &ImAccountRootInput,
    guard: &PathGuard,
    options: &ImColdMediaDiscoveryOptions,
) -> Result<ImColdMediaAccountDiscovery, ActionError> {
    let canonical_source = validate_im_source_root(account.app_kind, &account.source_root, guard)?;
    let source_path = PathBuf::from(&canonical_source);
    let now_ms = options.now_ms.unwrap_or_else(current_epoch_ms);
    let enabled_categories: HashSet<ImArchiveMediaCategory> = if options.categories.is_empty() {
        default_im_archive_categories().into_iter().collect()
    } else {
        options.categories.iter().copied().collect()
    };

    let account_label = account
        .account_label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| {
            let name = source_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("account");
            redact_im_account_label(name)
        });
    let account_hash8 = compute_im_account_hash8(account.app_kind, &canonical_source);

    let mut discovery = ImColdMediaAccountDiscovery {
        app_kind: account.app_kind,
        account_label,
        account_hash8,
        source_root: canonical_source.clone(),
        probe_source: account.probe_source.clone(),
        min_age_days: options.min_age_days,
        min_file_bytes: options.min_file_bytes,
        total_candidate_files: 0,
        total_logical_bytes: 0,
        total_physical_bytes: 0,
        skipped_forbidden_count: 0,
        skipped_reparse_count: 0,
        skipped_too_recent_count: 0,
        skipped_too_small_count: 0,
        skipped_category_count: 0,
        month_buckets: Vec::new(),
        files: Vec::new(),
        warnings: Vec::new(),
    };

    let mut bucket_map: BTreeMap<(String, &'static str), ImColdMediaMonthBucket> = BTreeMap::new();

    for rel_root in whitelisted_walk_entry_dirs(account.app_kind) {
        // Verify every intermediate segment from `source_root` to `rel_root` is non-reparse.
        let Some(entry_dir) = resolve_non_reparse_subpath(&source_path, rel_root) else {
            continue;
        };
        walk_whitelisted_dir(
            account.app_kind,
            &source_path,
            &entry_dir,
            rel_root,
            0,
            options.max_walk_depth,
            options.min_age_days,
            options.min_file_bytes,
            &enabled_categories,
            now_ms,
            &mut discovery,
            &mut bucket_map,
        );
    }

    discovery
        .files
        .sort_by_key(|a| a.rel_path.to_ascii_lowercase());
    discovery.month_buckets = bucket_map.into_values().collect();
    Ok(discovery)
}

#[allow(clippy::too_many_arguments)]
fn walk_whitelisted_dir(
    app_kind: ImArchiveAppKind,
    source_root: &Path,
    current_dir: &Path,
    current_rel: &str,
    depth: usize,
    max_depth: usize,
    min_age_days: u32,
    min_file_bytes: u64,
    enabled_categories: &HashSet<ImArchiveMediaCategory>,
    now_ms: i64,
    out: &mut ImColdMediaAccountDiscovery,
    bucket_map: &mut BTreeMap<(String, &'static str), ImColdMediaMonthBucket>,
) {
    if depth > max_depth {
        out.warnings.push(format!(
            "directory depth cap ({max_depth}) reached under '{current_rel}'"
        ));
        return;
    }

    let entries = match fs::read_dir(current_dir) {
        Ok(rd) => rd,
        Err(err) => {
            out.warnings
                .push(format!("cannot read directory '{current_rel}': {err}"));
            return;
        }
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let rel = if current_rel.is_empty() {
            name.clone()
        } else {
            format!(r"{current_rel}\{name}")
        };
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) => {
                out.warnings
                    .push(format!("cannot stat entry '{rel}': {err}"));
                continue;
            }
        };

        // Never cross any reparse point (junction, symlink, cloud placeholder, etc.).
        if is_metadata_reparse_point(&meta) {
            out.skipped_reparse_count = out.skipped_reparse_count.saturating_add(1);
            continue;
        }

        if meta.is_dir() {
            let segment_depth = rel.split('\\').count().saturating_sub(1);
            if is_forbidden_im_dir_segment(app_kind, &name, segment_depth) {
                out.skipped_forbidden_count = out.skipped_forbidden_count.saturating_add(1);
                continue;
            }
            walk_whitelisted_dir(
                app_kind,
                source_root,
                &path,
                &rel,
                depth + 1,
                max_depth,
                min_age_days,
                min_file_bytes,
                enabled_categories,
                now_ms,
                out,
                bucket_map,
            );
            continue;
        }

        if !meta.is_file() {
            continue;
        }

        let matched = match classify_im_media_rel_path(app_kind, &rel) {
            ImWhitelistDecision::Allowed(m) => m,
            ImWhitelistDecision::Forbidden { .. } => {
                out.skipped_forbidden_count = out.skipped_forbidden_count.saturating_add(1);
                continue;
            }
            ImWhitelistDecision::OutsideWhitelist { .. } => {
                continue;
            }
        };

        if !enabled_categories.contains(&matched.media_category) {
            out.skipped_category_count = out.skipped_category_count.saturating_add(1);
            continue;
        }

        let file_size = meta.len();
        if file_size < min_file_bytes {
            out.skipped_too_small_count = out.skipped_too_small_count.saturating_add(1);
            continue;
        }

        let mtime_ms = system_time_to_unix_ms(meta.modified().ok());
        if !is_file_cold_enough(mtime_ms, matched.month_ym.as_deref(), min_age_days, now_ms) {
            out.skipped_too_recent_count = out.skipped_too_recent_count.saturating_add(1);
            continue;
        }

        // Extra containment check via real path resolution.
        let full_path = source_root.join(&matched.normalized_rel_path);
        let physical_bytes = physical_file_size(&full_path, file_size);

        out.total_candidate_files = out.total_candidate_files.saturating_add(1);
        out.total_logical_bytes = out.total_logical_bytes.saturating_add(file_size);
        out.total_physical_bytes = out.total_physical_bytes.saturating_add(physical_bytes);

        let bucket_month = matched
            .month_ym
            .clone()
            .unwrap_or_else(|| format_epoch_ms_as_yyyy_mm(mtime_ms));
        let entry_bucket = bucket_map
            .entry((bucket_month.clone(), matched.media_category.as_str()))
            .or_insert_with(|| ImColdMediaMonthBucket {
                month_ym: bucket_month,
                media_category: matched.media_category,
                file_count: 0,
                total_logical_bytes: 0,
                total_physical_bytes: 0,
            });
        entry_bucket.file_count = entry_bucket.file_count.saturating_add(1);
        entry_bucket.total_logical_bytes =
            entry_bucket.total_logical_bytes.saturating_add(file_size);
        entry_bucket.total_physical_bytes = entry_bucket
            .total_physical_bytes
            .saturating_add(physical_bytes);

        out.files.push(ImColdMediaCandidateFile {
            rel_path: matched.normalized_rel_path,
            full_path,
            media_category: matched.media_category,
            month_ym: matched.month_ym,
            file_size,
            physical_bytes,
            mtime_ms,
        });
    }
}

/// Injectable runtime dependencies for IM cold media preflight, archiving, and restoration.
pub struct ImArchiveDeps<'a> {
    pub guard: &'a PathGuard,
    pub lock_inspector: &'a dyn LockInspector,
    pub process_probe: &'a dyn ProcessNameProbe,
    pub volume_probe: &'a dyn VolumeProbe,
    pub fs_probe: &'a dyn ImVolumeFsProbe,
    pub lock_options: LockCheckOptions,
}

impl<'a> ImArchiveDeps<'a> {
    pub fn new(
        guard: &'a PathGuard,
        lock_inspector: &'a dyn LockInspector,
        process_probe: &'a dyn ProcessNameProbe,
        volume_probe: &'a dyn VolumeProbe,
        fs_probe: &'a dyn ImVolumeFsProbe,
    ) -> Self {
        Self {
            guard,
            lock_inspector,
            process_probe,
            volume_probe,
            fs_probe,
            lock_options: LockCheckOptions::default(),
        }
    }
}

/// Input parameters for preflighting or executing IM cold media cross-drive archiving.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImArchiveRequest {
    pub app_kind: ImArchiveAppKind,
    pub source_root: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_label: Option<String>,
    /// Target non-source drive root (e.g. `D:\`) or custom archive parent directory.
    pub target_base_dir: PathBuf,
    pub min_age_days: u32,
    pub min_file_bytes: u64,
    pub categories: Vec<ImArchiveMediaCategory>,
    /// Optional explicit subset of relative paths to archive; every item is STILL strictly
    /// re-validated against the whitelist, hardcoded DB/config denylist, coldness, and non-reparse
    /// invariants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_rel_paths: Option<Vec<String>>,
    /// Must be `true` when executing archiving (`CONFIRM_IM_COLD_ARCHIVE`, Spec 09 §7.2 item 5).
    #[serde(default)]
    pub confirm_im_cold_archive: bool,
    /// Optional override for SQLite commit chunk size (clamped strictly to `1..=128`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_chunk_size: Option<usize>,
    /// Optional explicit timestamp (for deterministic tests).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now_ms: Option<i64>,
}

/// Read-only preflight summary returned before archiving starts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImArchivePreflightReport {
    pub app_kind: ImArchiveAppKind,
    pub account_label: String,
    pub account_hash8: String,
    pub canonical_source_root: String,
    pub planned_archive_parent: PathBuf,
    pub target_filesystem: String,
    pub min_age_days: u32,
    pub min_file_bytes: u64,
    pub categories: Vec<ImArchiveMediaCategory>,
    pub total_files: u64,
    pub total_logical_bytes: u64,
    pub total_physical_bytes: u64,
    pub required_target_bytes: u64,
    pub available_target_bytes: u64,
    pub blocking_processes: Vec<LockingProcess>,
    pub lock_check_truncated: bool,
    pub requires_confirmation: bool,
    pub confirmation_key: String,
    pub transparency_notice: String,
    pub candidate_files: Vec<ImColdMediaCandidateFile>,
    pub warnings: Vec<String>,
}

/// Final execution report returned by `execute_im_archive[_with]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImArchiveExecutionReport {
    pub batch: ImArchiveBatchRecord,
    pub counts: ImArchiveBatchEntryCounts,
    pub manifest_path: PathBuf,
    pub archived_files: u64,
    pub failed_files: u64,
    pub skipped_files: u64,
    /// Honest cross-volume moved physical bytes (source files verified + deleted after commit).
    pub cross_volume_moved_bytes: u64,
    /// Logical byte sum of successfully archived files.
    pub cross_volume_logical_bytes: u64,
    /// Number of bounded SQLite sub-batch commits performed (`<= 128` files each).
    pub commit_chunks_written: u64,
    pub cancelled: bool,
    pub warnings: Vec<String>,
}

/// Standalone human-readable manifest written to `<archive_root>\manifest.json` so users can
/// inspect and trace/recover archived media even without SQLite (Spec 09 §7.2 item 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImArchiveManifest {
    pub schema_version: u32,
    pub batch_id: String,
    pub app_kind: ImArchiveAppKind,
    pub account_label: String,
    pub account_hash8: String,
    pub source_root: String,
    pub archive_root: String,
    pub min_age_days: u32,
    pub status: ImArchiveBatchStatus,
    pub total_files: u64,
    pub archived_files: u64,
    pub restored_files: u64,
    pub failed_files: u64,
    pub archived_bytes: u64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub entries: Vec<ImArchiveManifestEntry>,
}

/// Per-file entry stored inside `<archive_root>\manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImArchiveManifestEntry {
    pub rel_path: String,
    pub media_category: ImArchiveMediaCategory,
    pub orig_full_path: String,
    pub archive_full_path: String,
    pub file_size: u64,
    pub physical_bytes: u64,
    pub mtime_ms: i64,
    pub sha256: String,
    pub status: ImArchiveEntryStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_note: Option<String>,
}

impl From<&ImArchiveEntryRecord> for ImArchiveManifestEntry {
    fn from(entry: &ImArchiveEntryRecord) -> Self {
        Self {
            rel_path: entry.rel_path.clone(),
            media_category: entry.media_category,
            orig_full_path: entry.orig_full_path.clone(),
            archive_full_path: entry.archive_full_path.clone(),
            file_size: entry.file_size,
            physical_bytes: entry.physical_bytes,
            mtime_ms: entry.mtime_ms,
            sha256: entry.sha256.clone(),
            status: entry.status,
            error_note: entry.error_note.clone(),
        }
    }
}

/// Reads and parses a standalone `manifest.json` from an archive batch directory.
pub fn read_im_archive_manifest(path: &Path) -> Result<ImArchiveManifest, ActionError> {
    let raw = fs::read_to_string(path)?;
    serde_json::from_str(&raw).map_err(|err| ActionError::CorruptedData {
        message: format!(
            "failed to parse IM archive manifest '{}': {err}",
            path.display()
        ),
    })
}

/// Input parameters for one-click exact in-place restoration (Spec 09 §7.2 item 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImArchiveRestoreRequest {
    pub batch_id: String,
    /// Optional subset of `rel_path` entries to restore; `None` or empty restores all restorable
    /// entries in the batch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rel_paths: Option<Vec<String>>,
    /// When `true`, removes the archived copy (and empty parent folders under `archive_root`,
    /// preserving `archive_root` and `manifest.json`) AFTER verified restoration. Defaults to
    /// `false` so archive copies stay intact until the user explicitly chooses cleanup.
    #[serde(default)]
    pub remove_archive_copy_after_verify: bool,
    /// Optional override for SQLite commit chunk size (clamped strictly to `1..=128`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_chunk_size: Option<usize>,
    /// Optional explicit timestamp (for deterministic tests).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now_ms: Option<i64>,
}

/// Final report returned by `restore_im_archive_batch[_with]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImArchiveRestoreReport {
    pub batch: ImArchiveBatchRecord,
    pub counts: ImArchiveBatchEntryCounts,
    pub targeted_files: u64,
    pub restored_files: u64,
    pub skipped_conflict_files: u64,
    pub failed_files: u64,
    pub restored_bytes: u64,
    pub removed_archive_copies: u64,
    pub commit_chunks_written: u64,
    pub cancelled: bool,
    pub warnings: Vec<String>,
}

/// Preflights an IM cold media archive request using real Windows runtime probes.
pub fn preflight_im_archive(
    request: &ImArchiveRequest,
    guard: &PathGuard,
) -> Result<ImArchivePreflightReport, ActionError> {
    let rm = WindowsRestartManager::new();
    let proc_probe = WindowsProcessNameProbe;
    let vol_probe = WindowsVolumeProbe::new();
    let fs_probe = WindowsImVolumeFsProbe::new();
    let deps = ImArchiveDeps::new(guard, &rm, &proc_probe, &vol_probe, &fs_probe);
    preflight_im_archive_with(request, &deps)
}

/// Preflights an IM cold media archive request with injectable runtime dependencies.
pub fn preflight_im_archive_with(
    request: &ImArchiveRequest,
    deps: &ImArchiveDeps<'_>,
) -> Result<ImArchivePreflightReport, ActionError> {
    let canonical_source =
        validate_im_source_root(request.app_kind, &request.source_root, deps.guard)?;
    let source_path = PathBuf::from(&canonical_source);
    let account_label = request
        .account_label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| {
            let name = source_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("account");
            redact_im_account_label(name)
        });
    let account_hash8 = compute_im_account_hash8(request.app_kind, &canonical_source);

    let (planned_archive_parent, target_filesystem) = validate_im_archive_target(
        request.app_kind,
        &source_path,
        &request.target_base_dir,
        &account_hash8,
        deps.guard,
        deps.fs_probe,
    )?;

    let effective_categories = if request.categories.is_empty() {
        default_im_archive_categories()
    } else {
        request.categories.clone()
    };

    let (candidate_files, warnings) = resolve_candidate_files_for_request(
        request,
        &source_path,
        &effective_categories,
        deps.guard,
    )?;

    let total_files = candidate_files.len() as u64;
    let total_logical_bytes = candidate_files
        .iter()
        .fold(0u64, |acc, f| acc.saturating_add(f.file_size));
    let total_physical_bytes = candidate_files
        .iter()
        .fold(0u64, |acc, f| acc.saturating_add(f.physical_bytes));
    let required_target_bytes =
        compute_required_space_with_margin(total_logical_bytes, total_physical_bytes);
    let available_target_bytes = deps
        .volume_probe
        .available_space(&request.target_base_dir)?;

    let (blocking_processes, lock_check_truncated) = inspect_im_blocking_processes(
        request.app_kind,
        &source_path,
        &candidate_files,
        deps.process_probe,
        deps.lock_inspector,
        &deps.lock_options,
    )?;

    Ok(ImArchivePreflightReport {
        app_kind: request.app_kind,
        account_label,
        account_hash8,
        canonical_source_root: canonical_source,
        planned_archive_parent,
        target_filesystem,
        min_age_days: request.min_age_days,
        min_file_bytes: request.min_file_bytes,
        categories: effective_categories,
        total_files,
        total_logical_bytes,
        total_physical_bytes,
        required_target_bytes,
        available_target_bytes,
        blocking_processes,
        lock_check_truncated,
        requires_confirmation: !request.confirm_im_cold_archive,
        confirmation_key: CONFIRM_IM_COLD_ARCHIVE.to_string(),
        transparency_notice: IM_ARCHIVE_TRANSPARENCY_NOTICE.to_string(),
        candidate_files,
        warnings,
    })
}

/// Executes IM cold media cross-drive archiving using real Windows runtime probes.
pub fn execute_im_archive<F>(
    request: &ImArchiveRequest,
    store: &mut ImArchiveLedgerStore,
    guard: &PathGuard,
    cancel: Option<&CancelToken>,
    progress: F,
) -> Result<ImArchiveExecutionReport, ActionError>
where
    F: FnMut(ActionProgress),
{
    let rm = WindowsRestartManager::new();
    let proc_probe = WindowsProcessNameProbe;
    let vol_probe = WindowsVolumeProbe::new();
    let fs_probe = WindowsImVolumeFsProbe::new();
    let deps = ImArchiveDeps::new(guard, &rm, &proc_probe, &vol_probe, &fs_probe);
    execute_im_archive_with(request, store, &deps, cancel, progress)
}

/// Executes IM cold media cross-drive archiving with injectable runtime dependencies.
///
/// Guarantees:
/// - Refuses execution unless `confirm_im_cold_archive == true`.
/// - Refuses execution while the IM client process is running or any target file is locked.
/// - Refuses same-drive, non-fixed, or non-NTFS/non-exFAT destination volumes.
/// - Refuses execution if destination free space `< max(logical, physical) * 1.1`.
/// - Persists `status = 'running'` + `im_cold_archive` audit row BEFORE copying any file.
/// - For every file: re-verifies whitelist + non-reparse + coldness -> stream-copy to sibling temp
///   preserving `mtime` -> independently verify destination SHA-256 -> commit `<= 128` entries to
///   SQLite + atomic `manifest.json` -> delete verified source files (with compensation if delete fails).
pub fn execute_im_archive_with<F>(
    request: &ImArchiveRequest,
    store: &mut ImArchiveLedgerStore,
    deps: &ImArchiveDeps<'_>,
    cancel: Option<&CancelToken>,
    mut progress: F,
) -> Result<ImArchiveExecutionReport, ActionError>
where
    F: FnMut(ActionProgress),
{
    if !request.confirm_im_cold_archive {
        return Err(ActionError::ImArchiveConfirmationRequired {
            confirmation_key: CONFIRM_IM_COLD_ARCHIVE,
            reason: IM_ARCHIVE_TRANSPARENCY_NOTICE.to_string(),
        });
    }

    let preflight = preflight_im_archive_with(request, deps)?;

    // Mandatory client-closed & Restart Manager gate (Spec 09 §7.2 item 1).
    if !preflight.blocking_processes.is_empty() {
        return Err(ActionError::LockedByProcesses {
            path: PathBuf::from(&preflight.canonical_source_root),
            processes: preflight.blocking_processes,
        });
    }

    // Destination free-space gate (10% margin over max(logical, physical)).
    if preflight.available_target_bytes < preflight.required_target_bytes {
        return Err(ActionError::InsufficientSpace {
            path: request.target_base_dir.clone(),
            required_bytes: preflight.required_target_bytes,
            available_bytes: preflight.available_target_bytes,
        });
    }

    let chunk_size = request
        .commit_chunk_size
        .unwrap_or(IM_ARCHIVE_COMMIT_CHUNK_SIZE)
        .clamp(1, IM_ARCHIVE_COMMIT_CHUNK_SIZE);
    let now_ms = request.now_ms.unwrap_or_else(current_epoch_ms);
    let batch_id = generate_im_archive_batch_id();
    let archive_root = resolve_im_archive_batch_root(
        &request.target_base_dir,
        request.app_kind,
        &preflight.account_hash8,
        &batch_id,
    )?;
    let manifest_path = archive_root.join(IM_ARCHIVE_MANIFEST_FILE_NAME);

    fs::create_dir_all(&archive_root)?;

    let new_batch = NewImArchiveBatch {
        batch_id: batch_id.clone(),
        app_kind: request.app_kind,
        account_label: preflight.account_label.clone(),
        source_root: preflight.canonical_source_root.clone(),
        archive_root: normalize_display_path(&archive_root),
        min_age_days: request.min_age_days,
        total_files: preflight.total_files,
        manifest_path: normalize_display_path(&manifest_path),
        created_at_ms: Some(now_ms),
    };
    let (mut current_batch, _) = store.begin_batch(&new_batch)?;
    write_manifest_snapshot(
        &manifest_path,
        &current_batch,
        &preflight.account_hash8,
        &[],
    )?;

    let source_root_path = PathBuf::from(&preflight.canonical_source_root);
    let total_files = preflight.total_files;
    let total_bytes = preflight.total_logical_bytes;
    let mut files_done: u64 = 0;
    let mut bytes_done: u64 = 0;
    let mut skipped_files: u64 = 0;
    let mut commit_chunks_written: u64 = 0;
    let mut cancelled = false;
    let mut warnings = preflight.warnings;

    let mut pending_entries: Vec<ImArchiveEntryRecord> = Vec::with_capacity(chunk_size);
    let mut pending_deletes: Vec<(usize, PathBuf, PathBuf)> = Vec::with_capacity(chunk_size);
    let mut committed_entries_cache: Vec<ImArchiveEntryRecord> = Vec::new();

    for candidate in &preflight.candidate_files {
        if is_cancelled(cancel) {
            cancelled = true;
            break;
        }

        progress(ActionProgress {
            phase: "archiving".to_string(),
            phase_label: "正在校验并跨盘归档冷媒体".to_string(),
            files_done,
            files_total: Some(total_files),
            bytes_done,
            bytes_total: Some(total_bytes),
            percent: compute_percent(bytes_done, total_bytes, files_done, total_files),
            cancellable: true,
            current_item: Some(candidate.rel_path.clone()),
        });

        let archive_full_path = archive_root.join(&candidate.rel_path);
        match copy_and_verify_single_media_file(
            request.app_kind,
            &batch_id,
            &source_root_path,
            candidate,
            &archive_full_path,
            request.min_age_days,
            now_ms,
            cancel,
        ) {
            SingleFileArchiveStep::VerifiedReadyToCommit {
                entry,
                source_path,
                archive_path,
            } => {
                bytes_done = bytes_done.saturating_add(entry.file_size);
                files_done = files_done.saturating_add(1);
                let idx = pending_entries.len();
                pending_entries.push(entry);
                pending_deletes.push((idx, source_path, archive_path));
            }
            SingleFileArchiveStep::Failed { entry, warning } => {
                if let Some(w) = warning {
                    warnings.push(w);
                }
                files_done = files_done.saturating_add(1);
                pending_entries.push(entry);
            }
            SingleFileArchiveStep::Skipped { warning } => {
                skipped_files = skipped_files.saturating_add(1);
                files_done = files_done.saturating_add(1);
                warnings.push(warning);
            }
            SingleFileArchiveStep::Cancelled => {
                cancelled = true;
                break;
            }
        }

        if pending_entries.len() >= chunk_size {
            let (updated_batch, chunk_warnings) = flush_archive_sub_batch(
                store,
                &batch_id,
                &mut pending_entries,
                &mut pending_deletes,
                &mut committed_entries_cache,
                &manifest_path,
                &preflight.account_hash8,
                request.now_ms,
            )?;
            current_batch = updated_batch;
            warnings.extend(chunk_warnings);
            commit_chunks_written = commit_chunks_written.saturating_add(1);
        }
    }

    // Flush any trailing entries (< chunk_size), including entries verified before cancellation.
    if !pending_entries.is_empty() {
        let (updated_batch, chunk_warnings) = flush_archive_sub_batch(
            store,
            &batch_id,
            &mut pending_entries,
            &mut pending_deletes,
            &mut committed_entries_cache,
            &manifest_path,
            &preflight.account_hash8,
            request.now_ms,
        )?;
        current_batch = updated_batch;
        warnings.extend(chunk_warnings);
        commit_chunks_written = commit_chunks_written.saturating_add(1);
    }

    let (final_batch, _) = store.finish_batch(&batch_id, cancelled, request.now_ms)?;
    let all_entries = store.list_entries(&batch_id, None)?;
    let (_, counts) =
        store
            .get_batch(&batch_id)?
            .ok_or_else(|| ActionError::ImArchiveBatchNotFound {
                batch_id: batch_id.clone(),
            })?;
    write_manifest_snapshot(
        &manifest_path,
        &final_batch,
        &preflight.account_hash8,
        &all_entries,
    )?;

    let cross_volume_logical_bytes = all_entries
        .iter()
        .filter(|e| e.status == ImArchiveEntryStatus::Archived)
        .fold(0u64, |acc, e| acc.saturating_add(e.file_size));

    progress(ActionProgress {
        phase: if cancelled { "cancelled" } else { "completed" }.to_string(),
        phase_label: if cancelled {
            "冷媒体归档已安全取消（已提交文件可随时恢复）".to_string()
        } else {
            "冷媒体跨盘归档已完成".to_string()
        },
        files_done,
        files_total: Some(total_files),
        bytes_done,
        bytes_total: Some(total_bytes),
        percent: Some(if cancelled {
            compute_percent(bytes_done, total_bytes, files_done, total_files).unwrap_or(0)
        } else {
            100
        }),
        cancellable: false,
        current_item: None,
    });

    let _ = current_batch;
    Ok(ImArchiveExecutionReport {
        archived_files: final_batch.archived_files,
        failed_files: final_batch.failed_files,
        cross_volume_moved_bytes: final_batch.archived_bytes,
        cross_volume_logical_bytes,
        batch: final_batch,
        counts,
        manifest_path,
        skipped_files,
        commit_chunks_written,
        cancelled,
        warnings,
    })
}

/// Restores all or a selected subset of files from an IM cold media archive batch using real
/// Windows runtime probes (Spec 09 §7.2 item 4).
pub fn restore_im_archive_batch<F>(
    request: &ImArchiveRestoreRequest,
    store: &mut ImArchiveLedgerStore,
    guard: &PathGuard,
    cancel: Option<&CancelToken>,
    progress: F,
) -> Result<ImArchiveRestoreReport, ActionError>
where
    F: FnMut(ActionProgress),
{
    let rm = WindowsRestartManager::new();
    let proc_probe = WindowsProcessNameProbe;
    let vol_probe = WindowsVolumeProbe::new();
    let fs_probe = WindowsImVolumeFsProbe::new();
    let deps = ImArchiveDeps::new(guard, &rm, &proc_probe, &vol_probe, &fs_probe);
    restore_im_archive_batch_with(request, store, &deps, cancel, progress)
}

/// Restores all or a selected subset of files from an IM cold media archive batch with injectable
/// runtime dependencies.
///
/// Guarantees:
/// - Client must be closed before writing files back into its data directory.
/// - Source volume free space must be `>= restore_bytes + 64 MiB`.
/// - Every archived file's SHA-256 is verified against the SQLite ledger before copying back.
/// - Existing files at `orig_full_path` are NEVER overwritten (`restore_skipped_conflict`).
/// - Restores original `mtime` and commits progress in bounded sub-batches (`<= 128` files).
pub fn restore_im_archive_batch_with<F>(
    request: &ImArchiveRestoreRequest,
    store: &mut ImArchiveLedgerStore,
    deps: &ImArchiveDeps<'_>,
    cancel: Option<&CancelToken>,
    mut progress: F,
) -> Result<ImArchiveRestoreReport, ActionError>
where
    F: FnMut(ActionProgress),
{
    let (batch, _) =
        store
            .get_batch(&request.batch_id)?
            .ok_or_else(|| ActionError::ImArchiveBatchNotFound {
                batch_id: request.batch_id.clone(),
            })?;
    if !batch.status.is_restorable_status() {
        return Err(ActionError::InvalidImArchiveBatchState {
            batch_id: batch.batch_id,
            current_status: batch.status.as_str().to_string(),
            expected: "completed | partial | interrupted | cancelled | partial_restored",
        });
    }

    let source_root_canon = canonicalize_action_path(&batch.source_root)?;
    let archive_root_canon = canonicalize_action_path(&batch.archive_root)?;
    let source_root_path = PathBuf::from(&source_root_canon);
    let archive_root_path = PathBuf::from(&archive_root_canon);

    // Ensure the source root still passes engine-level path guardrails.
    deps.guard.ensure_delete_allowed(&source_root_canon)?;

    // Ensure IM client is closed before writing files back into its account directory.
    let running = deps
        .process_probe
        .find_running_processes(im_client_process_names(batch.app_kind))?;
    if !running.is_empty() {
        let processes: Vec<LockingProcess> = running
            .into_iter()
            .map(|p| LockingProcess {
                pid: p.pid,
                process_start_time_100ns: 0,
                app_name: p.exe_name.clone(),
                service_short_name: None,
                app_type: LockingAppType::MainWindow,
                session_id: 0,
                restartable: true,
                executable_path: None,
            })
            .collect();
        return Err(ActionError::LockedByProcesses {
            path: source_root_path,
            processes,
        });
    }

    let all_entries = store.list_entries(&batch.batch_id, None)?;
    let selected_set: Option<HashSet<String>> = request
        .rel_paths
        .as_ref()
        .filter(|list| !list.is_empty())
        .map(|list| {
            list.iter()
                .map(|p| p.trim().replace('/', r"\").to_ascii_lowercase())
                .collect()
        });

    if let Some(sel) = &selected_set {
        let known: HashSet<String> = all_entries
            .iter()
            .map(|e| e.rel_path.to_ascii_lowercase())
            .collect();
        for requested in sel {
            if !known.contains(requested) {
                return Err(ActionError::InvalidPath {
                    path: requested.clone(),
                    reason: format!(
                        "rel_path '{requested}' does not exist in IM archive batch '{}'",
                        batch.batch_id
                    ),
                });
            }
        }
    }

    let targets: Vec<ImArchiveEntryRecord> = all_entries
        .into_iter()
        .filter(|e| e.status.is_restorable_entry())
        .filter(|e| match &selected_set {
            Some(sel) => sel.contains(&e.rel_path.to_ascii_lowercase()),
            None => true,
        })
        .collect();

    // Re-validate every targeted entry's rel_path / orig_full_path / archive_full_path against
    // whitelist & containment invariants (guards against external SQLite tampering).
    for entry in &targets {
        validate_restore_entry_paths(
            batch.app_kind,
            &source_root_canon,
            &archive_root_canon,
            entry,
            deps.guard,
        )?;
    }

    // Pre-restore source volume free space gate: >= total_restore_bytes + 64 MiB (Spec 09 §7.2).
    let total_restore_bytes = targets
        .iter()
        .fold(0u64, |acc, e| acc.saturating_add(e.file_size));
    let required_source_bytes =
        total_restore_bytes.saturating_add(IM_ARCHIVE_RESTORE_FREE_SPACE_HEADROOM_BYTES);
    let available_source_bytes = deps.volume_probe.available_space(&source_root_path)?;
    if available_source_bytes < required_source_bytes {
        return Err(ActionError::InsufficientSpace {
            path: source_root_path,
            required_bytes: required_source_bytes,
            available_bytes: available_source_bytes,
        });
    }

    let chunk_size = request
        .commit_chunk_size
        .unwrap_or(IM_ARCHIVE_COMMIT_CHUNK_SIZE)
        .clamp(1, IM_ARCHIVE_COMMIT_CHUNK_SIZE);

    let targeted_files = targets.len() as u64;
    let mut restored_files: u64 = 0;
    let mut skipped_conflict_files: u64 = 0;
    let mut failed_files: u64 = 0;
    let mut restored_bytes: u64 = 0;
    let mut removed_archive_copies: u64 = 0;
    let mut commit_chunks_written: u64 = 0;
    let mut files_done: u64 = 0;
    let mut bytes_done: u64 = 0;
    let mut cancelled = false;
    let mut warnings: Vec<String> = Vec::new();

    let mut pending_updates: Vec<ImArchiveRestoreUpdate> = Vec::with_capacity(chunk_size);
    let mut pending_archive_cleanups: Vec<PathBuf> = Vec::new();

    for entry in &targets {
        if is_cancelled(cancel) {
            cancelled = true;
            break;
        }

        progress(ActionProgress {
            phase: "restoring".to_string(),
            phase_label: "正在核验 SHA-256 并原位恢复冷媒体".to_string(),
            files_done,
            files_total: Some(targeted_files),
            bytes_done,
            bytes_total: Some(total_restore_bytes),
            percent: compute_percent(bytes_done, total_restore_bytes, files_done, targeted_files),
            cancellable: true,
            current_item: Some(entry.rel_path.clone()),
        });

        let outcome = restore_single_media_file(&source_root_path, entry, cancel);
        match outcome {
            SingleFileRestoreStep::Restored => {
                restored_files = restored_files.saturating_add(1);
                restored_bytes = restored_bytes.saturating_add(entry.file_size);
                bytes_done = bytes_done.saturating_add(entry.file_size);
                files_done = files_done.saturating_add(1);
                pending_updates.push(ImArchiveRestoreUpdate {
                    rel_path: entry.rel_path.clone(),
                    status: ImArchiveEntryStatus::Restored,
                    error_note: None,
                });
                if request.remove_archive_copy_after_verify {
                    pending_archive_cleanups.push(PathBuf::from(&entry.archive_full_path));
                }
            }
            SingleFileRestoreStep::SkippedConflict { reason } => {
                skipped_conflict_files = skipped_conflict_files.saturating_add(1);
                files_done = files_done.saturating_add(1);
                pending_updates.push(ImArchiveRestoreUpdate {
                    rel_path: entry.rel_path.clone(),
                    status: ImArchiveEntryStatus::RestoreSkippedConflict,
                    error_note: Some(reason),
                });
            }
            SingleFileRestoreStep::Failed { reason } => {
                failed_files = failed_files.saturating_add(1);
                files_done = files_done.saturating_add(1);
                warnings.push(format!("restore failed for '{}': {reason}", entry.rel_path));
                pending_updates.push(ImArchiveRestoreUpdate {
                    rel_path: entry.rel_path.clone(),
                    status: ImArchiveEntryStatus::RestoreFailed,
                    error_note: Some(reason),
                });
            }
            SingleFileRestoreStep::Cancelled => {
                cancelled = true;
                break;
            }
        }

        if pending_updates.len() >= chunk_size {
            store.commit_restore_sub_batch(&batch.batch_id, &pending_updates, request.now_ms)?;
            pending_updates.clear();
            commit_chunks_written = commit_chunks_written.saturating_add(1);
            removed_archive_copies =
                removed_archive_copies.saturating_add(cleanup_verified_archive_copies(
                    &archive_root_path,
                    &mut pending_archive_cleanups,
                    &mut warnings,
                ));
        }
    }

    if !pending_updates.is_empty() {
        store.commit_restore_sub_batch(&batch.batch_id, &pending_updates, request.now_ms)?;
        pending_updates.clear();
        commit_chunks_written = commit_chunks_written.saturating_add(1);
        removed_archive_copies =
            removed_archive_copies.saturating_add(cleanup_verified_archive_copies(
                &archive_root_path,
                &mut pending_archive_cleanups,
                &mut warnings,
            ));
    }

    let (final_batch, counts, _) = store.finalize_restore_batch(
        &batch.batch_id,
        cancelled,
        restored_files,
        skipped_conflict_files,
        failed_files,
        request.now_ms,
    )?;

    // Refresh standalone manifest.json on disk when accessible.
    let manifest_path = PathBuf::from(&final_batch.manifest_path);
    if archive_root_path.exists() {
        let refreshed_entries = store.list_entries(&final_batch.batch_id, None)?;
        let account_hash8 = compute_im_account_hash8(final_batch.app_kind, &source_root_canon);
        if let Err(err) = write_manifest_snapshot(
            &manifest_path,
            &final_batch,
            &account_hash8,
            &refreshed_entries,
        ) {
            warnings.push(format!(
                "failed to refresh manifest '{}': {err}",
                manifest_path.display()
            ));
        }
    }

    progress(ActionProgress {
        phase: if cancelled { "cancelled" } else { "completed" }.to_string(),
        phase_label: if cancelled {
            "冷媒体恢复已安全取消".to_string()
        } else {
            "冷媒体原位恢复已完成".to_string()
        },
        files_done,
        files_total: Some(targeted_files),
        bytes_done,
        bytes_total: Some(total_restore_bytes),
        percent: Some(if cancelled {
            compute_percent(bytes_done, total_restore_bytes, files_done, targeted_files)
                .unwrap_or(0)
        } else {
            100
        }),
        cancellable: false,
        current_item: None,
    });

    Ok(ImArchiveRestoreReport {
        batch: final_batch,
        counts,
        targeted_files,
        restored_files,
        skipped_conflict_files,
        failed_files,
        restored_bytes,
        removed_archive_copies,
        commit_chunks_written,
        cancelled,
        warnings,
    })
}

// ============================================================================
// Internal validation, flushing, file I/O, and SHA-256 verification helpers
// ============================================================================

fn validate_im_source_root(
    app_kind: ImArchiveAppKind,
    source_root: &Path,
    guard: &PathGuard,
) -> Result<String, ActionError> {
    let canonical = guard.ensure_delete_allowed_on_disk(source_root)?;
    let path = PathBuf::from(&canonical);
    let meta = fs::symlink_metadata(&path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            ActionError::PathNotFound { path: path.clone() }
        } else {
            ActionError::Io(err)
        }
    })?;
    if !meta.is_dir() {
        return Err(ActionError::ImArchiveTargetInvalid {
            path: canonical,
            reason: "IM account source root must be an existing directory".to_string(),
        });
    }
    if is_metadata_reparse_point(&meta) {
        return Err(ActionError::ImArchiveTargetInvalid {
            path: canonical,
            reason: "IM account source root cannot be a symlink or reparse point".to_string(),
        });
    }
    if let Some(dir_name) = path.file_name().and_then(|n| n.to_str()) {
        if is_non_account_dir_name(app_kind, dir_name) {
            return Err(ActionError::ImArchiveTargetInvalid {
                path: canonical,
                reason: format!(
                    "directory '{dir_name}' is a shared/config folder, not an IM account root"
                ),
            });
        }
    }
    Ok(canonical)
}

fn validate_im_archive_target(
    app_kind: ImArchiveAppKind,
    source_root: &Path,
    target_base_dir: &Path,
    account_hash8: &str,
    guard: &PathGuard,
    fs_probe: &dyn ImVolumeFsProbe,
) -> Result<(PathBuf, String), ActionError> {
    let planned_parent = resolve_im_archive_parent_root(target_base_dir, app_kind, account_hash8)?;

    // Reject target roots inside protected OS/cloud/WSL paths.
    let planned_utf8 = path_to_utf8(&planned_parent)?;
    let planned_canon = guard.ensure_delete_allowed(&planned_utf8)?;
    let source_canon = canonicalize_action_path(&path_to_utf8(source_root)?)?;

    // Reject overlapping source & target hierarchies.
    if is_exact_or_under(&planned_canon, &source_canon)
        || is_exact_or_under(&source_canon, &planned_canon)
    {
        return Err(ActionError::ImArchiveTargetInvalid {
            path: planned_canon,
            reason: "archive target cannot overlap with IM source root".to_string(),
        });
    }

    // Reject reparse points along existing target prefix.
    if let Ok(meta) = fs::symlink_metadata(target_base_dir) {
        if is_metadata_reparse_point(&meta) {
            return Err(ActionError::ImArchiveTargetInvalid {
                path: target_base_dir.display().to_string(),
                reason: "archive target base directory cannot be a symlink or reparse point"
                    .to_string(),
            });
        }
    }

    // Mandatory cross-drive check (Spec 09 §7.2 item 2).
    if fs_probe.is_same_volume(source_root, &planned_parent)? {
        return Err(ActionError::ImArchiveTargetInvalid {
            path: planned_canon,
            reason:
                "IM cold media archive target must reside on a different drive from source_root"
                    .to_string(),
        });
    }

    // Mandatory local fixed NTFS/exFAT check (Spec 09 §7.2 item 2).
    let fs_name = fs_probe.verify_archive_target_volume(&planned_parent)?;
    Ok((planned_parent, fs_name))
}

fn resolve_candidate_files_for_request(
    request: &ImArchiveRequest,
    source_root: &Path,
    effective_categories: &[ImArchiveMediaCategory],
    guard: &PathGuard,
) -> Result<(Vec<ImColdMediaCandidateFile>, Vec<String>), ActionError> {
    let now_ms = request.now_ms.unwrap_or_else(current_epoch_ms);
    if let Some(selected) = &request.selected_rel_paths {
        let mut files = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for raw_rel in selected {
            let matched = match classify_im_media_rel_path(request.app_kind, raw_rel) {
                ImWhitelistDecision::Allowed(m) => m,
                ImWhitelistDecision::Forbidden { reason }
                | ImWhitelistDecision::OutsideWhitelist { reason } => {
                    return Err(ActionError::ImArchiveTargetInvalid {
                        path: raw_rel.clone(),
                        reason,
                    });
                }
            };
            let key = matched.normalized_rel_path.to_ascii_lowercase();
            if !seen.insert(key) {
                continue;
            }
            if !effective_categories.contains(&matched.media_category) {
                return Err(ActionError::ImArchiveTargetInvalid {
                    path: matched.normalized_rel_path,
                    reason: format!(
                        "media category '{}' is not enabled in request.categories",
                        matched.media_category.as_str()
                    ),
                });
            }
            let full_path =
                verify_non_reparse_file_under_root(source_root, &matched.normalized_rel_path)?;
            let meta = fs::symlink_metadata(&full_path)?;
            let file_size = meta.len();
            if file_size < request.min_file_bytes {
                return Err(ActionError::ImArchiveTargetInvalid {
                    path: matched.normalized_rel_path,
                    reason: format!(
                        "file size {file_size} bytes is below min_file_bytes ({})",
                        request.min_file_bytes
                    ),
                });
            }
            let mtime_ms = system_time_to_unix_ms(meta.modified().ok());
            if !is_file_cold_enough(
                mtime_ms,
                matched.month_ym.as_deref(),
                request.min_age_days,
                now_ms,
            ) {
                return Err(ActionError::ImArchiveTargetInvalid {
                    path: matched.normalized_rel_path,
                    reason: format!(
                        "file does not satisfy min_age_days={} coldness gate",
                        request.min_age_days
                    ),
                });
            }
            let physical_bytes = physical_file_size(&full_path, file_size);
            files.push(ImColdMediaCandidateFile {
                rel_path: matched.normalized_rel_path,
                full_path,
                media_category: matched.media_category,
                month_ym: matched.month_ym,
                file_size,
                physical_bytes,
                mtime_ms,
            });
        }
        files.sort_by_key(|a| a.rel_path.to_ascii_lowercase());
        return Ok((files, Vec::new()));
    }

    let account = ImAccountRootInput {
        app_kind: request.app_kind,
        source_root: source_root.to_path_buf(),
        account_label: request.account_label.clone(),
        probe_source: None,
    };
    let disc = discover_im_cold_media_for_account(
        &account,
        guard,
        &ImColdMediaDiscoveryOptions {
            min_age_days: request.min_age_days,
            min_file_bytes: request.min_file_bytes,
            categories: effective_categories.to_vec(),
            now_ms: Some(now_ms),
            max_walk_depth: DEFAULT_IM_ARCHIVE_MAX_WALK_DEPTH,
        },
    )?;
    Ok((disc.files, disc.warnings))
}

fn inspect_im_blocking_processes(
    app_kind: ImArchiveAppKind,
    source_root: &Path,
    candidates: &[ImColdMediaCandidateFile],
    process_probe: &dyn ProcessNameProbe,
    lock_inspector: &dyn LockInspector,
    lock_options: &LockCheckOptions,
) -> Result<(Vec<LockingProcess>, bool), ActionError> {
    let mut by_pid: HashMap<u32, LockingProcess> = HashMap::new();

    // 1. Named process probe (`WeChat.exe` / `Weixin.exe` / `QQ.exe` etc.).
    let running = process_probe.find_running_processes(im_client_process_names(app_kind))?;
    for proc_info in running {
        by_pid
            .entry(proc_info.pid)
            .or_insert_with(|| LockingProcess {
                pid: proc_info.pid,
                process_start_time_100ns: 0,
                app_name: proc_info.exe_name.clone(),
                service_short_name: None,
                app_type: LockingAppType::MainWindow,
                session_id: 0,
                restartable: true,
                executable_path: None,
            });
    }

    // 2. Windows Restart Manager inspection across whitelisted candidate media files.
    let mut truncated = false;
    if !candidates.is_empty() {
        let mut inspect_paths: Vec<PathBuf> = Vec::with_capacity(candidates.len());
        let max_rm_files = lock_options.max_files.max(1);
        for candidate in candidates {
            if inspect_paths.len() >= max_rm_files {
                truncated = true;
                break;
            }
            inspect_paths.push(candidate.full_path.clone());
        }
        let report = lock_inspector.inspect_files(source_root, &inspect_paths, lock_options)?;
        if report.truncated {
            truncated = true;
        }
        for p in report.processes {
            by_pid.insert(p.pid, p);
        }
    } else if source_root.exists() {
        // Even if zero candidates exist right now, probe existing whitelisted entry roots only
        // (never touching DB directories).
        for sub in whitelisted_walk_entry_dirs(app_kind) {
            let dir = source_root.join(sub);
            if dir.is_dir() {
                let report = lock_inspector.inspect_path(&dir, lock_options)?;
                if report.truncated {
                    truncated = true;
                }
                for p in report.processes {
                    by_pid.insert(p.pid, p);
                }
            }
        }
    }

    let mut processes: Vec<LockingProcess> = by_pid.into_values().collect();
    processes.sort_by_key(|p| p.pid);
    Ok((processes, truncated))
}

enum SingleFileArchiveStep {
    VerifiedReadyToCommit {
        entry: ImArchiveEntryRecord,
        source_path: PathBuf,
        archive_path: PathBuf,
    },
    Failed {
        entry: ImArchiveEntryRecord,
        warning: Option<String>,
    },
    Skipped {
        warning: String,
    },
    Cancelled,
}

#[allow(clippy::too_many_arguments)]
fn copy_and_verify_single_media_file(
    app_kind: ImArchiveAppKind,
    batch_id: &str,
    source_root: &Path,
    candidate: &ImColdMediaCandidateFile,
    archive_full_path: &Path,
    min_age_days: u32,
    now_ms: i64,
    cancel: Option<&CancelToken>,
) -> SingleFileArchiveStep {
    // 1. Re-verify whitelist & non-reparse right before I/O (TOCTOU defense).
    let matched = match classify_im_media_rel_path(app_kind, &candidate.rel_path) {
        ImWhitelistDecision::Allowed(m) => m,
        ImWhitelistDecision::Forbidden { reason }
        | ImWhitelistDecision::OutsideWhitelist { reason } => {
            return SingleFileArchiveStep::Skipped {
                warning: format!(
                    "skipped '{}' before copy (whitelist re-check): {reason}",
                    candidate.rel_path
                ),
            };
        }
    };

    let source_path =
        match verify_non_reparse_file_under_root(source_root, &matched.normalized_rel_path) {
            Ok(p) => p,
            Err(err) => {
                return SingleFileArchiveStep::Skipped {
                    warning: format!(
                        "skipped '{}' before copy (non-reparse/containment check): {err}",
                        matched.normalized_rel_path
                    ),
                };
            }
        };

    let src_meta = match fs::symlink_metadata(&source_path) {
        Ok(m) => m,
        Err(err) => {
            return SingleFileArchiveStep::Failed {
                entry: failed_archive_entry(
                    batch_id,
                    candidate,
                    archive_full_path,
                    format!("stat source failed: {err}"),
                ),
                warning: Some(format!(
                    "stat source '{}' failed: {err}",
                    candidate.rel_path
                )),
            };
        }
    };
    let src_len = src_meta.len();
    let src_mtime = src_meta.modified().ok();
    let src_mtime_ms = system_time_to_unix_ms(src_mtime);

    if !is_file_cold_enough(
        src_mtime_ms,
        matched.month_ym.as_deref(),
        min_age_days,
        now_ms,
    ) {
        return SingleFileArchiveStep::Skipped {
            warning: format!(
                "skipped '{}' because mtime changed and no longer satisfies min_age_days={min_age_days}",
                candidate.rel_path
            ),
        };
    }

    let physical_bytes = physical_file_size(&source_path, src_len);

    // Refuse overwriting an unexpected existing archive target file.
    if fs::symlink_metadata(archive_full_path).is_ok() {
        return SingleFileArchiveStep::Failed {
            entry: failed_archive_entry(
                batch_id,
                candidate,
                archive_full_path,
                "archive destination file already exists".to_string(),
            ),
            warning: Some(format!(
                "refused to overwrite existing archive file '{}'",
                archive_full_path.display()
            )),
        };
    }

    if let Some(parent) = archive_full_path.parent() {
        if let Err(err) = fs::create_dir_all(parent) {
            return SingleFileArchiveStep::Failed {
                entry: failed_archive_entry(
                    batch_id,
                    candidate,
                    archive_full_path,
                    format!("create archive parent dir failed: {err}"),
                ),
                warning: Some(format!(
                    "create archive parent dir for '{}' failed: {err}",
                    candidate.rel_path
                )),
            };
        }
    }

    let tmp_path = sibling_temp_path(archive_full_path, "imarc");
    let src_sha256 = match stream_copy_and_hash(&source_path, &tmp_path, src_mtime, cancel) {
        Ok(hash) => hash,
        Err(StreamCopyError::Cancelled) => {
            let _ = fs::remove_file(&tmp_path);
            return SingleFileArchiveStep::Cancelled;
        }
        Err(StreamCopyError::Io(err)) => {
            let _ = fs::remove_file(&tmp_path);
            return SingleFileArchiveStep::Failed {
                entry: failed_archive_entry(
                    batch_id,
                    candidate,
                    archive_full_path,
                    format!("stream copy failed: {err}"),
                ),
                warning: Some(format!("copy '{}' failed: {err}", candidate.rel_path)),
            };
        }
    };

    // Place temp file at final archive path without overwriting.
    if let Err(err) = move_file_without_overwrite(&tmp_path, archive_full_path) {
        let _ = fs::remove_file(&tmp_path);
        return SingleFileArchiveStep::Failed {
            entry: failed_archive_entry(
                batch_id,
                candidate,
                archive_full_path,
                format!("finalize archive file failed: {err}"),
            ),
            warning: Some(format!(
                "finalize archive file '{}' failed: {err}",
                candidate.rel_path
            )),
        };
    }

    // Independently re-read destination file to compute destination SHA-256 (Spec 09 §7.2).
    let dst_sha256 = match compute_file_sha256(archive_full_path, cancel) {
        Ok(hash) => hash,
        Err(StreamCopyError::Cancelled) => {
            let _ = fs::remove_file(archive_full_path);
            return SingleFileArchiveStep::Cancelled;
        }
        Err(StreamCopyError::Io(err)) => {
            let _ = fs::remove_file(archive_full_path);
            return SingleFileArchiveStep::Failed {
                entry: failed_archive_entry(
                    batch_id,
                    candidate,
                    archive_full_path,
                    format!("destination SHA-256 read failed: {err}"),
                ),
                warning: Some(format!(
                    "re-hash destination '{}' failed: {err}",
                    candidate.rel_path
                )),
            };
        }
    };

    if !src_sha256.eq_ignore_ascii_case(&dst_sha256) {
        let _ = fs::remove_file(archive_full_path);
        return SingleFileArchiveStep::Failed {
            entry: failed_archive_entry(
                batch_id,
                candidate,
                archive_full_path,
                format!("SHA-256 mismatch (source={src_sha256}, archive={dst_sha256})"),
            ),
            warning: Some(format!(
                "SHA-256 verification mismatch for '{}'; source preserved",
                candidate.rel_path
            )),
        };
    }

    // Re-check source metadata did not change mid-copy before scheduling deletion.
    match fs::symlink_metadata(&source_path) {
        Ok(after_meta) => {
            let after_mtime_ms = system_time_to_unix_ms(after_meta.modified().ok());
            if after_meta.len() != src_len || after_mtime_ms != src_mtime_ms {
                let _ = fs::remove_file(archive_full_path);
                return SingleFileArchiveStep::Failed {
                    entry: failed_archive_entry(
                        batch_id,
                        candidate,
                        archive_full_path,
                        "source file changed during copy; archived copy discarded and source preserved"
                            .to_string(),
                    ),
                    warning: Some(format!(
                        "source file '{}' changed during copy; preserved intact",
                        candidate.rel_path
                    )),
                };
            }
        }
        Err(err) => {
            let _ = fs::remove_file(archive_full_path);
            return SingleFileArchiveStep::Failed {
                entry: failed_archive_entry(
                    batch_id,
                    candidate,
                    archive_full_path,
                    format!("post-copy source stat failed: {err}"),
                ),
                warning: Some(format!(
                    "post-copy stat for '{}' failed: {err}",
                    candidate.rel_path
                )),
            };
        }
    }

    SingleFileArchiveStep::VerifiedReadyToCommit {
        entry: ImArchiveEntryRecord {
            batch_id: batch_id.to_string(),
            rel_path: matched.normalized_rel_path,
            media_category: matched.media_category,
            orig_full_path: normalize_display_path(&source_path),
            archive_full_path: normalize_display_path(archive_full_path),
            file_size: src_len,
            physical_bytes,
            mtime_ms: src_mtime_ms,
            sha256: src_sha256,
            status: ImArchiveEntryStatus::Archived,
            error_note: None,
        },
        source_path,
        archive_path: archive_full_path.to_path_buf(),
    }
}

/// Commits one bounded (`<= 128` files) sub-batch to SQLite + atomic `manifest.json`, then
/// removes the verified source files. If removing a source file fails, compensates by deleting its
/// freshly copied archive file and updating its ledger status to `failed` so `archived_bytes`
/// never overstates released source space.
#[allow(clippy::too_many_arguments)]
fn flush_archive_sub_batch(
    store: &mut ImArchiveLedgerStore,
    batch_id: &str,
    pending_entries: &mut Vec<ImArchiveEntryRecord>,
    pending_deletes: &mut Vec<(usize, PathBuf, PathBuf)>,
    committed_entries_cache: &mut Vec<ImArchiveEntryRecord>,
    manifest_path: &Path,
    account_hash8: &str,
    now_ms: Option<i64>,
) -> Result<(ImArchiveBatchRecord, Vec<String>), ActionError> {
    let mut warnings = Vec::new();
    let mut updated_batch = store.commit_archive_sub_batch(batch_id, pending_entries, now_ms)?;

    let cache_start = committed_entries_cache.len();
    committed_entries_cache.extend(pending_entries.iter().cloned());
    write_manifest_snapshot(
        manifest_path,
        &updated_batch,
        account_hash8,
        committed_entries_cache,
    )?;

    // Now delete verified source files ONLY AFTER SQLite + manifest commit succeeded.
    let mut compensation_updates: Vec<ImArchiveEntryRecord> = Vec::new();
    for (local_idx, source_path, archive_path) in pending_deletes.drain(..) {
        if let Err(err) = remove_source_file_safely(&source_path) {
            let _ = fs::remove_file(&archive_path);
            let mut failed_entry = pending_entries[local_idx].clone();
            failed_entry.status = ImArchiveEntryStatus::Failed;
            failed_entry.error_note = Some(format!(
                "source deletion failed after copy ({err}); archive copy removed to keep accounting honest"
            ));
            warnings.push(format!(
                "failed to remove archived source '{}': {err}",
                source_path.display()
            ));
            committed_entries_cache[cache_start + local_idx] = failed_entry.clone();
            compensation_updates.push(failed_entry);
        }
    }

    if !compensation_updates.is_empty() {
        updated_batch = store.commit_archive_sub_batch(batch_id, &compensation_updates, now_ms)?;
        write_manifest_snapshot(
            manifest_path,
            &updated_batch,
            account_hash8,
            committed_entries_cache,
        )?;
    }

    pending_entries.clear();
    Ok((updated_batch, warnings))
}

fn remove_source_file_safely(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            // Clear read-only attribute if set on user media files, then retry once.
            if let Ok(meta) = fs::symlink_metadata(path) {
                let mut perms = meta.permissions();
                if perms.readonly() {
                    #[allow(clippy::permissions_set_readonly_false)]
                    perms.set_readonly(false);
                    let _ = fs::set_permissions(path, perms);
                    return fs::remove_file(path);
                }
            }
            Err(err)
        }
        Err(err) => Err(err),
    }
}

enum SingleFileRestoreStep {
    Restored,
    SkippedConflict { reason: String },
    Failed { reason: String },
    Cancelled,
}

fn restore_single_media_file(
    source_root: &Path,
    entry: &ImArchiveEntryRecord,
    cancel: Option<&CancelToken>,
) -> SingleFileRestoreStep {
    let orig_path = PathBuf::from(&entry.orig_full_path);
    let archive_path = PathBuf::from(&entry.archive_full_path);

    // 1. Collision check BEFORE doing any copy work (never overwrite newly received user files).
    if fs::symlink_metadata(&orig_path).is_ok() {
        return SingleFileRestoreStep::SkippedConflict {
            reason: "原路径已存在文件，已跳过以避免覆盖新数据".to_string(),
        };
    }

    // 2. Verify archived copy exists, is a regular non-reparse file, and matches persisted SHA-256.
    let arc_meta = match fs::symlink_metadata(&archive_path) {
        Ok(m) => m,
        Err(err) => {
            return SingleFileRestoreStep::Failed {
                reason: format!("归档文件缺失或无法访问: {err}"),
            };
        }
    };
    if !arc_meta.is_file() || is_metadata_reparse_point(&arc_meta) {
        return SingleFileRestoreStep::Failed {
            reason: "归档路径不是常规文件或是重解析点，已拒绝恢复".to_string(),
        };
    }

    let actual_archive_sha = match compute_file_sha256(&archive_path, cancel) {
        Ok(h) => h,
        Err(StreamCopyError::Cancelled) => return SingleFileRestoreStep::Cancelled,
        Err(StreamCopyError::Io(err)) => {
            return SingleFileRestoreStep::Failed {
                reason: format!("读取归档文件计算 SHA-256 失败: {err}"),
            };
        }
    };
    if !actual_archive_sha.eq_ignore_ascii_case(&entry.sha256) {
        return SingleFileRestoreStep::Failed {
            reason: format!(
                "归档文件 SHA-256 校验不匹配（预期 {}, 实际 {actual_archive_sha}），已拒绝恢复损坏文件",
                entry.sha256
            ),
        };
    }

    // 3. Ensure every existing ancestor under `source_root` is non-reparse, then create missing parents.
    if let Err(err) = ensure_non_reparse_restore_parents(source_root, &entry.rel_path) {
        return SingleFileRestoreStep::Failed {
            reason: format!("恢复父目录校验或创建失败: {err}"),
        };
    }

    // 4. Stream-copy to sibling temp file, restore mtime, re-verify SHA-256, and place atomically
    //    WITHOUT overwrite.
    let tmp_path = sibling_temp_path(&orig_path, "imrst");
    let restore_mtime = unix_ms_to_system_time(entry.mtime_ms);
    if let Err(err) = stream_copy_and_hash(&archive_path, &tmp_path, restore_mtime, cancel) {
        let _ = fs::remove_file(&tmp_path);
        return match err {
            StreamCopyError::Cancelled => SingleFileRestoreStep::Cancelled,
            StreamCopyError::Io(io_err) => SingleFileRestoreStep::Failed {
                reason: format!("复制归档文件回原盘失败: {io_err}"),
            },
        };
    }

    let restored_sha = match compute_file_sha256(&tmp_path, cancel) {
        Ok(h) => h,
        Err(StreamCopyError::Cancelled) => {
            let _ = fs::remove_file(&tmp_path);
            return SingleFileRestoreStep::Cancelled;
        }
        Err(StreamCopyError::Io(err)) => {
            let _ = fs::remove_file(&tmp_path);
            return SingleFileRestoreStep::Failed {
                reason: format!("复核恢复文件 SHA-256 失败: {err}"),
            };
        }
    };
    if !restored_sha.eq_ignore_ascii_case(&entry.sha256) {
        let _ = fs::remove_file(&tmp_path);
        return SingleFileRestoreStep::Failed {
            reason: format!(
                "恢复写入后的文件 SHA-256 不一致（预期 {}, 实际 {restored_sha}）",
                entry.sha256
            ),
        };
    }

    match move_file_without_overwrite(&tmp_path, &orig_path) {
        Ok(()) => SingleFileRestoreStep::Restored,
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp_path);
            SingleFileRestoreStep::SkippedConflict {
                reason: "原路径已存在文件，已跳过以避免覆盖新数据".to_string(),
            }
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            SingleFileRestoreStep::Failed {
                reason: format!("放置恢复文件至原路径失败: {err}"),
            }
        }
    }
}

fn validate_restore_entry_paths(
    app_kind: ImArchiveAppKind,
    source_root_canon: &str,
    archive_root_canon: &str,
    entry: &ImArchiveEntryRecord,
    guard: &PathGuard,
) -> Result<(), ActionError> {
    let matched = match classify_im_media_rel_path(app_kind, &entry.rel_path) {
        ImWhitelistDecision::Allowed(m) => m,
        ImWhitelistDecision::Forbidden { reason }
        | ImWhitelistDecision::OutsideWhitelist { reason } => {
            return Err(ActionError::ImArchiveTargetInvalid {
                path: entry.rel_path.clone(),
                reason: format!("ledger entry violates IM whitelist: {reason}"),
            });
        }
    };
    let expected_orig = PathBuf::from(source_root_canon).join(&matched.normalized_rel_path);
    let expected_orig_canon = canonicalize_action_path(&path_to_utf8(&expected_orig)?)?;
    let actual_orig_canon = canonicalize_action_path(&entry.orig_full_path)?;
    if !actual_orig_canon.eq_ignore_ascii_case(&expected_orig_canon) {
        return Err(ActionError::ImArchiveTargetInvalid {
            path: entry.orig_full_path.clone(),
            reason: format!(
                "ledger orig_full_path does not match source_root + rel_path (expected '{expected_orig_canon}')"
            ),
        });
    }
    guard.ensure_delete_allowed(&expected_orig_canon)?;

    let actual_archive_canon = canonicalize_action_path(&entry.archive_full_path)?;
    if !is_exact_or_under(&actual_archive_canon, archive_root_canon)
        || actual_archive_canon.eq_ignore_ascii_case(archive_root_canon)
    {
        return Err(ActionError::ImArchiveTargetInvalid {
            path: entry.archive_full_path.clone(),
            reason: format!("ledger archive_full_path escapes archive_root '{archive_root_canon}'"),
        });
    }
    Ok(())
}

fn cleanup_verified_archive_copies(
    archive_root: &Path,
    archive_files: &mut Vec<PathBuf>,
    warnings: &mut Vec<String>,
) -> u64 {
    let mut removed: u64 = 0;
    for path in archive_files.drain(..) {
        match fs::remove_file(&path) {
            Ok(()) => {
                removed = removed.saturating_add(1);
                prune_empty_dirs_up_to(path.parent(), archive_root);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                warnings.push(format!(
                    "failed to remove verified archive copy '{}': {err}",
                    path.display()
                ));
            }
        }
    }
    removed
}

fn prune_empty_dirs_up_to(start: Option<&Path>, stop_root: &Path) {
    let Ok(stop_canon) = path_to_utf8(stop_root).and_then(|s| canonicalize_action_path(&s)) else {
        return;
    };
    let mut current = start.map(Path::to_path_buf);
    while let Some(dir) = current {
        let Ok(cur_canon) = path_to_utf8(&dir).and_then(|s| canonicalize_action_path(&s)) else {
            break;
        };
        if cur_canon.eq_ignore_ascii_case(&stop_canon)
            || !is_exact_or_under(&cur_canon, &stop_canon)
        {
            break;
        }
        if fs::remove_dir(&dir).is_err() {
            break;
        }
        current = dir.parent().map(Path::to_path_buf);
    }
}

fn write_manifest_snapshot(
    manifest_path: &Path,
    batch: &ImArchiveBatchRecord,
    account_hash8: &str,
    entries: &[ImArchiveEntryRecord],
) -> Result<(), ActionError> {
    let manifest = ImArchiveManifest {
        schema_version: IM_ARCHIVE_MANIFEST_SCHEMA_VERSION,
        batch_id: batch.batch_id.clone(),
        app_kind: batch.app_kind,
        account_label: batch.account_label.clone(),
        account_hash8: account_hash8.to_string(),
        source_root: batch.source_root.clone(),
        archive_root: batch.archive_root.clone(),
        min_age_days: batch.min_age_days,
        status: batch.status,
        total_files: batch.total_files,
        archived_files: batch.archived_files,
        restored_files: batch.restored_files,
        failed_files: batch.failed_files,
        archived_bytes: batch.archived_bytes,
        created_at_ms: batch.created_at_ms,
        updated_at_ms: batch.updated_at_ms,
        entries: entries.iter().map(ImArchiveManifestEntry::from).collect(),
    };
    let json =
        serde_json::to_string_pretty(&manifest).map_err(|err| ActionError::CorruptedData {
            message: format!("failed to serialize IM archive manifest: {err}"),
        })?;
    atomic_write_text_file(manifest_path, &json)
}

fn atomic_write_text_file(path: &Path, content: &str) -> Result<(), ActionError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = sibling_temp_path(path, "manifest");
    {
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
    }
    if let Err(err) = replace_file_atomically(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(ActionError::Io(err));
    }
    Ok(())
}

fn replace_file_atomically(tmp: &Path, target: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };
        let src_w = to_wide_null(tmp);
        let dst_w = to_wide_null(target);
        // SAFETY: Both buffers are NUL-terminated UTF-16 paths.
        unsafe {
            MoveFileExW(
                PCWSTR(src_w.as_ptr()),
                PCWSTR(dst_w.as_ptr()),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
            .map_err(|e| io::Error::from_raw_os_error(e.code().0))
        }
    }
    #[cfg(not(windows))]
    {
        fs::rename(tmp, target)
    }
}

fn move_file_without_overwrite(tmp: &Path, target: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS};
        use windows::Win32::Storage::FileSystem::{MoveFileExW, MOVE_FILE_FLAGS};

        let src_w = to_wide_null(tmp);
        let dst_w = to_wide_null(target);
        // SAFETY: Both buffers are NUL-terminated UTF-16 paths; flags=0 forbids replacing an existing destination.
        match unsafe {
            MoveFileExW(
                PCWSTR(src_w.as_ptr()),
                PCWSTR(dst_w.as_ptr()),
                MOVE_FILE_FLAGS(0),
            )
        } {
            Ok(()) => Ok(()),
            Err(err) => {
                let win32 = (err.code().0 as u32) & 0xFFFF;
                if win32 == ERROR_ALREADY_EXISTS.0 || win32 == ERROR_FILE_EXISTS.0 {
                    Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "destination file already exists",
                    ))
                } else {
                    Err(io::Error::from_raw_os_error(err.code().0))
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        fs::hard_link(tmp, target)?;
        let _ = fs::remove_file(tmp);
        Ok(())
    }
}

#[cfg(windows)]
fn to_wide_null(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn resolve_non_reparse_subpath(root: &Path, rel: &str) -> Option<PathBuf> {
    let mut current = root.to_path_buf();
    for seg in rel.split(['\\', '/']) {
        if seg.is_empty() || seg == "." || seg == ".." {
            return None;
        }
        current.push(seg);
        let meta = fs::symlink_metadata(&current).ok()?;
        if !meta.is_dir() || is_metadata_reparse_point(&meta) {
            return None;
        }
    }
    Some(current)
}

fn verify_non_reparse_file_under_root(
    source_root: &Path,
    normalized_rel_path: &str,
) -> Result<PathBuf, ActionError> {
    let mut current = source_root.to_path_buf();
    let segments: Vec<&str> = normalized_rel_path.split('\\').collect();
    if segments.is_empty() {
        return Err(ActionError::ImArchiveTargetInvalid {
            path: normalized_rel_path.to_string(),
            reason: "empty relative path".to_string(),
        });
    }

    for (idx, seg) in segments.iter().enumerate() {
        current.push(seg);
        let meta = fs::symlink_metadata(&current).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                ActionError::PathNotFound {
                    path: current.clone(),
                }
            } else {
                ActionError::Io(err)
            }
        })?;
        if is_metadata_reparse_point(&meta) {
            return Err(ActionError::ImArchiveTargetInvalid {
                path: current.display().to_string(),
                reason: "reparse points / symlinks are strictly forbidden inside IM archive paths"
                    .to_string(),
            });
        }
        let is_last = idx + 1 == segments.len();
        if is_last {
            if !meta.is_file() {
                return Err(ActionError::ImArchiveTargetInvalid {
                    path: current.display().to_string(),
                    reason: "target entry is not a regular file".to_string(),
                });
            }
        } else if !meta.is_dir() {
            return Err(ActionError::ImArchiveTargetInvalid {
                path: current.display().to_string(),
                reason: "intermediate path segment is not a directory".to_string(),
            });
        }
    }

    // Confirm real resolved path stays strictly inside `source_root`.
    let root_real = resolve_real_path_if_exists(source_root)?;
    let file_real = resolve_real_path_if_exists(&current)?;
    if let (Some(r_path), Some(f_path)) = (root_real, file_real) {
        let r = canonicalize_action_path(&path_to_utf8(&r_path)?)?;
        let f = canonicalize_action_path(&path_to_utf8(&f_path)?)?;
        if !is_exact_or_under(&f, &r) || f.eq_ignore_ascii_case(&r) {
            return Err(ActionError::ImArchiveTargetInvalid {
                path: current.display().to_string(),
                reason: format!("resolved real path '{f}' escapes IM source root '{r}'"),
            });
        }
    }

    Ok(current)
}

fn ensure_non_reparse_restore_parents(
    source_root: &Path,
    normalized_rel_path: &str,
) -> Result<(), ActionError> {
    let segments: Vec<&str> = normalized_rel_path.split('\\').collect();
    let mut current = source_root.to_path_buf();
    for seg in segments.iter().take(segments.len().saturating_sub(1)) {
        current.push(seg);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if !meta.is_dir() || is_metadata_reparse_point(&meta) {
                    return Err(ActionError::ImArchiveTargetInvalid {
                        path: current.display().to_string(),
                        reason: "restore parent directory is a reparse point or non-directory"
                            .to_string(),
                    });
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&current)?;
            }
            Err(err) => return Err(ActionError::Io(err)),
        }
    }
    Ok(())
}

enum StreamCopyError {
    Cancelled,
    Io(io::Error),
}

fn stream_copy_and_hash(
    src: &Path,
    dst_tmp: &Path,
    preserve_mtime: Option<SystemTime>,
    cancel: Option<&CancelToken>,
) -> Result<String, StreamCopyError> {
    let mut reader = File::open(src).map_err(StreamCopyError::Io)?;
    let mut writer = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst_tmp)
        .map_err(StreamCopyError::Io)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; STREAM_BUFFER_BYTES];

    loop {
        if is_cancelled(cancel) {
            return Err(StreamCopyError::Cancelled);
        }
        let n = reader.read(&mut buf).map_err(StreamCopyError::Io)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        writer.write_all(&buf[..n]).map_err(StreamCopyError::Io)?;
    }

    writer.flush().map_err(StreamCopyError::Io)?;
    if let Some(mtime) = preserve_mtime {
        let _ = writer.set_modified(mtime);
    }
    writer.sync_all().map_err(StreamCopyError::Io)?;
    Ok(encode_hex_lower(&hasher.finalize()))
}

fn compute_file_sha256(
    path: &Path,
    cancel: Option<&CancelToken>,
) -> Result<String, StreamCopyError> {
    let mut reader = File::open(path).map_err(StreamCopyError::Io)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; STREAM_BUFFER_BYTES];
    loop {
        if is_cancelled(cancel) {
            return Err(StreamCopyError::Cancelled);
        }
        let n = reader.read(&mut buf).map_err(StreamCopyError::Io)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(encode_hex_lower(&hasher.finalize()))
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn sibling_temp_path(target: &Path, tag: &str) -> PathBuf {
    let seq = IM_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_name = format!(
        ".{file_name}.diskpulse_{tag}_{}_{seq}.tmp",
        std::process::id()
    );
    match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    }
}

fn failed_archive_entry(
    batch_id: &str,
    candidate: &ImColdMediaCandidateFile,
    archive_full_path: &Path,
    reason: String,
) -> ImArchiveEntryRecord {
    ImArchiveEntryRecord {
        batch_id: batch_id.to_string(),
        rel_path: candidate.rel_path.clone(),
        media_category: candidate.media_category,
        orig_full_path: normalize_display_path(&candidate.full_path),
        archive_full_path: normalize_display_path(archive_full_path),
        file_size: candidate.file_size,
        physical_bytes: candidate.physical_bytes,
        mtime_ms: candidate.mtime_ms,
        sha256: String::new(),
        status: ImArchiveEntryStatus::Failed,
        error_note: Some(reason),
    }
}

fn system_time_to_unix_ms(ts: Option<SystemTime>) -> i64 {
    let Some(t) = ts else {
        return 0;
    };
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}

fn unix_ms_to_system_time(ms: i64) -> Option<SystemTime> {
    if ms <= 0 {
        return None;
    }
    UNIX_EPOCH.checked_add(Duration::from_millis(ms as u64))
}

fn format_epoch_ms_as_yyyy_mm(ms: i64) -> String {
    if ms <= 0 {
        return "unknown".to_string();
    }
    let days = ms / MILLIS_PER_DAY;
    let (year, month, _) = civil_from_days(days);
    format!("{year:04}-{month:02}")
}

/// Howard Hinnant's civil-from-days algorithm (UTC).
fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = mp + if mp < 10 { 3 } else { -9 }; // [1, 12]
    let year = y + if m <= 2 { 1 } else { 0 };
    (year as i32, m as u32, d as u32)
}

fn compute_percent(
    bytes_done: u64,
    bytes_total: u64,
    files_done: u64,
    files_total: u64,
) -> Option<u8> {
    if let Some(pct) = bytes_done
        .min(bytes_total)
        .saturating_mul(100)
        .checked_div(bytes_total)
    {
        Some(pct as u8)
    } else if let Some(pct) = files_done
        .min(files_total)
        .saturating_mul(100)
        .checked_div(files_total)
    {
        Some(pct as u8)
    } else {
        Some(100)
    }
}

fn is_cancelled(cancel: Option<&CancelToken>) -> bool {
    cancel.is_some_and(CancelToken::is_cancelled)
}

fn path_to_utf8(path: &Path) -> Result<String, ActionError> {
    // Reject empty or NUL paths cleanly.
    if path.as_os_str().is_empty() || path.components().next() == Some(Component::CurDir) {
        return Err(ActionError::InvalidPath {
            path: path.display().to_string(),
            reason: "path must be a non-empty absolute path".to_string(),
        });
    }
    path.to_str()
        .map(ToString::to_string)
        .ok_or_else(|| ActionError::InvalidPath {
            path: path.display().to_string(),
            reason: "path is not valid UTF-8".to_string(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    use core_protocol::UserContext;

    use crate::audit::{AuditActionType, AuditLogFilter, AuditLogStore};
    use crate::config_relocate::{MockProcessNameProbe, RunningProcessInfo};
    use crate::quarantine::{MockVolumeProbe, VolumeCandidate};
    use crate::restart_manager::MockLockInspector;

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TestSandbox {
        root: PathBuf,
    }

    impl TestSandbox {
        fn new(label: &str) -> Self {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "diskpulse_im_archive_test_{label}_{}_{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).expect("create test sandbox");
            Self { root }
        }

        fn path(&self) -> &Path {
            &self.root
        }
    }

    impl Drop for TestSandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn make_test_guard(sandbox: &Path) -> PathGuard {
        let profile = sandbox.join("Users").join("Alice");
        let local_app_data = profile.join("AppData").join("Local");
        let ctx = UserContext {
            user_sid: "S-1-5-21-100-200-300-1001".to_string(),
            user_profile: profile.to_string_lossy().into_owned(),
            local_app_data: local_app_data.to_string_lossy().into_owned(),
            username: Some("Alice".to_string()),
            user_env_overrides: BTreeMap::new(),
        };
        PathGuard::from_user_context(&ctx)
    }

    fn write_file_with_mtime(path: &Path, content: &[u8], mtime_ms: i64) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        let mut f = File::create(path).expect("create file");
        f.write_all(content).expect("write content");
        if let Some(ts) = unix_ms_to_system_time(mtime_ms) {
            f.set_modified(ts).expect("set mtime");
        }
        f.sync_all().expect("sync file");
    }

    fn make_volume_probe_for(path: &Path, available_bytes: u64) -> MockVolumeProbe {
        let drive = path
            .to_string_lossy()
            .chars()
            .next()
            .map(|c| format!("{}:", c.to_ascii_uppercase()))
            .unwrap_or_else(|| "C:".to_string());
        MockVolumeProbe::new(vec![
            VolumeCandidate::fixed(&drive, available_bytes),
            VolumeCandidate::fixed("D:", available_bytes),
        ])
    }

    // ------------------------------------------------------------------------
    // 1. Whitelist & Hardcoded DB/Config Denylist Tests (All 4 IM Clients)
    // ------------------------------------------------------------------------

    #[test]
    fn wechat_v3_whitelist_and_db_forbidden_zones() {
        // Allowed subtrees
        let v = classify_im_media_rel_path(
            ImArchiveAppKind::WechatV3,
            r"FileStorage\Video\2025-01\clip.mp4",
        );
        assert_eq!(
            v.as_allowed(),
            Some(&ImWhitelistMatch {
                normalized_rel_path: r"FileStorage\Video\2025-01\clip.mp4".to_string(),
                media_category: ImArchiveMediaCategory::Video,
                month_ym: Some("2025-01".to_string()),
            })
        );

        let f = classify_im_media_rel_path(
            ImArchiveAppKind::WechatV3,
            r"FileStorage\File\2024-11\report.pdf",
        );
        assert_eq!(
            f.as_allowed().map(|m| m.media_category),
            Some(ImArchiveMediaCategory::File)
        );

        let i = classify_im_media_rel_path(
            ImArchiveAppKind::WechatV3,
            r"FileStorage\Image\2024-08\photo.dat",
        );
        assert_eq!(
            i.as_allowed().map(|m| m.media_category),
            Some(ImArchiveMediaCategory::Image)
        );

        let ma = classify_im_media_rel_path(
            ImArchiveAppKind::WechatV3,
            r"FileStorage\MsgAttach\abc123def\Video\2025-02\sub\demo.mp4",
        );
        assert_eq!(
            ma.as_allowed()
                .map(|m| (m.media_category, m.month_ym.as_deref())),
            Some((ImArchiveMediaCategory::Video, Some("2025-02")))
        );

        // Hardcoded forbidden zones (DB, config, Msg, All Users, Applet, CustomEmotion, Fav, Sns)
        for forbidden in [
            r"Msg\MicroMsg.db",
            r"Msg\Multi\MSG0.db",
            r"Msg\Multi\MSG0.db-wal",
            r"Config\AccInfo.dat",
            r"All Users\config\3ebffe94.ini",
            r"Applet\wx123\pkg.wxapkg",
            r"FileStorage\CustomEmotion\emo1.gif",
            r"FileStorage\Fav\fav.dat",
            r"FileStorage\Sns\2025-01\moment.jpg",
            r"FileStorage\Video\2025-01\sneaky.db",
            r"FileStorage\Video\2025-01\sneaky.db-shm",
            r"FileStorage\File\2025-01\settings.ini",
            r"FileStorage\File\2025-01\app.cfg",
            r"FileStorage\Video\2025-01\..\Msg\MSG0.db",
            r"FileStorage\MsgAttach\abc\Thumb\2025-01\x.jpg",
        ] {
            let res = classify_im_media_rel_path(ImArchiveAppKind::WechatV3, forbidden);
            assert!(
                res.as_allowed().is_none(),
                "WeChat 3.x must reject '{forbidden}', got {res:?}"
            );
        }
        assert!(
            classify_im_media_rel_path(ImArchiveAppKind::WechatV3, r"Msg\MSG0.db").is_forbidden()
        );
        assert!(classify_im_media_rel_path(
            ImArchiveAppKind::WechatV3,
            r"FileStorage\Video\2025-01\sneaky.db-wal"
        )
        .is_forbidden());

        // Missing YYYY-MM is outside whitelist
        assert!(classify_im_media_rel_path(
            ImArchiveAppKind::WechatV3,
            r"FileStorage\Video\clip.mp4"
        )
        .as_allowed()
        .is_none());
    }

    #[test]
    fn wechat_v4_whitelist_and_db_forbidden_zones() {
        let v =
            classify_im_media_rel_path(ImArchiveAppKind::WechatV4, r"msg\video\2025-03\clip.mp4");
        assert_eq!(
            v.as_allowed()
                .map(|m| (m.media_category, m.month_ym.as_deref())),
            Some((ImArchiveMediaCategory::Video, Some("2025-03")))
        );

        let f =
            classify_im_media_rel_path(ImArchiveAppKind::WechatV4, r"msg\file\2025-02\slides.pptx");
        assert_eq!(
            f.as_allowed().map(|m| m.media_category),
            Some(ImArchiveMediaCategory::File)
        );

        let a = classify_im_media_rel_path(
            ImArchiveAppKind::WechatV4,
            r"msg\attach\hash01\2025-01\File\archive.zip",
        );
        assert_eq!(
            a.as_allowed()
                .map(|m| (m.media_category, m.month_ym.as_deref())),
            Some((ImArchiveMediaCategory::File, Some("2025-01")))
        );

        for forbidden in [
            r"db_storage\message\message_0.db",
            r"db_storage\contact\contact.sqlite",
            r"all_users\config\global.ini",
            r"config\account.cfg",
            r"msg\video\2025-01\bad.sqlite-wal",
            r"msg\video\2025-01\bad.db",
            r"msg\db\index.dat",
        ] {
            let res = classify_im_media_rel_path(ImArchiveAppKind::WechatV4, forbidden);
            assert!(
                res.is_forbidden(),
                "WeChat 4.0 must mark '{forbidden}' as Forbidden, got {res:?}"
            );
        }
    }

    #[test]
    fn ntqq_and_legacy_qq_whitelist_and_db_forbidden_zones() {
        // NTQQ allowed
        assert_eq!(
            classify_im_media_rel_path(
                ImArchiveAppKind::Ntqq,
                r"nt_qq\nt_data\Video\2025-01\v.mp4"
            )
            .as_allowed()
            .map(|m| m.media_category),
            Some(ImArchiveMediaCategory::Video)
        );
        assert_eq!(
            classify_im_media_rel_path(
                ImArchiveAppKind::Ntqq,
                r"nt_qq\nt_data\File\2025-01\doc.pdf"
            )
            .as_allowed()
            .map(|m| m.media_category),
            Some(ImArchiveMediaCategory::File)
        );
        assert_eq!(
            classify_im_media_rel_path(
                ImArchiveAppKind::Ntqq,
                r"nt_qq\nt_data\Pic\2025-01\Ori\pic.jpg"
            )
            .as_allowed()
            .map(|m| m.media_category),
            Some(ImArchiveMediaCategory::Image)
        );

        // NTQQ rejected (Thumb, nt_db, Registry2.0.db, Msg3.0.db, Audio, Config*)
        for rejected in [
            r"nt_qq\nt_data\Pic\2025-01\Thumb\pic.jpg",
            r"nt_qq\nt_db\nt_msg.db",
            r"nt_db\nt_msg.db-wal",
            r"Registry2.0.db",
            r"Msg3.0.db",
            r"Audio\voice.amr",
            r"ConfigData\user.dat",
            r"nt_qq\nt_data\File\2025-01\Msg3.0.db",
        ] {
            assert!(
                classify_im_media_rel_path(ImArchiveAppKind::Ntqq, rejected)
                    .as_allowed()
                    .is_none(),
                "NTQQ must reject '{rejected}'"
            );
        }

        // Legacy QQ allowed
        assert_eq!(
            classify_im_media_rel_path(ImArchiveAppKind::QqLegacy, r"FileRecv\setup.zip")
                .as_allowed()
                .map(|m| (m.media_category, m.month_ym.clone())),
            Some((ImArchiveMediaCategory::File, None))
        );
        assert_eq!(
            classify_im_media_rel_path(ImArchiveAppKind::QqLegacy, r"Video\2024-10\clip.mp4")
                .as_allowed()
                .map(|m| (m.media_category, m.month_ym.as_deref())),
            Some((ImArchiveMediaCategory::Video, Some("2024-10")))
        );

        // Legacy QQ rejected
        for rejected in [
            r"Msg3.0.db",
            r"Registry2.0.db",
            r"Audio\123.silk",
            r"Config\setting.ini",
            r"Image\Group2\abc.jpg",
            r"FileRecv\Msg3.0.db",
        ] {
            assert!(
                classify_im_media_rel_path(ImArchiveAppKind::QqLegacy, rejected)
                    .as_allowed()
                    .is_none(),
                "Legacy QQ must reject '{rejected}'"
            );
        }
    }

    // ------------------------------------------------------------------------
    // 2. Coldness Dual Gate (mtime + YYYY-MM)
    // ------------------------------------------------------------------------

    #[test]
    fn coldness_gate_enforces_both_mtime_and_yyyy_mm_directory() {
        // Now = 2026-06-15T00:00:00Z
        let now_ms = days_from_civil(2026, 6, 15) * MILLIS_PER_DAY;
        let old_mtime = days_from_civil(2025, 12, 10) * MILLIS_PER_DAY;
        let recent_mtime = days_from_civil(2026, 5, 20) * MILLIS_PER_DAY;
        let future_mtime = now_ms + MILLIS_PER_DAY;

        // Both old mtime and old month -> allowed for 90 days
        assert!(is_file_cold_enough(old_mtime, Some("2025-12"), 90, now_ms));
        // Old mtime inside a recent month folder (e.g. forwarded old file in 2026-05) -> rejected!
        assert!(!is_file_cold_enough(old_mtime, Some("2026-05"), 90, now_ms));
        // Recent mtime inside an old month folder -> rejected!
        assert!(!is_file_cold_enough(
            recent_mtime,
            Some("2025-12"),
            90,
            now_ms
        ));
        // Future timestamp -> always rejected!
        assert!(!is_file_cold_enough(
            future_mtime,
            Some("2025-12"),
            0,
            now_ms
        ));
        // min_age_days = 0 allows current-month files with non-future mtime
        assert!(is_file_cold_enough(
            recent_mtime,
            Some("2026-05"),
            0,
            now_ms
        ));
    }

    // ------------------------------------------------------------------------
    // 3. Discovery, Client-Closed Gate, Cross-Drive & Filesystem Gates
    // ------------------------------------------------------------------------

    #[test]
    fn discovery_skips_db_config_recent_small_and_unchecked_categories() {
        let sb = TestSandbox::new("discovery");
        let guard = make_test_guard(sb.path());
        let account_root = sb.path().join("WeChat Files").join("wxid_alice_12345678");
        let now_ms = days_from_civil(2026, 6, 15) * MILLIS_PER_DAY;
        let cold_mtime = days_from_civil(2025, 11, 10) * MILLIS_PER_DAY;
        let recent_mtime = days_from_civil(2026, 6, 1) * MILLIS_PER_DAY;

        // Cold eligible video + file
        write_file_with_mtime(
            &account_root.join(r"FileStorage\Video\2025-11\old.mp4"),
            &vec![b'V'; 2048],
            cold_mtime,
        );
        write_file_with_mtime(
            &account_root.join(r"FileStorage\File\2025-11\old.pdf"),
            &vec![b'F'; 4096],
            cold_mtime,
        );
        // Cold image (unchecked by default)
        write_file_with_mtime(
            &account_root.join(r"FileStorage\Image\2025-11\enc.dat"),
            &vec![b'I'; 3000],
            cold_mtime,
        );
        // Too recent video
        write_file_with_mtime(
            &account_root.join(r"FileStorage\Video\2026-06\new.mp4"),
            &vec![b'N'; 2048],
            recent_mtime,
        );
        // Too small file
        write_file_with_mtime(
            &account_root.join(r"FileStorage\File\2025-11\tiny.txt"),
            b"tiny",
            cold_mtime,
        );
        // Forbidden DB in Msg and even sneaky DB inside Video folder
        write_file_with_mtime(
            &account_root.join(r"Msg\MicroMsg.db"),
            &vec![b'D'; 8192],
            cold_mtime,
        );
        write_file_with_mtime(
            &account_root.join(r"FileStorage\Video\2025-11\sneaky.db"),
            &vec![b'D'; 8192],
            cold_mtime,
        );

        let disc = discover_im_cold_media_for_account(
            &ImAccountRootInput {
                app_kind: ImArchiveAppKind::WechatV3,
                source_root: account_root,
                account_label: None,
                probe_source: Some("test".to_string()),
            },
            &guard,
            &ImColdMediaDiscoveryOptions {
                min_age_days: 90,
                min_file_bytes: 1024,
                categories: default_im_archive_categories(),
                now_ms: Some(now_ms),
                max_walk_depth: 12,
            },
        )
        .expect("discovery succeeds");

        assert_eq!(disc.total_candidate_files, 2);
        assert_eq!(disc.total_logical_bytes, 2048 + 4096);
        assert_eq!(disc.skipped_category_count, 1);
        assert_eq!(disc.skipped_too_recent_count, 1);
        assert_eq!(disc.skipped_too_small_count, 1);
        assert_eq!(disc.skipped_forbidden_count, 1); // sneaky.db inside Video; Msg\ was never even entered
        assert!(disc.account_label.contains("***"));
        assert_eq!(disc.account_hash8.len(), 8);
    }

    #[test]
    fn execute_blocks_when_im_client_running_or_rm_locked_or_same_drive_or_unconfirmed() {
        let sb = TestSandbox::new("gates");
        let guard = make_test_guard(sb.path());
        let account_root = sb.path().join("xwechat_files").join("wxid_v4_987654");
        let archive_base = sb.path().join("TargetDrive");
        fs::create_dir_all(&archive_base).expect("create target dir");

        let now_ms = days_from_civil(2026, 6, 15) * MILLIS_PER_DAY;
        let cold_mtime = days_from_civil(2025, 10, 1) * MILLIS_PER_DAY;
        write_file_with_mtime(
            &account_root.join(r"msg\video\2025-10\clip.mp4"),
            &vec![0xAB; 2048],
            cold_mtime,
        );

        let mut store = ImArchiveLedgerStore::open_in_memory().expect("open ledger");
        let vol_probe = make_volume_probe_for(sb.path(), 10 * 1024 * 1024 * 1024);
        let lock_ok = MockLockInspector::unlocked();
        let proc_none = MockProcessNameProbe::none();
        let fs_ok = MockImVolumeFsProbe::cross_drive_ntfs();

        // 1. Missing confirmation -> ImArchiveConfirmationRequired
        let unconfirmed_req = ImArchiveRequest {
            app_kind: ImArchiveAppKind::WechatV4,
            source_root: account_root.clone(),
            account_label: None,
            target_base_dir: archive_base.clone(),
            min_age_days: 90,
            min_file_bytes: 0,
            categories: default_im_archive_categories(),
            selected_rel_paths: None,
            confirm_im_cold_archive: false,
            commit_chunk_size: None,
            now_ms: Some(now_ms),
        };
        let deps_ok = ImArchiveDeps::new(&guard, &lock_ok, &proc_none, &vol_probe, &fs_ok);
        let err = execute_im_archive_with(&unconfirmed_req, &mut store, &deps_ok, None, |_| {})
            .expect_err("must require confirmation");
        assert_eq!(err.code(), "im_archive_confirmation_required");

        let mut req = unconfirmed_req;
        req.confirm_im_cold_archive = true;

        // 2. Running Weixin.exe -> LockedByProcesses
        let proc_running = MockProcessNameProbe::with_running(vec![RunningProcessInfo {
            pid: 4242,
            exe_name: "Weixin.exe".to_string(),
        }]);
        let deps_running = ImArchiveDeps::new(&guard, &lock_ok, &proc_running, &vol_probe, &fs_ok);
        let err = execute_im_archive_with(&req, &mut store, &deps_running, None, |_| {})
            .expect_err("must block when Weixin.exe is running");
        assert_eq!(err.code(), "locked_by_processes");

        // 3. Restart Manager file lock -> LockedByProcesses
        let lock_busy = MockLockInspector::locked_with(vec![LockingProcess {
            pid: 5151,
            process_start_time_100ns: 0,
            app_name: "MediaPlayer.exe".to_string(),
            service_short_name: None,
            app_type: LockingAppType::MainWindow,
            session_id: 0,
            restartable: true,
            executable_path: None,
        }]);
        let deps_rm = ImArchiveDeps::new(&guard, &lock_busy, &proc_none, &vol_probe, &fs_ok);
        let err = execute_im_archive_with(&req, &mut store, &deps_rm, None, |_| {})
            .expect_err("must block when RM detects file lock");
        assert_eq!(err.code(), "locked_by_processes");

        // 4. Same-drive target -> ImArchiveTargetInvalid
        let fs_same = MockImVolumeFsProbe::same_drive_ntfs();
        let deps_same = ImArchiveDeps::new(&guard, &lock_ok, &proc_none, &vol_probe, &fs_same);
        let err = execute_im_archive_with(&req, &mut store, &deps_same, None, |_| {})
            .expect_err("must block same-drive archive");
        assert_eq!(err.code(), "im_archive_target_invalid");

        // 5. Unsupported FAT32 or removable drive -> UnsupportedFilesystem
        let fs_fat32 = MockImVolumeFsProbe::unsupported("FAT32", true);
        let deps_fat = ImArchiveDeps::new(&guard, &lock_ok, &proc_none, &vol_probe, &fs_fat32);
        let err = execute_im_archive_with(&req, &mut store, &deps_fat, None, |_| {})
            .expect_err("must block FAT32");
        assert_eq!(err.code(), "unsupported_filesystem");

        let fs_removable = MockImVolumeFsProbe::unsupported("NTFS", false);
        let deps_rem = ImArchiveDeps::new(&guard, &lock_ok, &proc_none, &vol_probe, &fs_removable);
        let err = execute_im_archive_with(&req, &mut store, &deps_rem, None, |_| {})
            .expect_err("must block removable disk");
        assert_eq!(err.code(), "unsupported_filesystem");

        // 6. Malicious DB path injection via selected_rel_paths -> ImArchiveTargetInvalid
        let mut injected_req = req.clone();
        injected_req.selected_rel_paths = Some(vec![r"db_storage\message\msg.db".to_string()]);
        let err = execute_im_archive_with(&injected_req, &mut store, &deps_ok, None, |_| {})
            .expect_err("must reject injected DB path");
        assert_eq!(err.code(), "im_archive_target_invalid");

        // Verify source file was never touched by any blocked attempt.
        assert!(account_root.join(r"msg\video\2025-10\clip.mp4").exists());
    }

    // ------------------------------------------------------------------------
    // 4. End-to-End Archive + Chunked <=128 SQLite Commit + Manifest + Restore
    // ------------------------------------------------------------------------

    #[test]
    fn archive_commits_in_bounded_128_chunks_writes_manifest_and_restores_with_conflict_and_sha_checks(
    ) {
        let sb = TestSandbox::new("e2e_chunks");
        let guard = make_test_guard(sb.path());
        let account_root = sb.path().join("Tencent Files").join("1234567890");
        let archive_base = sb.path().join("ArchiveDrive");
        fs::create_dir_all(&archive_base).expect("create archive base");

        let now_ms = days_from_civil(2026, 6, 15) * MILLIS_PER_DAY;
        let cold_mtime = days_from_civil(2025, 9, 20) * MILLIS_PER_DAY;

        // Create 135 cold files (> 128) to prove bounded <=128 SQLite sub-batching (128 + 7 = 2 chunks)
        let total_cold: usize = 135;
        for idx in 0..total_cold {
            let rel = format!(r"nt_qq\nt_data\Video\2025-09\clip_{idx:03}.mp4");
            let payload = format!("video-payload-{idx:03}-{}", "X".repeat(64));
            write_file_with_mtime(&account_root.join(&rel), payload.as_bytes(), cold_mtime);
        }
        // Also place a DB file that must remain completely untouched
        let db_path = account_root.join(r"nt_qq\nt_db\nt_msg.db");
        write_file_with_mtime(&db_path, b"CRITICAL_SQLITE_DB", cold_mtime);

        let db_file = sb.path().join("diskpulse.db");
        let mut store = ImArchiveLedgerStore::open(&db_file).expect("open sqlite ledger");
        let vol_probe = make_volume_probe_for(sb.path(), 50 * 1024 * 1024 * 1024);
        let lock_ok = MockLockInspector::unlocked();
        let proc_none = MockProcessNameProbe::none();
        let fs_exfat = MockImVolumeFsProbe::cross_drive_exfat();
        let deps = ImArchiveDeps::new(&guard, &lock_ok, &proc_none, &vol_probe, &fs_exfat);

        let req = ImArchiveRequest {
            app_kind: ImArchiveAppKind::Ntqq,
            source_root: account_root.clone(),
            account_label: None,
            target_base_dir: archive_base.clone(),
            min_age_days: 90,
            min_file_bytes: 0,
            categories: default_im_archive_categories(),
            selected_rel_paths: None,
            confirm_im_cold_archive: true,
            commit_chunk_size: None, // defaults to 128
            now_ms: Some(now_ms),
        };

        let report = execute_im_archive_with(&req, &mut store, &deps, None, |_| {})
            .expect("archive succeeds");
        assert_eq!(report.batch.status, ImArchiveBatchStatus::Completed);
        assert_eq!(report.archived_files, total_cold as u64);
        assert_eq!(report.failed_files, 0);
        assert_eq!(report.commit_chunks_written, 2); // 128 + 7
        assert!(!report.cancelled);
        assert!(report.cross_volume_moved_bytes > 0);
        assert!(db_path.exists(), "nt_msg.db must NEVER be touched");

        // All 135 source files removed after verified commit; archived copies exist with matching mtime.
        let first_rel = r"nt_qq\nt_data\Video\2025-09\clip_000.mp4";
        let second_rel = r"nt_qq\nt_data\Video\2025-09\clip_001.mp4";
        let third_rel = r"nt_qq\nt_data\Video\2025-09\clip_002.mp4";
        assert!(!account_root.join(first_rel).exists());
        let first_archived = PathBuf::from(&report.batch.archive_root).join(first_rel);
        assert!(first_archived.exists());
        let archived_mtime_ms =
            system_time_to_unix_ms(fs::metadata(&first_archived).unwrap().modified().ok());
        assert_eq!(archived_mtime_ms, cold_mtime);

        // Standalone manifest.json must exist and match SQLite entries.
        let manifest = read_im_archive_manifest(&report.manifest_path).expect("read manifest");
        assert_eq!(manifest.schema_version, IM_ARCHIVE_MANIFEST_SCHEMA_VERSION);
        assert_eq!(manifest.batch_id, report.batch.batch_id);
        assert_eq!(manifest.status, ImArchiveBatchStatus::Completed);
        assert_eq!(manifest.entries.len(), total_cold);
        assert_eq!(manifest.archived_files, total_cold as u64);

        // Prepare restore test scenarios:
        // - clip_000.mp4: collision at orig_full_path (newly received file -> MUST NOT overwrite)
        let conflict_orig = account_root.join(first_rel);
        write_file_with_mtime(&conflict_orig, b"NEW_USER_FILE_DO_NOT_CLOBBER", now_ms);

        // - clip_001.mp4: corrupt archived copy -> SHA-256 verification MUST fail and NOT write orig
        let corrupted_arc = PathBuf::from(&report.batch.archive_root).join(second_rel);
        fs::write(&corrupted_arc, b"CORRUPTED_BYTES").expect("corrupt archive copy");

        // - Insufficient source space (< restore_bytes + 64 MiB) -> rejected before writing anything
        let low_vol_probe = make_volume_probe_for(sb.path(), 16 * 1024 * 1024); // 16 MiB < 64 MiB headroom
        let low_deps = ImArchiveDeps::new(&guard, &lock_ok, &proc_none, &low_vol_probe, &fs_exfat);
        let low_err = restore_im_archive_batch_with(
            &ImArchiveRestoreRequest {
                batch_id: report.batch.batch_id.clone(),
                rel_paths: None,
                remove_archive_copy_after_verify: false,
                commit_chunk_size: None,
                now_ms: Some(now_ms + 1000),
            },
            &mut store,
            &low_deps,
            None,
            |_| {},
        )
        .expect_err("must enforce +64 MiB source headroom");
        assert_eq!(low_err.code(), "insufficient_space");

        // Now run real restore with sufficient space (keep archive copies by default)
        let restore_report = restore_im_archive_batch_with(
            &ImArchiveRestoreRequest {
                batch_id: report.batch.batch_id.clone(),
                rel_paths: None,
                remove_archive_copy_after_verify: false,
                commit_chunk_size: None,
                now_ms: Some(now_ms + 2000),
            },
            &mut store,
            &deps,
            None,
            |_| {},
        )
        .expect("restore runs cleanly");

        assert_eq!(restore_report.targeted_files, total_cold as u64);
        assert_eq!(restore_report.restored_files, (total_cold - 2) as u64);
        assert_eq!(restore_report.skipped_conflict_files, 1);
        assert_eq!(restore_report.failed_files, 1);
        assert_eq!(restore_report.removed_archive_copies, 0);
        assert_eq!(restore_report.commit_chunks_written, 2); // 128 + 7
        assert_eq!(
            restore_report.batch.status,
            ImArchiveBatchStatus::PartialRestored
        );

        // Collision file MUST remain untouched!
        assert_eq!(
            fs::read(&conflict_orig).unwrap(),
            b"NEW_USER_FILE_DO_NOT_CLOBBER"
        );
        // Corrupted file MUST NOT be written to original location!
        assert!(!account_root.join(second_rel).exists());
        // Normal file MUST be restored verbatim with mtime preserved and archive copy retained!
        let restored_third = account_root.join(third_rel);
        assert_eq!(
            fs::read_to_string(&restored_third).unwrap(),
            format!("video-payload-002-{}", "X".repeat(64))
        );
        let restored_mtime =
            system_time_to_unix_ms(fs::metadata(&restored_third).unwrap().modified().ok());
        assert_eq!(restored_mtime, cold_mtime);
        assert!(PathBuf::from(&report.batch.archive_root)
            .join(third_rel)
            .exists());

        // Manifest & audit logs reflect restore pass
        let updated_manifest =
            read_im_archive_manifest(&report.manifest_path).expect("read updated manifest");
        assert_eq!(
            updated_manifest.status,
            ImArchiveBatchStatus::PartialRestored
        );
        assert_eq!(updated_manifest.restored_files, (total_cold - 2) as u64);

        let audit_store = AuditLogStore::open(&db_file).expect("open audit store");
        let archive_logs = audit_store
            .list(&AuditLogFilter {
                action_type: Some(AuditActionType::ImColdArchive),
                ..Default::default()
            })
            .expect("query archive audits");
        let restore_logs = audit_store
            .list(&AuditLogFilter {
                action_type: Some(AuditActionType::ImColdRestore),
                ..Default::default()
            })
            .expect("query restore audits");
        assert!(archive_logs.len() >= 2); // started + finished
        assert_eq!(restore_logs.len(), 1);
    }

    #[test]
    fn cancellation_preserves_committed_sub_batches_and_untouched_remaining_sources() {
        let sb = TestSandbox::new("cancel");
        let guard = make_test_guard(sb.path());
        let account_root = sb.path().join("Tencent Files").join("qq_legacy_5566");
        let archive_base = sb.path().join("ArchiveDrive");
        fs::create_dir_all(&archive_base).expect("create archive base");

        let now_ms = days_from_civil(2026, 6, 15) * MILLIS_PER_DAY;
        let cold_mtime = days_from_civil(2025, 1, 15) * MILLIS_PER_DAY;
        for idx in 0..5 {
            write_file_with_mtime(
                &account_root.join(format!(r"FileRecv\file_{idx}.zip")),
                format!("payload-{idx}").as_bytes(),
                cold_mtime,
            );
        }

        let mut store = ImArchiveLedgerStore::open_in_memory().expect("open ledger");
        let vol_probe = make_volume_probe_for(sb.path(), 10 * 1024 * 1024 * 1024);
        let lock_ok = MockLockInspector::unlocked();
        let proc_none = MockProcessNameProbe::none();
        let fs_ok = MockImVolumeFsProbe::cross_drive_ntfs();
        let deps = ImArchiveDeps::new(&guard, &lock_ok, &proc_none, &vol_probe, &fs_ok);

        let cancel = CancelToken::new();
        let progress_calls = AtomicUsize::new(0);

        let req = ImArchiveRequest {
            app_kind: ImArchiveAppKind::QqLegacy,
            source_root: account_root.clone(),
            account_label: None,
            target_base_dir: archive_base,
            min_age_days: 90,
            min_file_bytes: 0,
            categories: default_im_archive_categories(),
            selected_rel_paths: None,
            confirm_im_cold_archive: true,
            commit_chunk_size: Some(2),
            now_ms: Some(now_ms),
        };

        let report = execute_im_archive_with(&req, &mut store, &deps, Some(&cancel), |p| {
            if p.phase == "archiving" {
                let n = progress_calls.fetch_add(1, Ordering::Relaxed) + 1;
                if n >= 2 {
                    // Cancel after 2 files have been started (after 1st file archived, during/before 2nd or 3rd)
                    cancel.cancel();
                }
            }
        })
        .expect("cancelled archive settles cleanly");

        assert!(report.cancelled);
        assert_eq!(report.batch.status, ImArchiveBatchStatus::Cancelled);
        assert!(report.archived_files >= 1 && report.archived_files < 5);

        // Every file is EITHER archived (in archive_root & SQLite) OR still intact at source_root: ZERO data loss!
        let entries = store
            .list_entries(&report.batch.batch_id, Some(ImArchiveEntryStatus::Archived))
            .expect("list archived entries");
        let archived_set: HashSet<String> = entries
            .iter()
            .map(|e| e.rel_path.to_ascii_lowercase())
            .collect();
        for idx in 0..5 {
            let rel = format!(r"FileRecv\file_{idx}.zip");
            let src_exists = account_root.join(&rel).exists();
            let arc_exists = PathBuf::from(&report.batch.archive_root)
                .join(&rel)
                .exists();
            if archived_set.contains(&rel.to_ascii_lowercase()) {
                assert!(
                    !src_exists && arc_exists,
                    "archived '{rel}' must be on target only"
                );
            } else {
                assert!(
                    src_exists,
                    "unarchived '{rel}' must remain intact at source"
                );
            }
        }

        // Single-file selective restore + remove_archive_copy_after_verify
        let first_archived_rel = entries[0].rel_path.clone();
        let restore = restore_im_archive_batch_with(
            &ImArchiveRestoreRequest {
                batch_id: report.batch.batch_id.clone(),
                rel_paths: Some(vec![first_archived_rel.clone()]),
                remove_archive_copy_after_verify: true,
                commit_chunk_size: None,
                now_ms: Some(now_ms + 5000),
            },
            &mut store,
            &deps,
            None,
            |_| {},
        )
        .expect("selective restore succeeds");

        assert_eq!(restore.targeted_files, 1);
        assert_eq!(restore.restored_files, 1);
        assert_eq!(restore.removed_archive_copies, 1);
        assert!(account_root.join(&first_archived_rel).exists());
        assert!(!PathBuf::from(&report.batch.archive_root)
            .join(&first_archived_rel)
            .exists());
        // manifest.json is preserved at archive root
        assert!(report.manifest_path.exists());
    }

    #[test]
    fn enumerate_im_account_roots_filters_non_account_folders() {
        let sb = TestSandbox::new("enum_accounts");
        let container = sb.path().join("WeChat Files");
        fs::create_dir_all(container.join("All Users").join("config")).unwrap();
        fs::create_dir_all(container.join("Applet").join("wx123")).unwrap();
        fs::create_dir_all(container.join("wxid_empty_no_media").join("Msg")).unwrap();
        fs::create_dir_all(
            container
                .join("wxid_real_user_001")
                .join("FileStorage")
                .join("Video"),
        )
        .unwrap();

        let accounts =
            enumerate_im_account_roots(ImArchiveAppKind::WechatV3, &container, Some("default"));
        assert_eq!(accounts.len(), 1);
        assert!(accounts[0].source_root.ends_with("wxid_real_user_001"));
        assert_eq!(accounts[0].account_label.as_deref(), Some("wxid_re***01"));
    }

    #[test]
    fn restore_blocks_running_client_rejects_tampered_ledger_and_supports_conflict_retry() {
        let sb = TestSandbox::new("restore_guards");
        let guard = make_test_guard(sb.path());
        let account_root = sb.path().join("WeChat Files").join("wxid_retry_user");
        let archive_base = sb.path().join("ArchiveDrive");
        fs::create_dir_all(&archive_base).expect("create archive base");

        let now_ms = days_from_civil(2026, 6, 15) * MILLIS_PER_DAY;
        let cold_mtime = days_from_civil(2025, 2, 10) * MILLIS_PER_DAY;
        let rel_a = r"FileStorage\MsgAttach\deadbeef01\File\2025-02\contract.pdf";
        let rel_b = r"FileStorage\Video\2025-02\meeting.mp4";
        write_file_with_mtime(&account_root.join(rel_a), b"CONTRACT_PDF_V1", cold_mtime);
        write_file_with_mtime(&account_root.join(rel_b), b"MEETING_MP4_V1", cold_mtime);

        let mut store = ImArchiveLedgerStore::open_in_memory().expect("open ledger");
        let vol_probe = make_volume_probe_for(sb.path(), 10 * 1024 * 1024 * 1024);
        let lock_ok = MockLockInspector::unlocked();
        let proc_none = MockProcessNameProbe::none();
        let fs_ok = MockImVolumeFsProbe::cross_drive_ntfs();
        let deps = ImArchiveDeps::new(&guard, &lock_ok, &proc_none, &vol_probe, &fs_ok);

        // Archive only `rel_a` via selected_rel_paths; `rel_b` stays untouched.
        let req = ImArchiveRequest {
            app_kind: ImArchiveAppKind::WechatV3,
            source_root: account_root.clone(),
            account_label: None,
            target_base_dir: archive_base,
            min_age_days: 90,
            min_file_bytes: 0,
            categories: default_im_archive_categories(),
            selected_rel_paths: Some(vec![rel_a.to_string()]),
            confirm_im_cold_archive: true,
            commit_chunk_size: None,
            now_ms: Some(now_ms),
        };
        let arc = execute_im_archive_with(&req, &mut store, &deps, None, |_| {})
            .expect("selective archive succeeds");
        assert_eq!(arc.archived_files, 1);
        assert!(!account_root.join(rel_a).exists());
        assert!(account_root.join(rel_b).exists());

        // 1. Running WeChat.exe blocks restore
        let proc_wechat = MockProcessNameProbe::with_running(vec![RunningProcessInfo {
            pid: 9090,
            exe_name: "WeChat.exe".to_string(),
        }]);
        let deps_busy = ImArchiveDeps::new(&guard, &lock_ok, &proc_wechat, &vol_probe, &fs_ok);
        let busy_err = restore_im_archive_batch_with(
            &ImArchiveRestoreRequest {
                batch_id: arc.batch.batch_id.clone(),
                rel_paths: None,
                remove_archive_copy_after_verify: false,
                commit_chunk_size: None,
                now_ms: Some(now_ms + 1000),
            },
            &mut store,
            &deps_busy,
            None,
            |_| {},
        )
        .expect_err("must block restore when WeChat.exe is running");
        assert_eq!(busy_err.code(), "locked_by_processes");

        // 2. Collision skip -> remove conflicting file -> retry succeeds and completes batch
        write_file_with_mtime(&account_root.join(rel_a), b"TEMP_CONFLICT", now_ms);
        let first_restore = restore_im_archive_batch_with(
            &ImArchiveRestoreRequest {
                batch_id: arc.batch.batch_id.clone(),
                rel_paths: None,
                remove_archive_copy_after_verify: false,
                commit_chunk_size: None,
                now_ms: Some(now_ms + 2000),
            },
            &mut store,
            &deps,
            None,
            |_| {},
        )
        .expect("conflict skip restore succeeds");
        assert_eq!(first_restore.skipped_conflict_files, 1);
        assert_eq!(first_restore.restored_files, 0);
        assert_eq!(
            first_restore.batch.status,
            ImArchiveBatchStatus::PartialRestored
        );
        assert_eq!(
            fs::read(account_root.join(rel_a)).unwrap(),
            b"TEMP_CONFLICT"
        );

        fs::remove_file(account_root.join(rel_a)).expect("clear conflict");
        let second_restore = restore_im_archive_batch_with(
            &ImArchiveRestoreRequest {
                batch_id: arc.batch.batch_id.clone(),
                rel_paths: None,
                remove_archive_copy_after_verify: false,
                commit_chunk_size: None,
                now_ms: Some(now_ms + 3000),
            },
            &mut store,
            &deps,
            None,
            |_| {},
        )
        .expect("retry restore succeeds");
        assert_eq!(second_restore.restored_files, 1);
        assert_eq!(second_restore.batch.status, ImArchiveBatchStatus::Restored);
        assert_eq!(
            fs::read(account_root.join(rel_a)).unwrap(),
            b"CONTRACT_PDF_V1"
        );

        // 3. Tampered SQLite orig_full_path pointing outside source_root -> refused
        let escaped_target = sb.path().join("escaped.txt");
        store
            .connection()
            .execute(
                "UPDATE im_archive_batches SET status = 'completed' WHERE batch_id = ?1",
                rusqlite::params![&arc.batch.batch_id],
            )
            .unwrap();
        store
            .connection()
            .execute(
                "UPDATE im_archive_entries SET status = 'archived', orig_full_path = ?1 WHERE batch_id = ?2",
                rusqlite::params![escaped_target.to_string_lossy().as_ref(), &arc.batch.batch_id],
            )
            .unwrap();
        let tamper_err = restore_im_archive_batch_with(
            &ImArchiveRestoreRequest {
                batch_id: arc.batch.batch_id.clone(),
                rel_paths: None,
                remove_archive_copy_after_verify: false,
                commit_chunk_size: None,
                now_ms: Some(now_ms + 4000),
            },
            &mut store,
            &deps,
            None,
            |_| {},
        )
        .expect_err("tampered orig_full_path must be rejected");
        assert_eq!(tamper_err.code(), "im_archive_target_invalid");
        assert!(!escaped_target.exists());
    }
}
