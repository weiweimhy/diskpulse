//! Controlled WOF (Windows Overlay Filter) batch executor with strict dual-template privilege
//! separation (`E4.4c`, Spec 08 §6.3).
//!
//! Security & correctness invariants:
//! - **Dual templates preserve `const fn requires_elevation()`**:
//!   - `CommandTemplate::WofCompactUser` (`false`): runs exclusively inside the normal-privilege UI
//!     process and is rejected by Helper/Service IPC.
//!   - `CommandTemplate::WofCompactPrivileged` (`true`): routed via `ExecuteCommandTemplate` to
//!     Helper/Service after probing `CAP_WOF_COMPACT_PRIVILEGED_V1`, where the privileged backend
//!     independently enforces [`PathGuard::ensure_privileged_wof_root_allowed_on_disk`] and
//!     [`crate::ActionKind::Compress`].
//! - **Never accepts `file_list_path`**: `WofCompactBatchRequest` and `WofTargetEntry` enforce
//!   `#[serde(deny_unknown_fields)]` and accept only bounded batches (`<= 256` files, `< 32,000`
//!   UTF-16 command-line chars, `<= 8 MiB` JSON payload well below the `16 MiB` IPC frame cap) of
//!   strictly validated relative paths carrying expected `(file_id, volume_serial, before_state)`.
//! - **Handle-based native WOF API first**: opens each file handle with
//!   `FILE_FLAG_OPEN_REPARSE_POINT`, verifies `GetFileInformationByHandle` (`dwVolumeSerialNumber`,
//!   `nFileIndexHigh/Low`, `nNumberOfLinks == 1`), `GetFinalPathNameByHandleW` containment under
//!   `target_root`, and current WOF backing directly on the open handle before invoking
//!   `FSCTL_SET_EXTERNAL_BACKING` or `FSCTL_DELETE_EXTERNAL_BACKING`.
//! - **Verified `compact.exe` fallback**: triggered only when the native IOCTL returns an
//!   unsupported error and `allow_compact_fallback == true`. Always invokes absolute
//!   `%SYSTEMROOT%\System32\compact.exe` (never PATH lookup), ignores process exit code for
//!   per-file success, and re-verifies every file's identity, `ReparsePointKind`, algorithm, and
//!   physical allocation via handle inspection.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use core_protocol::{CancelToken, MAX_JSON_CONTROL_FRAME_BYTES};
use serde::{Deserialize, Serialize};

use crate::command::{ProcessInvocation, ProcessRunner};
use crate::error::ActionError;
use crate::guardrails::{
    is_metadata_reparse_point, is_strictly_under, PathGuard, ReparsePointKind, WOF_PROVIDER_FILE,
};
use crate::wof::{classify_cheap_file_exclusion, WofAlgorithm};
use crate::ActionProgress;

/// Maximum target entries permitted in a single WOF batch request (Spec 08 §6.3).
pub const WOF_MAX_BATCH_FILES: usize = 256;
/// Strict upper bound on UTF-16 code units for a `compact.exe` fallback command line
/// (leaves headroom below Windows `CreateProcessW`'s 32,767-char limit including NUL).
pub const WOF_MAX_CMDLINE_UTF16_CHARS: usize = 32_000;
/// Maximum serialized JSON payload bytes for a single WOF batch request (`8 MiB`, safely below
/// the `16 MiB` [`MAX_JSON_CONTROL_FRAME_BYTES`] IPC control frame limit).
pub const WOF_MAX_BATCH_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;
/// Fallback absolute `compact.exe` path length budget when estimating command-line length without
/// a concrete `%SYSTEMROOT%`.
const DEFAULT_COMPACT_EXE_ESTIMATE: &str = r"C:\Windows\System32\compact.exe";

const RESERVED_WINDOWS_DEVICE_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

const fn default_true() -> bool {
    true
}

/// Direction of a controlled WOF batch operation (Spec 08 §6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WofCompactMode {
    Compress,
    Decompress,
}

impl WofCompactMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compress => "compress",
            Self::Decompress => "decompress",
        }
    }
}

/// Expected pre-operation WOF backing state of a target file (Spec 08 §6.3 & §6.4).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum WofExpectedBeforeState {
    /// File must currently have no WOF external backing and no reparse point (`before_provider == 0`).
    Uncompressed {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        logical_bytes: Option<u64>,
    },
    /// File must currently be backed by `WOF_PROVIDER_FILE` (used for safe undo / decompress).
    WofFileCompressed {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        algorithm: Option<WofAlgorithm>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        logical_bytes: Option<u64>,
    },
}

/// Single structured target file within a [`WofCompactBatchRequest`].
///
/// Rejects unknown fields (`deny_unknown_fields`) so untrusted parameters cannot sneak in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WofTargetEntry {
    /// Strict relative path beneath `target_root` (no drive, leading slash, `..`, `:`, `*`, `?`,
    /// device prefixes, or trailing dots/spaces).
    pub rel_path: String,
    /// Expected 64-bit NTFS FRN / file index (`(nFileIndexHigh << 32) | nFileIndexLow`).
    pub file_id: u64,
    /// Expected 32-bit volume serial number (`dwVolumeSerialNumber`).
    pub volume_serial: u32,
    /// Expected pre-operation WOF state (and optional logical byte size).
    pub expected_before_state: WofExpectedBeforeState,
}

/// Structured, bounded batch payload shared by `CommandTemplate::WofCompactUser` and
/// `CommandTemplate::WofCompactPrivileged` (Spec 08 §6.3).
///
/// `#[serde(deny_unknown_fields)]` guarantees legacy or malicious `file_list_path` parameters are
/// unconditionally rejected at deserialization time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WofCompactBatchRequest {
    pub mode: WofCompactMode,
    #[serde(default)]
    pub algorithm: WofAlgorithm,
    pub target_root: String,
    pub relative_paths: Vec<WofTargetEntry>,
    /// Allow falling back to `%SYSTEMROOT%\System32\compact.exe` when native handle IOCTL returns
    /// an unsupported error. Never triggered on identity mismatch, locks, or cancellation.
    #[serde(default = "default_true")]
    pub allow_compact_fallback: bool,
}

/// Execution engine that processed a WOF target file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WofExecutionEngine {
    NativeHandleIoctl,
    CompactExeFallback,
}

/// Per-file outcome status recorded in [`WofBatchExecutionReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WofFileOutcomeStatus {
    Compressed,
    Decompressed,
    NotBeneficial,
    SkippedIdentityMismatch,
    SkippedStateMismatch,
    SkippedExcluded,
    SkippedLocked,
    SkippedNotFound,
    Failed,
}

impl WofFileOutcomeStatus {
    pub const fn is_success(self) -> bool {
        matches!(self, Self::Compressed | Self::Decompressed)
    }

    pub const fn is_skipped(self) -> bool {
        matches!(
            self,
            Self::NotBeneficial
                | Self::SkippedIdentityMismatch
                | Self::SkippedStateMismatch
                | Self::SkippedExcluded
                | Self::SkippedLocked
                | Self::SkippedNotFound
        )
    }
}

/// Per-file execution and post-verification outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WofFileOutcome {
    pub rel_path: String,
    pub status: WofFileOutcomeStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<WofExecutionEngine>,
    pub file_id: u64,
    pub volume_serial: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_provider: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_physical_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_mtime_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_provider: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_algorithm: Option<WofAlgorithm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_physical_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Aggregate execution report for a single bounded WOF batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WofBatchExecutionReport {
    pub mode: WofCompactMode,
    pub algorithm: WofAlgorithm,
    pub target_root: String,
    pub volume_serial: u32,
    pub total_entries: usize,
    pub succeeded_count: usize,
    pub skipped_count: usize,
    pub failed_count: usize,
    pub before_physical_bytes: u64,
    pub after_physical_bytes: u64,
    pub used_compact_fallback: bool,
    pub entries: Vec<WofFileOutcome>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Parsed `FSCTL_GET_EXTERNAL_BACKING` descriptor (`WOF_EXTERNAL_INFO` + optional
/// `FILE_PROVIDER_EXTERNAL_INFO_V1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WofExternalBackingInfo {
    pub version: u32,
    pub provider: u32,
    pub file_provider_version: Option<u32>,
    pub algorithm: Option<WofAlgorithm>,
    pub flags: Option<u32>,
}

/// Parses the output buffer returned by Win32 `FSCTL_GET_EXTERNAL_BACKING`.
pub fn parse_wof_file_provider_info(buf: &[u8]) -> Option<WofExternalBackingInfo> {
    if buf.len() < 8 {
        return None;
    }
    let version = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let provider = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if provider == WOF_PROVIDER_FILE && buf.len() >= 16 {
        let fp_version = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let algo_raw = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
        let flags = if buf.len() >= 20 {
            Some(u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]))
        } else {
            None
        };
        Some(WofExternalBackingInfo {
            version,
            provider,
            file_provider_version: Some(fp_version),
            algorithm: WofAlgorithm::from_file_provider_id(algo_raw),
            flags,
        })
    } else {
        Some(WofExternalBackingInfo {
            version,
            provider,
            file_provider_version: None,
            algorithm: None,
            flags: None,
        })
    }
}

/// Validated, normalized representation of a [`WofCompactBatchRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedWofBatch {
    pub mode: WofCompactMode,
    pub algorithm: WofAlgorithm,
    pub normalized_root: String,
    pub canonical_root: String,
    pub normalized_entries: Vec<WofTargetEntry>,
    pub allow_compact_fallback: bool,
    pub estimated_cmdline_utf16_len: usize,
    pub estimated_payload_bytes: usize,
}

fn has_device_prefix(raw: &str) -> bool {
    raw.starts_with(r"\\?\")
        || raw.starts_with(r"\\.\")
        || raw.starts_with(r"\??\")
        || raw.starts_with("//?/")
        || raw.starts_with("//./")
        || raw.starts_with("/??/")
}

fn is_reserved_device_segment(seg: &str) -> bool {
    let base = seg.split('.').next().unwrap_or(seg);
    let upper = base.to_ascii_uppercase();
    RESERVED_WINDOWS_DEVICE_NAMES.contains(&upper.as_str())
}

fn validate_segment(
    seg: &str,
    template_id: &'static str,
    parameter: &'static str,
) -> Result<(), ActionError> {
    if seg.is_empty() {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter,
            reason: "path must not contain empty segments (consecutive slashes)".to_string(),
        });
    }
    if seg == "." || seg == ".." {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter,
            reason: "path must not contain '.' or '..' traversal segments".to_string(),
        });
    }
    if seg.ends_with('.') || seg.ends_with(' ') {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter,
            reason: format!("path segment '{seg}' must not end with a trailing dot or space"),
        });
    }
    if is_reserved_device_segment(seg) {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter,
            reason: format!("path segment '{seg}' is a reserved Windows device name"),
        });
    }
    Ok(())
}

fn reject_forbidden_path_chars(
    raw: &str,
    template_id: &'static str,
    parameter: &'static str,
) -> Result<(), ActionError> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter,
            reason: "path must not contain control characters or NUL".to_string(),
        });
    }
    if raw.contains('*') || raw.contains('?') {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter,
            reason: "wildcards ('*' / '?') are strictly forbidden".to_string(),
        });
    }
    if raw.contains('"') || raw.contains('<') || raw.contains('>') || raw.contains('|') {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter,
            reason: "path contains forbidden Windows filename characters".to_string(),
        });
    }
    Ok(())
}

/// Strictly validates a WOF `target_root` path (rejecting device prefixes, UNC shares, wildcards,
/// ADS, `..`, trailing dots/spaces, reserved names, and bare volume roots).
pub fn validate_wof_target_root(
    raw: &str,
    template_id: &'static str,
) -> Result<String, ActionError> {
    if raw.is_empty() || raw.trim() != raw {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter: "target_root",
            reason: "target_root must be non-empty without leading or trailing whitespace"
                .to_string(),
        });
    }
    if has_device_prefix(raw) {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter: "target_root",
            reason: "Win32/NT device path prefixes (\\\\?\\, \\\\.\\, \\??\\) are forbidden"
                .to_string(),
        });
    }
    if raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter: "target_root",
            reason: "UNC paths are forbidden for WOF compression".to_string(),
        });
    }
    reject_forbidden_path_chars(raw, template_id, "target_root")?;

    let bytes = raw.as_bytes();
    if bytes.len() < 4
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || (bytes[2] != b'\\' && bytes[2] != b'/')
    {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter: "target_root",
            reason: "target_root must be an absolute local Windows directory path (e.g. C:\\Program Files\\App)".to_string(),
        });
    }
    if raw[2..].contains(':') {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter: "target_root",
            reason: "Alternate Data Streams (':') are forbidden in target_root".to_string(),
        });
    }

    let drive = (bytes[0] as char).to_ascii_uppercase();
    let rest = raw[3..].trim_end_matches(['\\', '/']);
    if rest.is_empty() {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter: "target_root",
            reason: "target_root must not be a bare volume root".to_string(),
        });
    }

    let mut segments = Vec::new();
    for seg in rest.split(['\\', '/']) {
        validate_segment(seg, template_id, "target_root")?;
        segments.push(seg);
    }

    Ok(format!(r"{drive}:\{}", segments.join(r"\")))
}

/// Strictly validates a WOF target entry relative path beneath `target_root` (Spec 08 §6.3).
///
/// Rejects empty strings, wildcards (`*`/`?`), device prefixes, ANY `:` (drive letters or ADS),
/// absolute/rooted paths, `..`/`.` traversal, trailing dots/spaces, control chars, and reserved
/// Windows device names.
pub fn validate_wof_relative_path(
    raw: &str,
    template_id: &'static str,
) -> Result<String, ActionError> {
    if raw.is_empty() {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter: "relative_paths",
            reason: "rel_path must not be empty".to_string(),
        });
    }
    if has_device_prefix(raw) {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter: "relative_paths",
            reason: "device path prefixes are forbidden in rel_path".to_string(),
        });
    }
    if raw.starts_with('\\') || raw.starts_with('/') {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter: "relative_paths",
            reason: "absolute or rooted paths are forbidden in rel_path".to_string(),
        });
    }
    if raw.ends_with('\\') || raw.ends_with('/') {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter: "relative_paths",
            reason: "rel_path must name a file and must not end with a path separator".to_string(),
        });
    }
    if raw.contains(':') {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter: "relative_paths",
            reason: "drive letters and Alternate Data Streams (':') are forbidden in rel_path"
                .to_string(),
        });
    }
    reject_forbidden_path_chars(raw, template_id, "relative_paths")?;

    let mut segments = Vec::new();
    for seg in raw.split(['\\', '/']) {
        validate_segment(seg, template_id, "relative_paths")?;
        segments.push(seg);
    }

    Ok(segments.join(r"\"))
}

/// Computes the UTF-16 code-unit length of a single argument encoded under Windows
/// `CommandLineToArgvW` quoting rules (conservative: quotes whenever whitespace is present or empty).
fn win_arg_utf16_len(arg: &str) -> usize {
    let needs_quotes = arg.is_empty() || arg.chars().any(|c| c == ' ' || c == '\t' || c == '"');
    let raw_units = arg.encode_utf16().count();
    if !needs_quotes {
        return raw_units;
    }
    // Account for enclosing quotes and any backslash escaping before embedded quotes/end.
    let mut len = 2usize; // opening and closing `"`
    let mut pending_backslashes = 0usize;
    for unit in arg.encode_utf16() {
        if unit == b'\\' as u16 {
            pending_backslashes += 1;
        } else if unit == b'"' as u16 {
            len += pending_backslashes * 2 + 2;
            pending_backslashes = 0;
        } else {
            len += pending_backslashes + 1;
            pending_backslashes = 0;
        }
    }
    len += pending_backslashes * 2;
    len
}

/// Estimates the exact UTF-16 code-unit length of the `compact.exe` fallback command line.
pub fn estimate_compact_cmdline_utf16_len(
    compact_exe: &str,
    mode: WofCompactMode,
    algorithm: WofAlgorithm,
    target_root: &str,
    rel_paths: &[&str],
) -> usize {
    let mut total = win_arg_utf16_len(compact_exe);
    let mode_flag = match mode {
        WofCompactMode::Compress => "/C",
        WofCompactMode::Decompress => "/U",
    };
    let exe_flag = match mode {
        WofCompactMode::Compress => format!("/EXE:{}", algorithm.as_str()),
        WofCompactMode::Decompress => "/EXE".to_string(),
    };
    for fixed in [mode_flag, "/I", exe_flag.as_str()] {
        total += 1 + win_arg_utf16_len(fixed);
    }
    for rel in rel_paths {
        let full = format!(r"{target_root}\{rel}");
        total += 1 + win_arg_utf16_len(&full);
    }
    total
}

/// Builds the zero-shell absolute-path `compact.exe` fallback [`ProcessInvocation`], enforcing the
/// `< 32,000` UTF-16 character command-line ceiling.
pub fn build_compact_exe_invocation(
    compact_exe: &str,
    mode: WofCompactMode,
    algorithm: WofAlgorithm,
    target_root: &str,
    rel_paths: &[&str],
    template_id: &'static str,
) -> Result<ProcessInvocation, ActionError> {
    if rel_paths.is_empty() {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter: "relative_paths",
            reason: "compact.exe fallback requires at least one file".to_string(),
        });
    }
    if rel_paths.len() > WOF_MAX_BATCH_FILES {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter: "relative_paths",
            reason: format!(
                "batch size {} exceeds WOF_MAX_BATCH_FILES ({WOF_MAX_BATCH_FILES})",
                rel_paths.len()
            ),
        });
    }
    let cmd_len =
        estimate_compact_cmdline_utf16_len(compact_exe, mode, algorithm, target_root, rel_paths);
    if cmd_len >= WOF_MAX_CMDLINE_UTF16_CHARS {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter: "relative_paths",
            reason: format!(
                "compact.exe UTF-16 command line length {cmd_len} reaches or exceeds hard limit {WOF_MAX_CMDLINE_UTF16_CHARS}"
            ),
        });
    }

    let mut args = Vec::with_capacity(3 + rel_paths.len());
    match mode {
        WofCompactMode::Compress => {
            args.push("/C".to_string());
            args.push("/I".to_string());
            args.push(format!("/EXE:{}", algorithm.as_str()));
        }
        WofCompactMode::Decompress => {
            args.push("/U".to_string());
            args.push("/I".to_string());
            args.push("/EXE".to_string());
        }
    }
    for rel in rel_paths {
        args.push(format!(r"{target_root}\{rel}"));
    }

    Ok(ProcessInvocation {
        program: compact_exe.to_string(),
        args,
        step_label: format!(
            "WOF compact.exe fallback ({}, {} file(s))",
            mode.as_str(),
            rel_paths.len()
        ),
        // Never trust compact.exe exit code for per-file status; every file is re-verified after exit.
        allow_nonzero_exit: true,
    })
}

/// Splits an arbitrarily large list of validated [`WofTargetEntry`] items into bounded batches
/// satisfying all three Spec 08 §6.3 constraints simultaneously:
/// 1. `batch.len() <= WOF_MAX_BATCH_FILES` (`256`)
/// 2. UTF-16 `compact.exe` command line strictly `< WOF_MAX_CMDLINE_UTF16_CHARS` (`32,000`)
/// 3. Serialized batch JSON `<= WOF_MAX_BATCH_PAYLOAD_BYTES` (`8 MiB`, well below `16 MiB` IPC cap)
pub fn split_wof_target_batches(
    mode: WofCompactMode,
    algorithm: WofAlgorithm,
    target_root: &str,
    entries: &[WofTargetEntry],
    compact_exe_hint: Option<&str>,
) -> Result<Vec<Vec<WofTargetEntry>>, ActionError> {
    let tid = "wof_compact_user";
    let norm_root = validate_wof_target_root(target_root, tid)?;
    let compact_exe = compact_exe_hint.unwrap_or(DEFAULT_COMPACT_EXE_ESTIMATE);
    let base_cmd_len =
        estimate_compact_cmdline_utf16_len(compact_exe, mode, algorithm, &norm_root, &[]);
    let base_json_bytes = 256 + norm_root.len();

    let mut batches: Vec<Vec<WofTargetEntry>> = Vec::new();
    let mut current: Vec<WofTargetEntry> = Vec::new();
    let mut current_cmd_len = base_cmd_len;
    let mut current_json_bytes = base_json_bytes;

    for entry in entries {
        let norm_rel = validate_wof_relative_path(&entry.rel_path, tid)?;
        let full = format!(r"{norm_root}\{norm_rel}");
        let entry_cmd_delta = 1 + win_arg_utf16_len(&full);
        let entry_json_delta = serde_json::to_vec(entry)
            .map(|v| v.len() + 2)
            .unwrap_or(256);

        if base_cmd_len + entry_cmd_delta >= WOF_MAX_CMDLINE_UTF16_CHARS {
            return Err(ActionError::InvalidCommandParameter {
                template_id: tid,
                parameter: "relative_paths",
                reason: format!(
                    "single target path '{norm_rel}' exceeds WOF command-line length budget ({WOF_MAX_CMDLINE_UTF16_CHARS})"
                ),
            });
        }
        if base_json_bytes + entry_json_delta > WOF_MAX_BATCH_PAYLOAD_BYTES {
            return Err(ActionError::InvalidCommandParameter {
                template_id: tid,
                parameter: "relative_paths",
                reason: "single target entry exceeds WOF IPC payload budget".to_string(),
            });
        }

        let would_overflow = !current.is_empty()
            && (current.len() >= WOF_MAX_BATCH_FILES
                || current_cmd_len + entry_cmd_delta >= WOF_MAX_CMDLINE_UTF16_CHARS
                || current_json_bytes + entry_json_delta > WOF_MAX_BATCH_PAYLOAD_BYTES);
        if would_overflow {
            batches.push(std::mem::take(&mut current));
            current_cmd_len = base_cmd_len;
            current_json_bytes = base_json_bytes;
        }

        let mut normalized_entry = entry.clone();
        normalized_entry.rel_path = norm_rel;
        current.push(normalized_entry);
        current_cmd_len += entry_cmd_delta;
        current_json_bytes += entry_json_delta;
    }

    if !current.is_empty() {
        batches.push(current);
    }
    Ok(batches)
}

/// Fully validates a [`WofCompactBatchRequest`] for either user mode (`privileged = false`) or
/// privileged mode (`privileged = true`).
///
/// Enforces:
/// - Target root syntax + `PathGuard` (`ActionKind::Compress` + independent privileged app-root
///   whitelist when `privileged == true`; on-disk canonical/reparse checks when `check_disk == true`).
/// - Non-empty batch `<= 256` files, unique normalized relative paths, non-zero `file_id`,
///   strict mode/state alignment, and per-entry `ActionKind::Compress` blacklist checks (blocking
///   nested anti-cheat / `WindowsApps` / cloud sync / WSL subpaths).
/// - UTF-16 `compact.exe` command-line length `< 32,000` chars.
/// - Serialized JSON payload `<= WOF_MAX_BATCH_PAYLOAD_BYTES` (`8 MiB`) and `< 16 MiB` IPC limit.
pub fn validate_wof_batch_request(
    request: &WofCompactBatchRequest,
    template_id: &'static str,
    guard: &PathGuard,
    privileged: bool,
    check_disk: bool,
    compact_exe_hint: Option<&str>,
) -> Result<ValidatedWofBatch, ActionError> {
    let normalized_root = validate_wof_target_root(&request.target_root, template_id)?;

    let canonical_root = if privileged {
        if check_disk {
            guard.ensure_privileged_wof_root_allowed_on_disk(Path::new(&normalized_root))?
        } else {
            guard.ensure_privileged_wof_root_allowed(&normalized_root)?
        }
    } else if check_disk {
        let canon = guard.ensure_compress_allowed_on_disk(Path::new(&normalized_root))?;
        let meta = std::fs::symlink_metadata(&normalized_root).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                ActionError::PathNotFound {
                    path: PathBuf::from(&normalized_root),
                }
            } else {
                ActionError::Io(err)
            }
        })?;
        if is_metadata_reparse_point(&meta) {
            return Err(ActionError::InvalidCommandParameter {
                template_id,
                parameter: "target_root",
                reason: "target_root must not be a reparse point or symlink".to_string(),
            });
        }
        if !meta.is_dir() {
            return Err(ActionError::InvalidCommandParameter {
                template_id,
                parameter: "target_root",
                reason: "target_root must be an existing directory".to_string(),
            });
        }
        canon
    } else {
        guard.ensure_compress_allowed(&normalized_root)?
    };

    if request.relative_paths.is_empty() {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter: "relative_paths",
            reason: "relative_paths must contain at least one target entry".to_string(),
        });
    }
    if request.relative_paths.len() > WOF_MAX_BATCH_FILES {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter: "relative_paths",
            reason: format!(
                "batch contains {} entries, exceeding hard limit of {WOF_MAX_BATCH_FILES} files per batch",
                request.relative_paths.len()
            ),
        });
    }

    let mut seen_lower: HashSet<String> = HashSet::with_capacity(request.relative_paths.len());
    let mut normalized_entries = Vec::with_capacity(request.relative_paths.len());

    for entry in &request.relative_paths {
        let norm_rel = validate_wof_relative_path(&entry.rel_path, template_id)?;
        let lower = norm_rel.to_ascii_lowercase();
        if !seen_lower.insert(lower) {
            return Err(ActionError::InvalidCommandParameter {
                template_id,
                parameter: "relative_paths",
                reason: format!("duplicate relative path in batch: '{norm_rel}'"),
            });
        }
        if entry.file_id == 0 {
            return Err(ActionError::InvalidCommandParameter {
                template_id,
                parameter: "relative_paths",
                reason: format!("target entry '{norm_rel}' must specify a non-zero NTFS file_id"),
            });
        }
        match (request.mode, &entry.expected_before_state) {
            (WofCompactMode::Compress, WofExpectedBeforeState::Uncompressed { .. })
            | (WofCompactMode::Decompress, WofExpectedBeforeState::WofFileCompressed { .. }) => {}
            (WofCompactMode::Compress, WofExpectedBeforeState::WofFileCompressed { .. }) => {
                return Err(ActionError::InvalidCommandParameter {
                    template_id,
                    parameter: "expected_before_state",
                    reason: format!(
                        "compress mode requires expected_before_state='uncompressed' for '{norm_rel}'"
                    ),
                });
            }
            (WofCompactMode::Decompress, WofExpectedBeforeState::Uncompressed { .. }) => {
                return Err(ActionError::InvalidCommandParameter {
                    template_id,
                    parameter: "expected_before_state",
                    reason: format!(
                        "decompress mode requires expected_before_state='wof_file_compressed' for '{norm_rel}'"
                    ),
                });
            }
        }

        // Enforce ActionKind::Compress on every child path (blocks nested anti-cheat,
        // WindowsApps, Packages, cloud sync roots, WSL dirs, etc.).
        let joined_lexical = format!(r"{normalized_root}\{norm_rel}");
        guard.ensure_compress_allowed(&joined_lexical)?;

        normalized_entries.push(WofTargetEntry {
            rel_path: norm_rel,
            file_id: entry.file_id,
            volume_serial: entry.volume_serial,
            expected_before_state: entry.expected_before_state.clone(),
        });
    }

    let rel_refs: Vec<&str> = normalized_entries
        .iter()
        .map(|e| e.rel_path.as_str())
        .collect();
    let compact_exe = compact_exe_hint.unwrap_or(DEFAULT_COMPACT_EXE_ESTIMATE);
    let estimated_cmdline_utf16_len = estimate_compact_cmdline_utf16_len(
        compact_exe,
        request.mode,
        request.algorithm,
        &normalized_root,
        &rel_refs,
    );
    if estimated_cmdline_utf16_len >= WOF_MAX_CMDLINE_UTF16_CHARS {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter: "relative_paths",
            reason: format!(
                "batch UTF-16 command-line length {estimated_cmdline_utf16_len} reaches or exceeds hard limit {WOF_MAX_CMDLINE_UTF16_CHARS}"
            ),
        });
    }

    let estimated_payload_bytes = serde_json::to_vec(request).map(|v| v.len()).unwrap_or(0);
    if estimated_payload_bytes > WOF_MAX_BATCH_PAYLOAD_BYTES
        || estimated_payload_bytes >= MAX_JSON_CONTROL_FRAME_BYTES
    {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter: "relative_paths",
            reason: format!(
                "serialized WOF batch size {estimated_payload_bytes} exceeds payload ceiling {WOF_MAX_BATCH_PAYLOAD_BYTES} (IPC frame max {MAX_JSON_CONTROL_FRAME_BYTES})"
            ),
        });
    }

    Ok(ValidatedWofBatch {
        mode: request.mode,
        algorithm: request.algorithm,
        normalized_root,
        canonical_root,
        normalized_entries,
        allow_compact_fallback: request.allow_compact_fallback,
        estimated_cmdline_utf16_len,
        estimated_payload_bytes,
    })
}

/// Verified root directory snapshot obtained from an open handle on `target_root`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WofRootSnapshot {
    /// Lowercase canonical DOS path (stripped of `\\?\`), e.g. `c:\program files\myapp`.
    pub canonical_final_path: String,
    pub volume_serial: u32,
    pub filesystem: String,
}

/// Identity & WOF backing state observed directly from an open file handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WofFileIdentitySnapshot {
    pub file_id: u64,
    pub volume_serial: u32,
    pub logical_bytes: u64,
    pub physical_bytes: u64,
    pub hard_link_count: u32,
    pub win_attributes: u32,
    pub mtime_ms: i64,
    pub is_dir: bool,
    pub reparse_kind: ReparsePointKind,
    /// `0` when no WOF backing is active; otherwise `WOF_PROVIDER_FILE (2)` / `WOF_PROVIDER_WIM (1)`.
    pub backing_provider: u32,
    pub backing_algorithm: Option<WofAlgorithm>,
    /// Lowercase canonical DOS final path (stripped of `\\?\`) returned by `GetFinalPathNameByHandleW`.
    pub final_path: String,
}

/// Error returned by [`WofBatchBackend::inspect_file_identity`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WofInspectError {
    NotFound(String),
    Locked(String),
    PermissionDenied(String),
    Other(String),
}

/// Result of attempting handle-based native WOF IOCTL mutation on a single file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WofNativeApplyResult {
    Applied {
        before: WofFileIdentitySnapshot,
        after: WofFileIdentitySnapshot,
    },
    NotBeneficial {
        before: WofFileIdentitySnapshot,
        after_physical_bytes: u64,
    },
    IdentityMismatch {
        before: Option<WofFileIdentitySnapshot>,
        reason: String,
    },
    StateMismatch {
        before: WofFileIdentitySnapshot,
        reason: String,
    },
    Excluded {
        before: WofFileIdentitySnapshot,
        reason: String,
    },
    Locked(String),
    NotFound(String),
    /// Native `FSCTL_SET_EXTERNAL_BACKING` / `FSCTL_DELETE_EXTERNAL_BACKING` returned an OS
    /// unsupported code; eligible for verified `compact.exe` fallback when enabled.
    Unsupported {
        before: WofFileIdentitySnapshot,
        reason: String,
    },
    Failed {
        before: Option<WofFileIdentitySnapshot>,
        reason: String,
    },
}

/// Injectable OS backend for handle-based WOF execution and post-fallback per-file verification.
pub trait WofBatchBackend: Send + Sync {
    fn inspect_target_root(&self, root: &Path) -> Result<WofRootSnapshot, ActionError>;

    fn apply_native_on_handle(
        &self,
        root: &WofRootSnapshot,
        full_path: &Path,
        entry: &WofTargetEntry,
        mode: WofCompactMode,
        algorithm: WofAlgorithm,
        guard: &PathGuard,
    ) -> WofNativeApplyResult;

    fn inspect_file_identity(
        &self,
        full_path: &Path,
    ) -> Result<WofFileIdentitySnapshot, WofInspectError>;
}

/// Production Windows handle-based WOF backend using `CreateFileW`, `GetFileInformationByHandle`,
/// `GetFinalPathNameByHandleW`, `FSCTL_GET_EXTERNAL_BACKING`, `FSCTL_SET_EXTERNAL_BACKING`,
/// `FSCTL_DELETE_EXTERNAL_BACKING`, and `GetCompressedFileSizeW`.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsWofBatchBackend;

/// Reason a handle snapshot failed pre-operation verification against a [`WofTargetEntry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WofPrecheckFailure {
    IdentityMismatch(String),
    StateMismatch(String),
    Excluded(String),
}

/// Pure, deterministic verification of an open-handle [`WofFileIdentitySnapshot`] against the
/// expected [`WofTargetEntry`], `root`, `mode`, and [`PathGuard`].
pub fn verify_handle_snapshot_for_entry(
    root: &WofRootSnapshot,
    snap: &WofFileIdentitySnapshot,
    entry: &WofTargetEntry,
    mode: WofCompactMode,
    guard: &PathGuard,
) -> Result<(), WofPrecheckFailure> {
    if snap.is_dir {
        return Err(WofPrecheckFailure::Excluded(
            "target resolved to a directory rather than a regular file".to_string(),
        ));
    }
    if snap.volume_serial != root.volume_serial {
        return Err(WofPrecheckFailure::IdentityMismatch(format!(
            "cross-volume resolution detected: file volume_serial=0x{:08x} != root volume_serial=0x{:08x}",
            snap.volume_serial, root.volume_serial
        )));
    }
    if snap.volume_serial != entry.volume_serial {
        return Err(WofPrecheckFailure::IdentityMismatch(format!(
            "volume_serial mismatch: actual=0x{:08x}, expected=0x{:08x}",
            snap.volume_serial, entry.volume_serial
        )));
    }
    if snap.file_id != entry.file_id {
        return Err(WofPrecheckFailure::IdentityMismatch(format!(
            "file_id mismatch: actual={}, expected={}",
            snap.file_id, entry.file_id
        )));
    }
    if !is_strictly_under(&snap.final_path, &root.canonical_final_path) {
        return Err(WofPrecheckFailure::IdentityMismatch(format!(
            "resolved final path '{}' escapes target_root '{}'",
            snap.final_path, root.canonical_final_path
        )));
    }
    if let Err(err) = guard.ensure_compress_allowed(&snap.final_path) {
        return Err(WofPrecheckFailure::Excluded(format!(
            "resolved final path blocked by ActionKind::Compress guardrail: {err}"
        )));
    }
    if snap.hard_link_count != 1 {
        return Err(WofPrecheckFailure::Excluded(format!(
            "hard_link_count is {} (must be 1 for safe WOF operation)",
            snap.hard_link_count
        )));
    }

    match (mode, &entry.expected_before_state) {
        (WofCompactMode::Compress, WofExpectedBeforeState::Uncompressed { logical_bytes }) => {
            if let Some(expected_len) = logical_bytes {
                if snap.logical_bytes != *expected_len {
                    return Err(WofPrecheckFailure::IdentityMismatch(format!(
                        "logical_bytes mismatch: actual={}, expected={expected_len}",
                        snap.logical_bytes
                    )));
                }
            }
            if snap.reparse_kind != ReparsePointKind::None || snap.backing_provider != 0 {
                return Err(WofPrecheckFailure::StateMismatch(format!(
                    "expected uncompressed non-reparse file, found reparse={:?} provider={}",
                    snap.reparse_kind, snap.backing_provider
                )));
            }
            let file_name = entry
                .rel_path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&entry.rel_path);
            if let Some(reason) =
                classify_cheap_file_exclusion(file_name, snap.logical_bytes, snap.win_attributes)
            {
                return Err(WofPrecheckFailure::Excluded(format!(
                    "file excluded by WOF safety filter: {reason:?}"
                )));
            }
            Ok(())
        }
        (
            WofCompactMode::Decompress,
            WofExpectedBeforeState::WofFileCompressed {
                algorithm: expected_algo,
                logical_bytes,
            },
        ) => {
            if let Some(expected_len) = logical_bytes {
                if snap.logical_bytes != *expected_len {
                    return Err(WofPrecheckFailure::IdentityMismatch(format!(
                        "logical_bytes mismatch: actual={}, expected={expected_len}",
                        snap.logical_bytes
                    )));
                }
            }
            if snap.reparse_kind != ReparsePointKind::WofFileCompressed
                || snap.backing_provider != WOF_PROVIDER_FILE
            {
                return Err(WofPrecheckFailure::StateMismatch(format!(
                    "expected WOF_PROVIDER_FILE backing, found reparse={:?} provider={}",
                    snap.reparse_kind, snap.backing_provider
                )));
            }
            if let Some(exp_algo) = expected_algo {
                if snap.backing_algorithm != Some(*exp_algo) {
                    return Err(WofPrecheckFailure::StateMismatch(format!(
                        "WOF algorithm mismatch: actual={:?}, expected={:?}",
                        snap.backing_algorithm, exp_algo
                    )));
                }
            }
            Ok(())
        }
        _ => Err(WofPrecheckFailure::StateMismatch(
            "expected_before_state does not match WofCompactMode".to_string(),
        )),
    }
}

/// Resolves the mandatory absolute `%SYSTEMROOT%\System32\compact.exe` path (zero PATH lookup).
pub fn resolve_system32_compact_exe(
    windows_root: &Path,
    template_id: &'static str,
) -> Result<String, ActionError> {
    let candidate = windows_root.join("System32").join("compact.exe");
    let raw = candidate.to_string_lossy().into_owned();
    let bytes = raw.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return Err(ActionError::CommandExecutionFailed {
            template_id,
            program: raw,
            exit_code: None,
            stderr: String::new(),
            message: "refusing to invoke non-absolute compact.exe path".to_string(),
        });
    }
    Ok(raw)
}

/// Executes a validated WOF batch using handle-based native IOCTLs first, falling back to
/// absolute `%SYSTEMROOT%\System32\compact.exe` with mandatory per-file post-verification only
/// for entries where the native IOCTL returned an unsupported error.
#[allow(clippy::too_many_arguments)]
pub fn execute_wof_batch_with<B, P, F>(
    validated: &ValidatedWofBatch,
    template_id: &'static str,
    guard: &PathGuard,
    backend: &B,
    runner: &P,
    windows_root: &Path,
    cancel: Option<&CancelToken>,
    on_progress: &mut F,
) -> Result<WofBatchExecutionReport, ActionError>
where
    B: WofBatchBackend + ?Sized,
    P: ProcessRunner,
    F: FnMut(ActionProgress),
{
    if cancel.is_some_and(CancelToken::is_cancelled) {
        return Err(ActionError::Cancelled {
            phase: "wof_preflight".to_string(),
            message: "WOF 批次执行在开始前已取消".to_string(),
        });
    }

    let root_path = Path::new(&validated.normalized_root);
    let root_snap = backend.inspect_target_root(root_path)?;
    if !root_snap.filesystem.eq_ignore_ascii_case("NTFS") {
        return Err(ActionError::UnsupportedFilesystem {
            path: root_path.to_path_buf(),
            filesystem: root_snap.filesystem,
            reason: "WOF transparent compression is only supported on NTFS volumes".to_string(),
        });
    }

    let total = validated.normalized_entries.len();
    let mut outcomes: Vec<Option<WofFileOutcome>> = vec![None; total];
    let mut fallback_indices: Vec<(usize, WofFileIdentitySnapshot)> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    on_progress(ActionProgress {
        phase: "wof_batch".to_string(),
        phase_label: match validated.mode {
            WofCompactMode::Compress => "正在执行 WOF 原地透明压缩".to_string(),
            WofCompactMode::Decompress => "正在执行 WOF 透明解压还原".to_string(),
        },
        files_done: 0,
        files_total: Some(total as u64),
        bytes_done: 0,
        bytes_total: None,
        percent: Some(0),
        cancellable: true,
        current_item: Some(validated.normalized_root.clone()),
    });

    for (idx, entry) in validated.normalized_entries.iter().enumerate() {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "wof_batch".to_string(),
                message: format!("WOF 批次已在处理第 {}/{} 个文件前取消", idx, total),
            });
        }

        let full_path = root_path.join(&entry.rel_path);
        let outcome = match backend.apply_native_on_handle(
            &root_snap,
            &full_path,
            entry,
            validated.mode,
            validated.algorithm,
            guard,
        ) {
            WofNativeApplyResult::Applied { before, after } => {
                let status = match validated.mode {
                    WofCompactMode::Compress => WofFileOutcomeStatus::Compressed,
                    WofCompactMode::Decompress => WofFileOutcomeStatus::Decompressed,
                };
                Some(WofFileOutcome {
                    rel_path: entry.rel_path.clone(),
                    status,
                    engine: Some(WofExecutionEngine::NativeHandleIoctl),
                    file_id: before.file_id,
                    volume_serial: before.volume_serial,
                    logical_bytes: Some(before.logical_bytes),
                    before_provider: Some(before.backing_provider),
                    before_physical_bytes: Some(before.physical_bytes),
                    before_mtime_ms: Some(before.mtime_ms),
                    after_provider: Some(after.backing_provider),
                    after_algorithm: after.backing_algorithm,
                    after_physical_bytes: Some(after.physical_bytes),
                    note: None,
                })
            }
            WofNativeApplyResult::NotBeneficial {
                before,
                after_physical_bytes,
            } => Some(WofFileOutcome {
                rel_path: entry.rel_path.clone(),
                status: WofFileOutcomeStatus::NotBeneficial,
                engine: Some(WofExecutionEngine::NativeHandleIoctl),
                file_id: before.file_id,
                volume_serial: before.volume_serial,
                logical_bytes: Some(before.logical_bytes),
                before_provider: Some(before.backing_provider),
                before_physical_bytes: Some(before.physical_bytes),
                before_mtime_ms: Some(before.mtime_ms),
                after_provider: Some(before.backing_provider),
                after_algorithm: before.backing_algorithm,
                after_physical_bytes: Some(after_physical_bytes),
                note: Some("compression_not_beneficial (Win32 344)".to_string()),
            }),
            WofNativeApplyResult::IdentityMismatch { before, reason } => Some(WofFileOutcome {
                rel_path: entry.rel_path.clone(),
                status: WofFileOutcomeStatus::SkippedIdentityMismatch,
                engine: None,
                file_id: entry.file_id,
                volume_serial: entry.volume_serial,
                logical_bytes: before.as_ref().map(|b| b.logical_bytes),
                before_provider: before.as_ref().map(|b| b.backing_provider),
                before_physical_bytes: before.as_ref().map(|b| b.physical_bytes),
                before_mtime_ms: before.as_ref().map(|b| b.mtime_ms),
                after_provider: None,
                after_algorithm: None,
                after_physical_bytes: None,
                note: Some(reason),
            }),
            WofNativeApplyResult::StateMismatch { before, reason } => Some(WofFileOutcome {
                rel_path: entry.rel_path.clone(),
                status: WofFileOutcomeStatus::SkippedStateMismatch,
                engine: None,
                file_id: before.file_id,
                volume_serial: before.volume_serial,
                logical_bytes: Some(before.logical_bytes),
                before_provider: Some(before.backing_provider),
                before_physical_bytes: Some(before.physical_bytes),
                before_mtime_ms: Some(before.mtime_ms),
                after_provider: Some(before.backing_provider),
                after_algorithm: before.backing_algorithm,
                after_physical_bytes: Some(before.physical_bytes),
                note: Some(reason),
            }),
            WofNativeApplyResult::Excluded { before, reason } => Some(WofFileOutcome {
                rel_path: entry.rel_path.clone(),
                status: WofFileOutcomeStatus::SkippedExcluded,
                engine: None,
                file_id: before.file_id,
                volume_serial: before.volume_serial,
                logical_bytes: Some(before.logical_bytes),
                before_provider: Some(before.backing_provider),
                before_physical_bytes: Some(before.physical_bytes),
                before_mtime_ms: Some(before.mtime_ms),
                after_provider: Some(before.backing_provider),
                after_algorithm: before.backing_algorithm,
                after_physical_bytes: Some(before.physical_bytes),
                note: Some(reason),
            }),
            WofNativeApplyResult::Locked(reason) => Some(WofFileOutcome {
                rel_path: entry.rel_path.clone(),
                status: WofFileOutcomeStatus::SkippedLocked,
                engine: None,
                file_id: entry.file_id,
                volume_serial: entry.volume_serial,
                logical_bytes: None,
                before_provider: None,
                before_physical_bytes: None,
                before_mtime_ms: None,
                after_provider: None,
                after_algorithm: None,
                after_physical_bytes: None,
                note: Some(reason),
            }),
            WofNativeApplyResult::NotFound(reason) => Some(WofFileOutcome {
                rel_path: entry.rel_path.clone(),
                status: WofFileOutcomeStatus::SkippedNotFound,
                engine: None,
                file_id: entry.file_id,
                volume_serial: entry.volume_serial,
                logical_bytes: None,
                before_provider: None,
                before_physical_bytes: None,
                before_mtime_ms: None,
                after_provider: None,
                after_algorithm: None,
                after_physical_bytes: None,
                note: Some(reason),
            }),
            WofNativeApplyResult::Unsupported { before, reason } => {
                if validated.allow_compact_fallback {
                    fallback_indices.push((idx, before));
                    None
                } else {
                    Some(WofFileOutcome {
                        rel_path: entry.rel_path.clone(),
                        status: WofFileOutcomeStatus::Failed,
                        engine: Some(WofExecutionEngine::NativeHandleIoctl),
                        file_id: before.file_id,
                        volume_serial: before.volume_serial,
                        logical_bytes: Some(before.logical_bytes),
                        before_provider: Some(before.backing_provider),
                        before_physical_bytes: Some(before.physical_bytes),
                        before_mtime_ms: Some(before.mtime_ms),
                        after_provider: Some(before.backing_provider),
                        after_algorithm: before.backing_algorithm,
                        after_physical_bytes: Some(before.physical_bytes),
                        note: Some(format!(
                            "native WOF IOCTL unsupported and compact.exe fallback disabled: {reason}"
                        )),
                    })
                }
            }
            WofNativeApplyResult::Failed { before, reason } => Some(WofFileOutcome {
                rel_path: entry.rel_path.clone(),
                status: WofFileOutcomeStatus::Failed,
                engine: Some(WofExecutionEngine::NativeHandleIoctl),
                file_id: entry.file_id,
                volume_serial: entry.volume_serial,
                logical_bytes: before.as_ref().map(|b| b.logical_bytes),
                before_provider: before.as_ref().map(|b| b.backing_provider),
                before_physical_bytes: before.as_ref().map(|b| b.physical_bytes),
                before_mtime_ms: before.as_ref().map(|b| b.mtime_ms),
                after_provider: before.as_ref().map(|b| b.backing_provider),
                after_algorithm: before.as_ref().and_then(|b| b.backing_algorithm),
                after_physical_bytes: before.as_ref().map(|b| b.physical_bytes),
                note: Some(reason),
            }),
        };

        if let Some(done) = outcome {
            outcomes[idx] = Some(done);
        }

        let pct = (((idx + 1) * 90) / total.max(1)).min(90) as u8;
        on_progress(ActionProgress {
            phase: "wof_batch".to_string(),
            phase_label: match validated.mode {
                WofCompactMode::Compress => "正在执行 WOF 原地透明压缩".to_string(),
                WofCompactMode::Decompress => "正在执行 WOF 透明解压还原".to_string(),
            },
            files_done: (idx + 1) as u64,
            files_total: Some(total as u64),
            bytes_done: 0,
            bytes_total: None,
            percent: Some(pct),
            cancellable: true,
            current_item: Some(entry.rel_path.clone()),
        });
    }

    let mut used_compact_fallback = false;

    if !fallback_indices.is_empty() {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "wof_compact_fallback".to_string(),
                message: "WOF compact.exe 兜底前已取消".to_string(),
            });
        }

        // Pre-verify every fallback target right before invoking `compact.exe` so unstable / drifted
        // file identities are never passed to the subprocess.
        let mut stable_fallback: Vec<(usize, WofFileIdentitySnapshot)> = Vec::new();
        for (idx, before) in fallback_indices {
            let entry = &validated.normalized_entries[idx];
            let full_path = root_path.join(&entry.rel_path);
            match backend.inspect_file_identity(&full_path) {
                Ok(fresh) => match verify_handle_snapshot_for_entry(
                    &root_snap,
                    &fresh,
                    entry,
                    validated.mode,
                    guard,
                ) {
                    Ok(()) => stable_fallback.push((idx, fresh)),
                    Err(WofPrecheckFailure::IdentityMismatch(reason)) => {
                        outcomes[idx] = Some(WofFileOutcome {
                            rel_path: entry.rel_path.clone(),
                            status: WofFileOutcomeStatus::SkippedIdentityMismatch,
                            engine: None,
                            file_id: entry.file_id,
                            volume_serial: entry.volume_serial,
                            logical_bytes: Some(fresh.logical_bytes),
                            before_provider: Some(fresh.backing_provider),
                            before_physical_bytes: Some(fresh.physical_bytes),
                            before_mtime_ms: Some(fresh.mtime_ms),
                            after_provider: None,
                            after_algorithm: None,
                            after_physical_bytes: None,
                            note: Some(format!("pre-fallback identity drift: {reason}")),
                        });
                    }
                    Err(WofPrecheckFailure::StateMismatch(reason)) => {
                        outcomes[idx] = Some(WofFileOutcome {
                            rel_path: entry.rel_path.clone(),
                            status: WofFileOutcomeStatus::SkippedStateMismatch,
                            engine: None,
                            file_id: fresh.file_id,
                            volume_serial: fresh.volume_serial,
                            logical_bytes: Some(fresh.logical_bytes),
                            before_provider: Some(fresh.backing_provider),
                            before_physical_bytes: Some(fresh.physical_bytes),
                            before_mtime_ms: Some(fresh.mtime_ms),
                            after_provider: Some(fresh.backing_provider),
                            after_algorithm: fresh.backing_algorithm,
                            after_physical_bytes: Some(fresh.physical_bytes),
                            note: Some(format!("pre-fallback state drift: {reason}")),
                        });
                    }
                    Err(WofPrecheckFailure::Excluded(reason)) => {
                        outcomes[idx] = Some(WofFileOutcome {
                            rel_path: entry.rel_path.clone(),
                            status: WofFileOutcomeStatus::SkippedExcluded,
                            engine: None,
                            file_id: fresh.file_id,
                            volume_serial: fresh.volume_serial,
                            logical_bytes: Some(fresh.logical_bytes),
                            before_provider: Some(fresh.backing_provider),
                            before_physical_bytes: Some(fresh.physical_bytes),
                            before_mtime_ms: Some(fresh.mtime_ms),
                            after_provider: Some(fresh.backing_provider),
                            after_algorithm: fresh.backing_algorithm,
                            after_physical_bytes: Some(fresh.physical_bytes),
                            note: Some(format!("pre-fallback exclusion: {reason}")),
                        });
                    }
                },
                Err(WofInspectError::NotFound(reason)) => {
                    outcomes[idx] = Some(WofFileOutcome {
                        rel_path: entry.rel_path.clone(),
                        status: WofFileOutcomeStatus::SkippedNotFound,
                        engine: None,
                        file_id: entry.file_id,
                        volume_serial: entry.volume_serial,
                        logical_bytes: Some(before.logical_bytes),
                        before_provider: Some(before.backing_provider),
                        before_physical_bytes: Some(before.physical_bytes),
                        before_mtime_ms: Some(before.mtime_ms),
                        after_provider: None,
                        after_algorithm: None,
                        after_physical_bytes: None,
                        note: Some(reason),
                    });
                }
                Err(WofInspectError::Locked(reason)) => {
                    outcomes[idx] = Some(WofFileOutcome {
                        rel_path: entry.rel_path.clone(),
                        status: WofFileOutcomeStatus::SkippedLocked,
                        engine: None,
                        file_id: entry.file_id,
                        volume_serial: entry.volume_serial,
                        logical_bytes: Some(before.logical_bytes),
                        before_provider: Some(before.backing_provider),
                        before_physical_bytes: Some(before.physical_bytes),
                        before_mtime_ms: Some(before.mtime_ms),
                        after_provider: None,
                        after_algorithm: None,
                        after_physical_bytes: None,
                        note: Some(reason),
                    });
                }
                Err(WofInspectError::PermissionDenied(reason) | WofInspectError::Other(reason)) => {
                    outcomes[idx] = Some(WofFileOutcome {
                        rel_path: entry.rel_path.clone(),
                        status: WofFileOutcomeStatus::Failed,
                        engine: None,
                        file_id: entry.file_id,
                        volume_serial: entry.volume_serial,
                        logical_bytes: Some(before.logical_bytes),
                        before_provider: Some(before.backing_provider),
                        before_physical_bytes: Some(before.physical_bytes),
                        before_mtime_ms: Some(before.mtime_ms),
                        after_provider: None,
                        after_algorithm: None,
                        after_physical_bytes: None,
                        note: Some(format!("pre-fallback inspection failed: {reason}")),
                    });
                }
            }
        }

        if !stable_fallback.is_empty() {
            used_compact_fallback = true;
            let compact_exe = resolve_system32_compact_exe(windows_root, template_id)?;
            let fallback_rels: Vec<&str> = stable_fallback
                .iter()
                .map(|(idx, _)| validated.normalized_entries[*idx].rel_path.as_str())
                .collect();
            let invocation = build_compact_exe_invocation(
                &compact_exe,
                validated.mode,
                validated.algorithm,
                &validated.normalized_root,
                &fallback_rels,
                template_id,
            )?;

            on_progress(ActionProgress {
                phase: "wof_compact_fallback".to_string(),
                phase_label: format!(
                    "原生 WOF 接口受限，已降级使用 System32\\compact.exe 处理 {} 个文件并逐项复验",
                    stable_fallback.len()
                ),
                files_done: (total - stable_fallback.len()) as u64,
                files_total: Some(total as u64),
                bytes_done: 0,
                bytes_total: None,
                percent: Some(92),
                cancellable: false,
                current_item: Some(compact_exe.clone()),
            });

            match runner.run(template_id, &invocation) {
                Ok(proc_out) => {
                    if proc_out.exit_code != 0 {
                        warnings.push(format!(
                            "compact.exe fallback exited with code {}; per-file status determined strictly by handle re-verification",
                            proc_out.exit_code
                        ));
                    }
                    // Mandatory per-file post-verification: NEVER trust `compact /I` exit code!
                    for (idx, before) in stable_fallback {
                        let entry = &validated.normalized_entries[idx];
                        let full_path = root_path.join(&entry.rel_path);
                        let verified = match backend.inspect_file_identity(&full_path) {
                            Ok(after) => verify_post_compact_snapshot(
                                &root_snap,
                                entry,
                                validated.mode,
                                validated.algorithm,
                                &before,
                                &after,
                            ),
                            Err(err) => WofFileOutcome {
                                rel_path: entry.rel_path.clone(),
                                status: WofFileOutcomeStatus::Failed,
                                engine: Some(WofExecutionEngine::CompactExeFallback),
                                file_id: entry.file_id,
                                volume_serial: entry.volume_serial,
                                logical_bytes: Some(before.logical_bytes),
                                before_provider: Some(before.backing_provider),
                                before_physical_bytes: Some(before.physical_bytes),
                                before_mtime_ms: Some(before.mtime_ms),
                                after_provider: None,
                                after_algorithm: None,
                                after_physical_bytes: None,
                                note: Some(format!("post-compact verification failed: {err:?}")),
                            },
                        };
                        outcomes[idx] = Some(verified);
                    }
                }
                Err(spawn_err) => {
                    warnings.push(format!("compact.exe fallback failed to run: {spawn_err}"));
                    for (idx, before) in stable_fallback {
                        let entry = &validated.normalized_entries[idx];
                        outcomes[idx] = Some(WofFileOutcome {
                            rel_path: entry.rel_path.clone(),
                            status: WofFileOutcomeStatus::Failed,
                            engine: Some(WofExecutionEngine::CompactExeFallback),
                            file_id: entry.file_id,
                            volume_serial: entry.volume_serial,
                            logical_bytes: Some(before.logical_bytes),
                            before_provider: Some(before.backing_provider),
                            before_physical_bytes: Some(before.physical_bytes),
                            before_mtime_ms: Some(before.mtime_ms),
                            after_provider: Some(before.backing_provider),
                            after_algorithm: before.backing_algorithm,
                            after_physical_bytes: Some(before.physical_bytes),
                            note: Some(format!("compact.exe spawn/execution error: {spawn_err}")),
                        });
                    }
                }
            }
        }
    }

    let entries: Vec<WofFileOutcome> = outcomes
        .into_iter()
        .enumerate()
        .map(|(idx, item)| {
            item.unwrap_or_else(|| {
                let entry = &validated.normalized_entries[idx];
                WofFileOutcome {
                    rel_path: entry.rel_path.clone(),
                    status: WofFileOutcomeStatus::Failed,
                    engine: None,
                    file_id: entry.file_id,
                    volume_serial: entry.volume_serial,
                    logical_bytes: None,
                    before_provider: None,
                    before_physical_bytes: None,
                    before_mtime_ms: None,
                    after_provider: None,
                    after_algorithm: None,
                    after_physical_bytes: None,
                    note: Some("internal error: missing per-file WOF outcome".to_string()),
                }
            })
        })
        .collect();

    let mut succeeded_count = 0usize;
    let mut skipped_count = 0usize;
    let mut failed_count = 0usize;
    let mut before_physical_bytes = 0u64;
    let mut after_physical_bytes = 0u64;

    for item in &entries {
        if item.status.is_success() {
            succeeded_count += 1;
            before_physical_bytes =
                before_physical_bytes.saturating_add(item.before_physical_bytes.unwrap_or(0));
            after_physical_bytes =
                after_physical_bytes.saturating_add(item.after_physical_bytes.unwrap_or(0));
        } else if item.status.is_skipped() {
            skipped_count += 1;
        } else {
            failed_count += 1;
        }
    }

    on_progress(ActionProgress {
        phase: "done".to_string(),
        phase_label: format!(
            "WOF 批次完成：成功 {succeeded_count}，跳过 {skipped_count}，失败 {failed_count}"
        ),
        files_done: total as u64,
        files_total: Some(total as u64),
        bytes_done: before_physical_bytes.saturating_sub(after_physical_bytes),
        bytes_total: None,
        percent: Some(100),
        cancellable: false,
        current_item: None,
    });

    Ok(WofBatchExecutionReport {
        mode: validated.mode,
        algorithm: validated.algorithm,
        target_root: validated.normalized_root.clone(),
        volume_serial: root_snap.volume_serial,
        total_entries: total,
        succeeded_count,
        skipped_count,
        failed_count,
        before_physical_bytes,
        after_physical_bytes,
        used_compact_fallback,
        entries,
        warnings,
    })
}

fn verify_post_compact_snapshot(
    root: &WofRootSnapshot,
    entry: &WofTargetEntry,
    mode: WofCompactMode,
    algorithm: WofAlgorithm,
    before: &WofFileIdentitySnapshot,
    after: &WofFileIdentitySnapshot,
) -> WofFileOutcome {
    // Reject if the file was replaced, moved cross-volume, gained hardlinks, or escaped root.
    if after.is_dir
        || after.volume_serial != root.volume_serial
        || after.volume_serial != entry.volume_serial
        || after.file_id != entry.file_id
        || after.hard_link_count != 1
        || !is_strictly_under(&after.final_path, &root.canonical_final_path)
    {
        return WofFileOutcome {
            rel_path: entry.rel_path.clone(),
            status: WofFileOutcomeStatus::SkippedIdentityMismatch,
            engine: Some(WofExecutionEngine::CompactExeFallback),
            file_id: entry.file_id,
            volume_serial: entry.volume_serial,
            logical_bytes: Some(before.logical_bytes),
            before_provider: Some(before.backing_provider),
            before_physical_bytes: Some(before.physical_bytes),
            before_mtime_ms: Some(before.mtime_ms),
            after_provider: Some(after.backing_provider),
            after_algorithm: after.backing_algorithm,
            after_physical_bytes: Some(after.physical_bytes),
            note: Some(format!(
                "post-compact identity verification failed (file_id={} vs {}, vol=0x{:08x} vs 0x{:08x}, links={})",
                after.file_id, entry.file_id, after.volume_serial, entry.volume_serial, after.hard_link_count
            )),
        };
    }

    match mode {
        WofCompactMode::Compress => {
            if after.reparse_kind == ReparsePointKind::WofFileCompressed
                && after.backing_provider == WOF_PROVIDER_FILE
                && after.backing_algorithm == Some(algorithm)
            {
                WofFileOutcome {
                    rel_path: entry.rel_path.clone(),
                    status: WofFileOutcomeStatus::Compressed,
                    engine: Some(WofExecutionEngine::CompactExeFallback),
                    file_id: before.file_id,
                    volume_serial: before.volume_serial,
                    logical_bytes: Some(before.logical_bytes),
                    before_provider: Some(before.backing_provider),
                    before_physical_bytes: Some(before.physical_bytes),
                    before_mtime_ms: Some(before.mtime_ms),
                    after_provider: Some(after.backing_provider),
                    after_algorithm: after.backing_algorithm,
                    after_physical_bytes: Some(after.physical_bytes),
                    note: None,
                }
            } else {
                WofFileOutcome {
                    rel_path: entry.rel_path.clone(),
                    status: WofFileOutcomeStatus::Failed,
                    engine: Some(WofExecutionEngine::CompactExeFallback),
                    file_id: before.file_id,
                    volume_serial: before.volume_serial,
                    logical_bytes: Some(before.logical_bytes),
                    before_provider: Some(before.backing_provider),
                    before_physical_bytes: Some(before.physical_bytes),
                    before_mtime_ms: Some(before.mtime_ms),
                    after_provider: Some(after.backing_provider),
                    after_algorithm: after.backing_algorithm,
                    after_physical_bytes: Some(after.physical_bytes),
                    note: Some(format!(
                        "compact.exe fallback did not establish WOF_PROVIDER_FILE ({:?}); observed reparse={:?} provider={} algo={:?}",
                        algorithm, after.reparse_kind, after.backing_provider, after.backing_algorithm
                    )),
                }
            }
        }
        WofCompactMode::Decompress => {
            if after.reparse_kind == ReparsePointKind::None && after.backing_provider == 0 {
                WofFileOutcome {
                    rel_path: entry.rel_path.clone(),
                    status: WofFileOutcomeStatus::Decompressed,
                    engine: Some(WofExecutionEngine::CompactExeFallback),
                    file_id: before.file_id,
                    volume_serial: before.volume_serial,
                    logical_bytes: Some(before.logical_bytes),
                    before_provider: Some(before.backing_provider),
                    before_physical_bytes: Some(before.physical_bytes),
                    before_mtime_ms: Some(before.mtime_ms),
                    after_provider: Some(0),
                    after_algorithm: None,
                    after_physical_bytes: Some(after.physical_bytes),
                    note: None,
                }
            } else {
                WofFileOutcome {
                    rel_path: entry.rel_path.clone(),
                    status: WofFileOutcomeStatus::Failed,
                    engine: Some(WofExecutionEngine::CompactExeFallback),
                    file_id: before.file_id,
                    volume_serial: before.volume_serial,
                    logical_bytes: Some(before.logical_bytes),
                    before_provider: Some(before.backing_provider),
                    before_physical_bytes: Some(before.physical_bytes),
                    before_mtime_ms: Some(before.mtime_ms),
                    after_provider: Some(after.backing_provider),
                    after_algorithm: after.backing_algorithm,
                    after_physical_bytes: Some(after.physical_bytes),
                    note: Some(format!(
                        "compact.exe fallback did not remove WOF backing; observed reparse={:?} provider={}",
                        after.reparse_kind, after.backing_provider
                    )),
                }
            }
        }
    }
}

/// Probes a real file under `target_root` to construct a [`WofTargetEntry`] populated with its
/// live NTFS `(file_id, volume_serial, expected_before_state)` for safe batch submission.
pub fn probe_wof_target_entry(
    target_root: &Path,
    rel_path: &str,
    mode: WofCompactMode,
) -> Result<WofTargetEntry, ActionError> {
    let tid = "wof_compact_user";
    let norm_rel = validate_wof_relative_path(rel_path, tid)?;
    let full = target_root.join(&norm_rel);
    let snap = WindowsWofBatchBackend
        .inspect_file_identity(&full)
        .map_err(|e| match e {
            WofInspectError::NotFound(_) => ActionError::PathNotFound { path: full },
            other => ActionError::InvalidPath {
                path: rel_path.to_string(),
                reason: format!("failed to probe WOF target identity: {other:?}"),
            },
        })?;
    let expected_before_state = match mode {
        WofCompactMode::Compress => WofExpectedBeforeState::Uncompressed {
            logical_bytes: Some(snap.logical_bytes),
        },
        WofCompactMode::Decompress => WofExpectedBeforeState::WofFileCompressed {
            algorithm: snap.backing_algorithm,
            logical_bytes: Some(snap.logical_bytes),
        },
    };
    Ok(WofTargetEntry {
        rel_path: norm_rel,
        file_id: snap.file_id,
        volume_serial: snap.volume_serial,
        expected_before_state,
    })
}

#[cfg(windows)]
mod win_wof_exec {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FileAttributeTagInfo, GetFileInformationByHandle,
        GetFileInformationByHandleEx, GetFinalPathNameByHandleW, GetVolumeInformationW,
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_ATTRIBUTE_TAG_INFO, FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
        FILE_SHARE_DELETE, FILE_SHARE_MODE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FILE_WRITE_ATTRIBUTES, GETFINALPATHNAMEBYHANDLE_FLAGS, OPEN_EXISTING, SYNCHRONIZE,
        VOLUME_NAME_DOS,
    };
    use windows::Win32::System::Ioctl::{
        FSCTL_DELETE_EXTERNAL_BACKING, FSCTL_GET_EXTERNAL_BACKING, FSCTL_SET_EXTERNAL_BACKING,
    };
    use windows::Win32::System::IO::DeviceIoControl;

    use super::{
        parse_wof_file_provider_info, verify_handle_snapshot_for_entry, WindowsWofBatchBackend,
        WofBatchBackend, WofCompactMode, WofExternalBackingInfo, WofFileIdentitySnapshot,
        WofInspectError, WofNativeApplyResult, WofPrecheckFailure, WofRootSnapshot, WofTargetEntry,
    };
    use crate::error::ActionError;
    use crate::guardrails::{
        canonicalize_action_path, classify_reparse_tag, PathGuard, ReparsePointKind,
        IO_REPARSE_TAG_WOF, WOF_CURRENT_VERSION, WOF_PROVIDER_FILE,
    };
    use crate::quarantine::physical_file_size;
    use crate::wof::{
        build_wof_file_provider_buffer, WofAlgorithm, WIN32_ERROR_COMPRESSION_NOT_BENEFICIAL,
    };

    struct OwnedHandle(HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() && !self.0 .0.is_null() {
                // SAFETY: owned Win32 handle obtained from `CreateFileW`.
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
    }

    fn to_wide_null(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn decode_wide_z(buf: &[u16]) -> String {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }

    fn win_err_code(err: &windows::core::Error) -> u32 {
        (err.code().0 & 0xFFFF) as u32
    }

    fn filetime_to_unix_ms(ft: FILETIME) -> i64 {
        const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
        let ticks = (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime);
        if ticks <= EPOCH_DIFF_100NS {
            0
        } else {
            ((ticks - EPOCH_DIFF_100NS) / 10_000) as i64
        }
    }

    fn query_final_path_canonical(handle: HANDLE) -> Result<String, String> {
        let mut buf = vec![0u16; 512];
        loop {
            // SAFETY: `handle` is valid and `buf` is writable UTF-16 storage.
            let len = unsafe {
                GetFinalPathNameByHandleW(
                    handle,
                    &mut buf,
                    GETFINALPATHNAMEBYHANDLE_FLAGS(FILE_NAME_NORMALIZED.0 | VOLUME_NAME_DOS.0),
                )
            };
            if len == 0 {
                return Err(format!(
                    "GetFinalPathNameByHandleW failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let len_usize = len as usize;
            if len_usize < buf.len() {
                let raw = String::from_utf16_lossy(&buf[..len_usize]);
                return canonicalize_action_path(&raw).map_err(|e| e.to_string());
            }
            buf.resize(len_usize + 1, 0);
        }
    }

    fn query_external_backing_full(handle: HANDLE) -> Option<WofExternalBackingInfo> {
        let mut buf = [0u8; 256];
        let mut returned = 0u32;
        // SAFETY: `handle` is valid and `buf` is writable stack storage.
        unsafe {
            DeviceIoControl(
                handle,
                FSCTL_GET_EXTERNAL_BACKING,
                None,
                0,
                Some(buf.as_mut_ptr().cast()),
                buf.len() as u32,
                Some(&mut returned),
                None,
            )
            .ok()?;
        }
        let len = (returned as usize).min(buf.len());
        parse_wof_file_provider_info(&buf[..len])
    }

    fn read_snapshot_from_handle(
        handle: HANDLE,
        full_path: &Path,
    ) -> Result<WofFileIdentitySnapshot, String> {
        let mut file_info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: `handle` is valid and `file_info` is writable stack storage.
        unsafe { GetFileInformationByHandle(handle, &mut file_info) }
            .map_err(|e| format!("GetFileInformationByHandle failed ({})", win_err_code(&e)))?;

        let final_path = query_final_path_canonical(handle)?;
        let file_id =
            (u64::from(file_info.nFileIndexHigh) << 32) | u64::from(file_info.nFileIndexLow);
        let logical_bytes =
            (u64::from(file_info.nFileSizeHigh) << 32) | u64::from(file_info.nFileSizeLow);
        let is_dir = (file_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0;

        let mut tag_info = FILE_ATTRIBUTE_TAG_INFO::default();
        // SAFETY: `handle` is valid and `tag_info` is writable stack storage.
        let has_tag = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileAttributeTagInfo,
                (&mut tag_info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
                std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        }
        .is_ok();

        let (reparse_kind, backing_info) = if has_tag {
            let tag_is_dir = (tag_info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
            if (tag_info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
                if !tag_is_dir && tag_info.ReparseTag == IO_REPARSE_TAG_WOF {
                    let info = query_external_backing_full(handle);
                    let pair = info.map(|i| (i.version, i.provider));
                    (classify_reparse_tag(false, tag_info.ReparseTag, pair), info)
                } else {
                    (
                        classify_reparse_tag(tag_is_dir, tag_info.ReparseTag, None),
                        None,
                    )
                }
            } else if !tag_is_dir {
                // Probe even when FILE_ATTRIBUTE_REPARSE_POINT is masked by Win11 Wof.sys.
                match query_external_backing_full(handle) {
                    Some(info) => (
                        classify_reparse_tag(
                            false,
                            IO_REPARSE_TAG_WOF,
                            Some((info.version, info.provider)),
                        ),
                        Some(info),
                    ),
                    None => (ReparsePointKind::None, None),
                }
            } else {
                (ReparsePointKind::None, None)
            }
        } else {
            (ReparsePointKind::Other, None)
        };

        let physical_bytes = if is_dir {
            0
        } else {
            physical_file_size(full_path, logical_bytes)
        };

        Ok(WofFileIdentitySnapshot {
            file_id,
            volume_serial: file_info.dwVolumeSerialNumber,
            logical_bytes,
            physical_bytes,
            hard_link_count: file_info.nNumberOfLinks,
            win_attributes: file_info.dwFileAttributes,
            mtime_ms: filetime_to_unix_ms(file_info.ftLastWriteTime),
            is_dir,
            reparse_kind,
            backing_provider: backing_info.map(|b| b.provider).unwrap_or(0),
            backing_algorithm: backing_info.and_then(|b| b.algorithm),
            final_path,
        })
    }

    fn is_unsupported_win32_code(code: u32) -> bool {
        matches!(code, 1 | 50 | 120 | 668 | 31)
    }

    impl WofBatchBackend for WindowsWofBatchBackend {
        fn inspect_target_root(&self, root: &Path) -> Result<WofRootSnapshot, ActionError> {
            let wide = to_wide_null(root.as_os_str());
            // SAFETY: `wide` is NUL-terminated; returned handle is owned by `OwnedHandle`.
            let raw = unsafe {
                CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    FILE_READ_ATTRIBUTES.0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAGS_AND_ATTRIBUTES(
                        FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0,
                    ),
                    None,
                )
            }
            .map_err(|e| {
                let code = win_err_code(&e);
                if matches!(code, 2 | 3) {
                    ActionError::PathNotFound {
                        path: root.to_path_buf(),
                    }
                } else {
                    ActionError::Io(std::io::Error::from_raw_os_error(code as i32))
                }
            })?;
            let handle = OwnedHandle(raw);

            let mut info = BY_HANDLE_FILE_INFORMATION::default();
            // SAFETY: `handle.0` is valid.
            unsafe { GetFileInformationByHandle(handle.0, &mut info) }.map_err(|e| {
                ActionError::Io(std::io::Error::from_raw_os_error(win_err_code(&e) as i32))
            })?;

            if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
                return Err(ActionError::InvalidCommandParameter {
                    template_id: "wof_compact_user",
                    parameter: "target_root",
                    reason: "target_root handle resolved to a reparse point".to_string(),
                });
            }
            if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) == 0 {
                return Err(ActionError::InvalidCommandParameter {
                    template_id: "wof_compact_user",
                    parameter: "target_root",
                    reason: "target_root handle is not a directory".to_string(),
                });
            }

            let canonical_final_path = query_final_path_canonical(handle.0).map_err(|reason| {
                ActionError::InvalidPath {
                    path: root.display().to_string(),
                    reason,
                }
            })?;

            let vol_root = format!(
                r"{}\",
                canonical_final_path
                    .get(..2)
                    .unwrap_or("c:")
                    .to_ascii_uppercase()
            );
            let wide_vol = to_wide_null(OsStr::new(&vol_root));
            let mut fs_buf = [0u16; 261];
            // SAFETY: `wide_vol` is NUL-terminated; `fs_buf` is writable.
            unsafe {
                GetVolumeInformationW(
                    PCWSTR(wide_vol.as_ptr()),
                    None,
                    None,
                    None,
                    None,
                    Some(&mut fs_buf),
                )
            }
            .map_err(|e| {
                ActionError::Io(std::io::Error::from_raw_os_error(win_err_code(&e) as i32))
            })?;

            Ok(WofRootSnapshot {
                canonical_final_path,
                volume_serial: info.dwVolumeSerialNumber,
                filesystem: decode_wide_z(&fs_buf),
            })
        }

        fn apply_native_on_handle(
            &self,
            root: &WofRootSnapshot,
            full_path: &Path,
            entry: &WofTargetEntry,
            mode: WofCompactMode,
            algorithm: WofAlgorithm,
            guard: &PathGuard,
        ) -> WofNativeApplyResult {
            let wide = to_wide_null(full_path.as_os_str());
            // Open WITHOUT `FILE_WRITE_DATA` / `GENERIC_WRITE`: opening a WOF-compressed file
            // with data-write access causes `Wof.sys` to transparently decompress it inside
            // `CreateFileW` BEFORE we can verify `file_id`, `volume_serial`, and expected state.
            // `FILE_READ_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE` with
            // exclusive share mode avoids premature decompression while authorizing both
            // `FSCTL_SET_EXTERNAL_BACKING` and `FSCTL_DELETE_EXTERNAL_BACKING`.
            let desired_access =
                FILE_READ_DATA.0 | FILE_READ_ATTRIBUTES.0 | FILE_WRITE_ATTRIBUTES.0 | SYNCHRONIZE.0;
            // SAFETY: `wide` is NUL-terminated; handle is owned by `OwnedHandle`.
            let raw = match unsafe {
                CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    desired_access,
                    FILE_SHARE_MODE(0),
                    None,
                    OPEN_EXISTING,
                    FILE_FLAGS_AND_ATTRIBUTES(
                        FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0,
                    ),
                    None,
                )
            } {
                Ok(h) => h,
                Err(e) => {
                    let code = win_err_code(&e);
                    return match code {
                        2 | 3 => {
                            WofNativeApplyResult::NotFound(format!("file not found (Win32 {code})"))
                        }
                        32 | 33 => WofNativeApplyResult::Locked(format!(
                            "file locked by another process (Win32 {code})"
                        )),
                        _ => WofNativeApplyResult::Failed {
                            before: None,
                            reason: format!("CreateFileW failed (Win32 {code})"),
                        },
                    };
                }
            };
            let handle = OwnedHandle(raw);

            let before = match read_snapshot_from_handle(handle.0, full_path) {
                Ok(s) => s,
                Err(reason) => {
                    return WofNativeApplyResult::Failed {
                        before: None,
                        reason,
                    };
                }
            };

            if let Err(precheck) =
                verify_handle_snapshot_for_entry(root, &before, entry, mode, guard)
            {
                return match precheck {
                    WofPrecheckFailure::IdentityMismatch(reason) => {
                        WofNativeApplyResult::IdentityMismatch {
                            before: Some(before),
                            reason,
                        }
                    }
                    WofPrecheckFailure::StateMismatch(reason) => {
                        WofNativeApplyResult::StateMismatch { before, reason }
                    }
                    WofPrecheckFailure::Excluded(reason) => {
                        WofNativeApplyResult::Excluded { before, reason }
                    }
                };
            }

            let mut returned = 0u32;
            let ioctl_res = match mode {
                WofCompactMode::Compress => {
                    let input = build_wof_file_provider_buffer(algorithm);
                    // SAFETY: `handle.0` is valid and `input` is a valid 20-byte WOF descriptor.
                    unsafe {
                        DeviceIoControl(
                            handle.0,
                            FSCTL_SET_EXTERNAL_BACKING,
                            Some(input.as_ptr().cast()),
                            input.len() as u32,
                            None,
                            0,
                            Some(&mut returned),
                            None,
                        )
                    }
                }
                WofCompactMode::Decompress => {
                    // SAFETY: `handle.0` is valid; `FSCTL_DELETE_EXTERNAL_BACKING` takes no input buffer.
                    unsafe {
                        DeviceIoControl(
                            handle.0,
                            FSCTL_DELETE_EXTERNAL_BACKING,
                            None,
                            0,
                            None,
                            0,
                            Some(&mut returned),
                            None,
                        )
                    }
                }
            };

            if let Err(err) = ioctl_res {
                let code = win_err_code(&err);
                drop(handle);
                if mode == WofCompactMode::Compress
                    && code == WIN32_ERROR_COMPRESSION_NOT_BENEFICIAL
                {
                    let after_phys = physical_file_size(full_path, before.logical_bytes);
                    return WofNativeApplyResult::NotBeneficial {
                        before,
                        after_physical_bytes: after_phys,
                    };
                }
                if is_unsupported_win32_code(code) {
                    return WofNativeApplyResult::Unsupported {
                        before,
                        reason: format!("WOF IOCTL unsupported (Win32 {code})"),
                    };
                }
                if matches!(code, 32 | 33) {
                    return WofNativeApplyResult::Locked(format!(
                        "WOF IOCTL blocked by active lock (Win32 {code})"
                    ));
                }
                return WofNativeApplyResult::Failed {
                    before: Some(before),
                    reason: format!("WOF IOCTL failed (Win32 {code})"),
                };
            }

            // Re-verify backing directly on the open handle before releasing it.
            let post_backing = query_external_backing_full(handle.0);
            let mut after = match read_snapshot_from_handle(handle.0, full_path) {
                Ok(s) => s,
                Err(reason) => {
                    return WofNativeApplyResult::Failed {
                        before: Some(before),
                        reason: format!("post-IOCTL handle verification failed: {reason}"),
                    };
                }
            };
            drop(handle);

            // Re-read compressed physical size after closing handle so NTFS flushes metadata.
            after.physical_bytes = physical_file_size(full_path, after.logical_bytes);

            match mode {
                WofCompactMode::Compress => {
                    let ok_backing = post_backing.is_some_and(|b| {
                        b.version == WOF_CURRENT_VERSION && b.provider == WOF_PROVIDER_FILE
                    });
                    if !ok_backing {
                        return WofNativeApplyResult::Failed {
                            before: Some(before),
                            reason: format!(
                                "FSCTL_SET_EXTERNAL_BACKING succeeded but post-backing was {post_backing:?}"
                            ),
                        };
                    }
                    WofNativeApplyResult::Applied { before, after }
                }
                WofCompactMode::Decompress => {
                    if post_backing.is_some() {
                        return WofNativeApplyResult::Failed {
                            before: Some(before),
                            reason: format!(
                                "FSCTL_DELETE_EXTERNAL_BACKING succeeded but backing still present: {post_backing:?}"
                            ),
                        };
                    }
                    WofNativeApplyResult::Applied { before, after }
                }
            }
        }

        fn inspect_file_identity(
            &self,
            full_path: &Path,
        ) -> Result<WofFileIdentitySnapshot, WofInspectError> {
            let wide = to_wide_null(full_path.as_os_str());
            // SAFETY: `wide` is NUL-terminated; handle is owned by `OwnedHandle`.
            let raw = unsafe {
                CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    FILE_READ_ATTRIBUTES.0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAGS_AND_ATTRIBUTES(
                        FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0,
                    ),
                    None,
                )
            }
            .map_err(|e| match win_err_code(&e) {
                2 | 3 => WofInspectError::NotFound(format!(
                    "file not found (Win32 {})",
                    win_err_code(&e)
                )),
                5 => WofInspectError::PermissionDenied("access denied (Win32 5)".to_string()),
                32 | 33 => {
                    WofInspectError::Locked(format!("file locked (Win32 {})", win_err_code(&e)))
                }
                code => {
                    WofInspectError::Other(format!("CreateFileW(inspect) failed (Win32 {code})"))
                }
            })?;
            let handle = OwnedHandle(raw);
            read_snapshot_from_handle(handle.0, full_path).map_err(WofInspectError::Other)
        }
    }
}

#[cfg(not(windows))]
impl WofBatchBackend for WindowsWofBatchBackend {
    fn inspect_target_root(&self, root: &Path) -> Result<WofRootSnapshot, ActionError> {
        Err(ActionError::UnsupportedFilesystem {
            path: root.to_path_buf(),
            filesystem: "non-windows".to_string(),
            reason: "WOF batch execution is only supported on Windows NTFS".to_string(),
        })
    }

    fn apply_native_on_handle(
        &self,
        _root: &WofRootSnapshot,
        _full_path: &Path,
        _entry: &WofTargetEntry,
        _mode: WofCompactMode,
        _algorithm: WofAlgorithm,
        _guard: &PathGuard,
    ) -> WofNativeApplyResult {
        WofNativeApplyResult::Failed {
            before: None,
            reason: "WOF batch execution is only supported on Windows NTFS".to_string(),
        }
    }

    fn inspect_file_identity(
        &self,
        _full_path: &Path,
    ) -> Result<WofFileIdentitySnapshot, WofInspectError> {
        Err(WofInspectError::Other(
            "WOF inspection is only supported on Windows NTFS".to_string(),
        ))
    }
}
