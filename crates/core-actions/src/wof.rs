//! WOF (Windows Overlay Filter) volume capability detection and stratified compression-ratio
//! estimator (`E4.4b`, Spec 08 §6.2 & §7.1).
//!
//! Safety & honesty invariants:
//! - Always runs in the normal-privilege caller process; never mutates the target directory or its
//!   files (all trial compressions happen inside a uniquely named, current-user ACL-protected
//!   temporary directory managed by an RAII `ScopedTempDir` guard).
//! - Rejects non-NTFS volumes and volumes without WOF support with
//!   [`ActionError::UnsupportedFilesystem`] (`unsupported_filesystem`) via a controlled trial
//!   probe rather than trusting Windows version numbers.
//! - Applies the full [`PathGuard`] compression blacklist (including anti-cheat directories) and
//!   all Spec 08 §6.2 hard file exclusions (product-fixed `4096`-byte minimum logical size,
//!   normal NTFS compression, sparse, encrypted, system, offline, cloud placeholders, existing WOF
//!   backing even when `Wof.sys` masks attributes, non-WOF reparse points, `hard_link_count > 1`,
//!   compressed/media/database/virtual-disk/AI-weight extensions, and `.bin` inside AI model
//!   weight fingerprint directories).
//! - Returns `estimated_reclaim = None` (never substituting `total_bytes` or `eligible_bytes`)
//!   when no eligible files exist, all candidates exceed `64 MiB`, permissions prevent reading,
//!   or temporary free space is insufficient.

use std::collections::{HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use core_protocol::CancelToken;
use serde::{Deserialize, Serialize};

use crate::error::ActionError;
use crate::guardrails::{
    canonicalize_action_path, is_anti_cheat_dir_name, is_metadata_reparse_point, PathGuard,
    ReparsePointKind,
};
use crate::quarantine::extract_drive_upper_str;

/// Product-fixed minimum logical file size eligible for WOF compression (`4096` bytes).
///
/// This is intentionally a fixed product threshold to avoid low-yield metadata overhead; it does
/// **not** claim to equal the allocation cluster size of every NTFS volume.
pub const WOF_MIN_FILE_LOGICAL_BYTES: u64 = 4096;
/// Maximum number of files copied and trial-compressed during stratified sampling.
pub const WOF_MAX_SAMPLE_FILES: usize = 64;
/// Maximum cumulative logical bytes copied during stratified sampling (`64 MiB`).
pub const WOF_MAX_SAMPLE_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
/// Lower multiplier applied to `saving_ratio` (`0.80`).
pub const WOF_SAVING_RATIO_LOW_FACTOR: f64 = 0.80;
/// Upper multiplier applied to `saving_ratio` (`1.05`).
pub const WOF_SAVING_RATIO_HIGH_FACTOR: f64 = 1.05;
/// Upper clamp applied to estimated saving ratio bounds (`0.75`).
pub const WOF_SAVING_RATIO_MAX_CLAMP: f64 = 0.75;
/// Minimum expected saving ratio required to flag `worth_compressing = true` (`5%`).
pub const WOF_WORTH_MIN_RATIO: f64 = 0.05;
/// Minimum expected saved bytes required to flag `worth_compressing = true` (`100 MiB`).
pub const WOF_WORTH_MIN_BYTES: u64 = 100 * 1024 * 1024;
/// Safety free-space headroom required on the sampling temp volume (`16 MiB`).
pub const WOF_TEMP_SPACE_HEADROOM_BYTES: u64 = 16 * 1024 * 1024;
/// Minimum free-space headroom required above the capability probe file (`1 MiB`).
pub const WOF_PROBE_SPACE_HEADROOM_BYTES: u64 = 1024 * 1024;
/// Basis label emitted in `estimated_reclaim.basis` (Spec 08 §3.1).
pub const WOF_ESTIMATE_BASIS: &str = "sampled_wof";
/// Maximum directory recursion depth during candidate discovery.
pub const WOF_MAX_WALK_DEPTH: usize = 64;
/// Minimum directory subtree bytes for inline AI model weight fingerprint (matches `core-rules`).
pub const WOF_AI_WEIGHT_MIN_DIR_BYTES: u64 = 1024 * 1024;
/// Strict lower percentage bound for inline AI model weight fingerprint (`> 70%`).
pub const WOF_AI_WEIGHT_MIN_RATIO_PCT: u64 = 70;

/// Win32 `FILE_PROVIDER_CURRENT_VERSION` (`winnt.h`).
pub const FILE_PROVIDER_CURRENT_VERSION: u32 = 1;
/// Win32 `FILE_PROVIDER_COMPRESSION_XPRESS4K` (`0`).
pub const FILE_PROVIDER_COMPRESSION_XPRESS4K: u32 = 0;
/// Win32 `FILE_PROVIDER_COMPRESSION_LZX` (`1`).
pub const FILE_PROVIDER_COMPRESSION_LZX: u32 = 1;
/// Win32 `FILE_PROVIDER_COMPRESSION_XPRESS8K` (`2`).
pub const FILE_PROVIDER_COMPRESSION_XPRESS8K: u32 = 2;
/// Win32 `FILE_PROVIDER_COMPRESSION_XPRESS16K` (`3`).
pub const FILE_PROVIDER_COMPRESSION_XPRESS16K: u32 = 3;
/// Win32 `ERROR_COMPRESSION_NOT_BENEFICIAL` (`344`).
pub const WIN32_ERROR_COMPRESSION_NOT_BENEFICIAL: u32 = 344;

/// Hard-excluded archive and already-compressed media extensions (Spec 08 §6.2, lowercase, no dot).
pub const WOF_EXCLUDED_ARCHIVE_MEDIA_EXTS: &[&str] = &[
    "zip", "7z", "rar", "gz", "bz2", "xz", "zst", "lz4", "cab", "mp4", "mkv", "avi", "mov", "webm",
    "mp3", "aac", "ogg", "flac", "jpg", "jpeg", "png", "webp", "avif", "heic", "woff2", "pdf",
];

/// Hard-excluded database and high-frequency random-write extensions (Spec 08 §6.2).
pub const WOF_EXCLUDED_DB_RANDOM_WRITE_EXTS: &[&str] = &[
    "db", "sqlite", "sqlite3", "wal", "shm", "mdb", "ldb", "sst", "ost", "pst", "vdf", "log",
];

/// Hard-excluded virtual disk and AI model weight extensions (Spec 08 §6.2).
pub const WOF_EXCLUDED_VHD_AI_WEIGHT_EXTS: &[&str] = &[
    "vhdx",
    "vhd",
    "vmdk",
    "vdi",
    "qcow2",
    "iso",
    "gguf",
    "safetensors",
    "ckpt",
    "onnx",
];

/// Extensions contributing to the AI model weight directory fingerprint (matches `core-rules`).
pub const WOF_AI_WEIGHT_FINGERPRINT_EXTS: &[&str] = &["gguf", "safetensors", "ckpt", "onnx"];

// Win32 file attribute flags (defined platform-independently for pure classification unit tests).
pub const WIN_ATTR_SYSTEM: u32 = 0x0000_0004;
pub const WIN_ATTR_DIRECTORY: u32 = 0x0000_0010;
pub const WIN_ATTR_SPARSE_FILE: u32 = 0x0000_0200;
pub const WIN_ATTR_REPARSE_POINT: u32 = 0x0000_0400;
pub const WIN_ATTR_COMPRESSED: u32 = 0x0000_0800;
pub const WIN_ATTR_OFFLINE: u32 = 0x0000_1000;
pub const WIN_ATTR_ENCRYPTED: u32 = 0x0000_4000;
pub const WIN_ATTR_RECALL_ON_OPEN: u32 = 0x0004_0000;
pub const WIN_ATTR_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

const PROBE_PATTERN: &[u8] = b"DiskPulse-WOF-Probe-0123456789ABCDEF";
const MIN_PROBE_BYTES: usize = 64 * 1024;
const MAX_PROBE_BYTES: usize = 4 * 1024 * 1024;
const COPY_CHUNK_BYTES: usize = 256 * 1024;

/// Supported WOF `FILE_PROVIDER` compression algorithms (Spec 08 §6.2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WofAlgorithm {
    /// Fastest decompression, lowest ratio (`FILE_PROVIDER_COMPRESSION_XPRESS4K = 0`).
    Xpress4k,
    /// Balanced default (`FILE_PROVIDER_COMPRESSION_XPRESS8K = 2`).
    #[default]
    Xpress8k,
    /// Higher compression ratio (`FILE_PROVIDER_COMPRESSION_XPRESS16K = 3`).
    Xpress16k,
    /// Maximum compression ratio for cold static files (`FILE_PROVIDER_COMPRESSION_LZX = 1`).
    Lzx,
}

impl WofAlgorithm {
    /// Returns the Win32 `FILE_PROVIDER_COMPRESSION_*` integer constant.
    pub const fn file_provider_id(self) -> u32 {
        match self {
            Self::Xpress4k => FILE_PROVIDER_COMPRESSION_XPRESS4K,
            Self::Xpress8k => FILE_PROVIDER_COMPRESSION_XPRESS8K,
            Self::Xpress16k => FILE_PROVIDER_COMPRESSION_XPRESS16K,
            Self::Lzx => FILE_PROVIDER_COMPRESSION_LZX,
        }
    }

    /// Parses a Win32 `FILE_PROVIDER_COMPRESSION_*` integer constant.
    pub const fn from_file_provider_id(id: u32) -> Option<Self> {
        match id {
            FILE_PROVIDER_COMPRESSION_XPRESS4K => Some(Self::Xpress4k),
            FILE_PROVIDER_COMPRESSION_LZX => Some(Self::Lzx),
            FILE_PROVIDER_COMPRESSION_XPRESS8K => Some(Self::Xpress8k),
            FILE_PROVIDER_COMPRESSION_XPRESS16K => Some(Self::Xpress16k),
            _ => None,
        }
    }

    /// Returns the canonical `compact.exe /exe:<arg>` and wire identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Xpress4k => "xpress4k",
            Self::Xpress8k => "xpress8k",
            Self::Xpress16k => "xpress16k",
            Self::Lzx => "lzx",
        }
    }
}

impl std::fmt::Display for WofAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for WofAlgorithm {
    type Err = ActionError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "xpress4k" => Ok(Self::Xpress4k),
            "xpress8k" => Ok(Self::Xpress8k),
            "xpress16k" => Ok(Self::Xpress16k),
            "lzx" => Ok(Self::Lzx),
            other => Err(ActionError::CorruptedData {
                message: format!("unknown WOF algorithm '{other}'"),
            }),
        }
    }
}

/// Builds the 20-byte `WOF_EXTERNAL_INFO` + `FILE_PROVIDER_EXTERNAL_INFO_V1` input buffer for
/// `FSCTL_SET_EXTERNAL_BACKING` (`0x0009030C`).
pub const fn build_wof_file_provider_buffer(algorithm: WofAlgorithm) -> [u8; 20] {
    let ver = crate::guardrails::WOF_CURRENT_VERSION.to_le_bytes();
    let prov = crate::guardrails::WOF_PROVIDER_FILE.to_le_bytes();
    let fp_ver = FILE_PROVIDER_CURRENT_VERSION.to_le_bytes();
    let algo = algorithm.file_provider_id().to_le_bytes();
    [
        ver[0], ver[1], ver[2], ver[3], prov[0], prov[1], prov[2], prov[3], fp_ver[0], fp_ver[1],
        fp_ver[2], fp_ver[3], algo[0], algo[1], algo[2], algo[3], 0, 0, 0, 0,
    ]
}

/// Builds the protected SDDL DACL applied atomically when creating a temporary sampling directory.
///
/// Blocks inherited ACEs (`D:P`) and grants Generic All (`GA`) with object/container inherit
/// (`OICI`) strictly to `user_sid` and `LocalSystem` (`SY`).
pub fn build_protected_temp_sddl(user_sid: &str) -> String {
    format!("D:P(A;OICI;GA;;;{user_sid})(A;OICI;GA;;;SY)")
}

/// Confidence tier matching `Spec 08 §3.1` (`low` / `medium` / `high`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WofEstimateConfidence {
    Low,
    Medium,
    High,
}

/// Honest reclaim estimate range produced by [`estimate_wof_compression`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WofEstimateRange {
    pub min_bytes: u64,
    pub max_bytes: u64,
    pub confidence: WofEstimateConfidence,
    pub basis: String,
}

/// Structured reason why `estimated_reclaim` is `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WofEstimateUnavailableReason {
    /// No files survived the hard exclusion rules.
    NoEligibleFiles,
    /// Eligible candidates exist, but every single one exceeds the `64 MiB` sampling cap.
    AllCandidatesTooLarge,
    /// Caller lacked permission to read the target directory or sampled files, or create a temp dir.
    PermissionDenied,
    /// Sampling temporary volume lacked sufficient free space (including headroom).
    InsufficientTempSpace,
    /// Could not create a writable ACL-protected temporary directory on any eligible NTFS volume.
    TempDirUnavailable,
    /// Sampling completed with zero usable measurements (e.g. concurrent locks or removals).
    SamplingFailed,
}

/// Reason a single file was excluded from WOF compression candidacy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WofFileExclusionReason {
    TooSmall,
    CloudPlaceholder,
    NtfsCompressed,
    SparseFile,
    EncryptedFile,
    SystemFile,
    OfflineFile,
    AlreadyCompressedExt,
    DatabaseOrRandomWriteExt,
    VirtualDiskOrAiWeightExt,
    AiWeightBinFile,
    AlreadyWof,
    ReparsePoint,
    HardLink,
}

/// Breakdown of directories and files skipped by Spec 08 §6.2 hard exclusions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WofExclusionCounts {
    pub blacklist_dirs: u64,
    pub anti_cheat_dirs: u64,
    pub reparse_points: u64,
    pub too_small: u64,
    pub ntfs_compressed: u64,
    pub sparse_files: u64,
    pub encrypted_files: u64,
    pub system_files: u64,
    pub offline_files: u64,
    pub cloud_placeholders: u64,
    pub already_wof: u64,
    pub hardlinks: u64,
    pub already_compressed_ext: u64,
    pub database_or_random_write_ext: u64,
    pub virtual_disk_or_ai_weight_ext: u64,
    pub ai_weight_bin_files: u64,
    pub unreadable_entries: u64,
    pub unreadable_files: u64,
}

impl WofExclusionCounts {
    /// Total excluded files (excluding directory-level skips).
    pub const fn total_excluded_files(&self) -> u64 {
        self.too_small
            + self.ntfs_compressed
            + self.sparse_files
            + self.encrypted_files
            + self.system_files
            + self.offline_files
            + self.cloud_placeholders
            + self.already_wof
            + self.hardlinks
            + self.already_compressed_ext
            + self.database_or_random_write_ext
            + self.virtual_disk_or_ai_weight_ext
            + self.ai_weight_bin_files
            + self.unreadable_files
    }
}

/// Volume metadata queried before sampling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WofVolumeInfo {
    /// Canonical uppercase volume prefix without trailing slash (e.g. `"C:"`).
    pub volume: String,
    /// Filesystem name from `GetVolumeInformationW` (e.g. `"NTFS"`, `"exFAT"`).
    pub filesystem: String,
    /// Volume serial number from `GetVolumeInformationW`.
    pub volume_serial: u32,
    /// Allocation unit (cluster) size in bytes (`sectors_per_cluster * bytes_per_sector`).
    pub cluster_size_bytes: u64,
    /// Free bytes available to the calling user (`GetDiskFreeSpaceExW`).
    pub free_bytes_available: u64,
}

/// Sampling temp-directory placement metadata surfaced for transparency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WofSamplingEnvironment {
    /// Volume where the ACL-protected RAII temp directory was created (e.g. `"C:"`).
    pub temp_volume: String,
    /// Whether the temp directory was on the exact same volume as `target_path`.
    pub temp_dir_on_same_volume: bool,
    /// Allocation cluster size (bytes) of the target volume.
    pub target_cluster_size_bytes: u64,
    /// Allocation cluster size (bytes) of the temp volume.
    pub temp_cluster_size_bytes: u64,
    /// `true` when `target_cluster_size_bytes != temp_cluster_size_bytes`.
    pub cluster_size_mismatch: bool,
    /// `true` when the controlled WOF capability probe ran directly on the target volume.
    pub wof_probe_on_target_volume: bool,
}

/// Candidate file metadata used by [`select_stratified_sample`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WofCandidate {
    pub path: PathBuf,
    pub rel_path_lower: String,
    pub logical_bytes: u64,
    pub physical_bytes: u64,
    pub(crate) dir_id: usize,
}

impl WofCandidate {
    /// Creates a candidate record for deterministic unit testing of [`select_stratified_sample`].
    pub fn new(
        path: PathBuf,
        rel_path_lower: String,
        logical_bytes: u64,
        physical_bytes: u64,
    ) -> Self {
        Self {
            path,
            rel_path_lower,
            logical_bytes,
            physical_bytes,
            dir_id: 0,
        }
    }
}

/// Full report returned by [`estimate_wof_compression`] and [`estimate_wof_compression_with`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WofEstimateReport {
    pub target_path: String,
    pub canonical_path: String,
    pub volume: String,
    pub filesystem: String,
    pub algorithm: WofAlgorithm,
    /// Product-fixed minimum logical size threshold (`4096` bytes).
    pub min_file_logical_bytes: u64,
    /// Honest estimated reclaim range (`None` when sampling could not produce a valid estimate).
    pub estimated_reclaim: Option<WofEstimateRange>,
    /// Present when `estimated_reclaim` is `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<WofEstimateUnavailableReason>,
    /// Human-readable message explaining why `estimated_reclaim` is `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable_message: Option<String>,
    /// Physical-byte weighted `(sample_before_physical - sample_after_physical) / sample_before_physical`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saving_ratio: Option<f64>,
    /// Point estimate `round(eligible_physical_bytes * clamp(saving_ratio, 0, 0.75))`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_saved_bytes: Option<u64>,
    /// `true` iff `estimated_reclaim.is_some()` and `saving_ratio >= 5%` and `expected_saved_bytes >= 100 MiB`.
    pub worth_compressing: bool,
    pub total_files_scanned: u64,
    pub eligible_files: u64,
    pub eligible_logical_bytes: u64,
    pub eligible_physical_bytes: u64,
    /// Eligible candidates larger than `64 MiB` (counted in `eligible_*`, excluded from sampling).
    pub oversized_candidates: u64,
    pub oversized_candidate_bytes: u64,
    pub sampled_files: u64,
    pub sampled_logical_bytes: u64,
    pub sample_before_physical_bytes: u64,
    pub sample_after_physical_bytes: u64,
    pub exclusions: WofExclusionCounts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sampling_env: Option<WofSamplingEnvironment>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Optional caller-supplied hints for [`estimate_wof_compression`].
#[derive(Debug, Clone, Default)]
pub struct WofEstimateOptions {
    /// Optional preferred parent directory for the RAII temp dir (used only if on the same volume
    /// as `target_path` and already an existing directory, e.g. portable `data_dir`).
    pub preferred_same_volume_temp_dir: Option<PathBuf>,
    /// Optional normalized directory paths already known to match `FingerprintKind::AiModelWeights`
    /// (e.g. from `DesktopState`'s cached scan), in addition to the inline subtree rollup.
    pub known_ai_weight_dirs: Vec<String>,
    /// Optional override for temp free-space headroom (defaults to [`WOF_TEMP_SPACE_HEADROOM_BYTES`]).
    pub temp_space_headroom_bytes: Option<u64>,
}

/// Per-file OS probe result returned by [`WofRuntime::probe_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WofFileProbe {
    pub hard_link_count: u32,
    pub reparse_kind: ReparsePointKind,
    pub physical_bytes: u64,
}

/// Outcome of compressing a temporary sample file in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WofCompressOutcome {
    /// WOF compression succeeded and reduced (or kept) physical allocation.
    Compressed { after_physical_bytes: u64 },
    /// Kernel returned `ERROR_COMPRESSION_NOT_BENEFICIAL` (`344`); zero saving.
    NotBeneficial { after_physical_bytes: u64 },
}

/// Error returned by [`WofRuntime`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WofRuntimeError {
    /// Target filesystem/OS rejected WOF (`ERROR_INVALID_FUNCTION`, `ERROR_NOT_SUPPORTED`, etc.).
    Unsupported(String),
    /// Caller lacks permission (`ERROR_ACCESS_DENIED`).
    PermissionDenied(String),
    /// Disk/volume ran out of free space (`ERROR_DISK_FULL` / `ERROR_HANDLE_DISK_FULL`).
    DiskFull(String),
    /// Cooperative cancellation triggered mid-operation.
    Cancelled,
    /// Any other I/O or Win32 error.
    Other(String),
}

/// Injectable OS runtime boundary for deterministic testing of [`estimate_wof_compression_with`].
pub trait WofRuntime {
    fn query_volume_info(&self, volume: &str) -> Result<WofVolumeInfo, WofRuntimeError>;
    fn probe_file(&self, path: &Path, logical_bytes: u64) -> Result<WofFileProbe, WofRuntimeError>;
    fn create_protected_temp_dir(
        &self,
        parent: &Path,
        name: &str,
    ) -> Result<PathBuf, WofRuntimeError>;
    fn physical_size(&self, path: &Path, fallback_logical: u64) -> u64;
    fn compress_temp_file(
        &self,
        path: &Path,
        algorithm: WofAlgorithm,
        verify_backing: bool,
    ) -> Result<WofCompressOutcome, WofRuntimeError>;
    fn copy_sample_file(
        &self,
        src: &Path,
        dst: &Path,
        max_bytes: u64,
        cancel: Option<&CancelToken>,
    ) -> Result<u64, WofRuntimeError>;
    fn system_temp_dir(&self) -> PathBuf {
        std::env::temp_dir()
    }
}

/// Production Windows runtime powered by Win32 `GetVolumeInformationW`, `GetDiskFreeSpaceW`,
/// `GetDiskFreeSpaceExW`, `CreateDirectoryW` (with SDDL `SECURITY_ATTRIBUTES`),
/// `FSCTL_SET_EXTERNAL_BACKING`, `FSCTL_GET_EXTERNAL_BACKING`, and `GetCompressedFileSizeW`.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsWofRuntime;

/// RAII guard that removes the temporary sampling directory on drop (including early returns,
/// cancellation, and panics), clearing leftover `readonly` bits on best-effort retry.
struct ScopedTempDir {
    path: PathBuf,
}

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        if fs::remove_dir_all(&self.path).is_err() {
            if let Ok(entries) = fs::read_dir(&self.path) {
                for entry in entries.flatten() {
                    clear_readonly_best_effort(&entry.path());
                }
            }
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn clear_readonly_best_effort(path: &Path) {
    #[cfg(windows)]
    {
        win_wof::clear_readonly_windows(path);
    }
    #[cfg(not(windows))]
    {
        let _ = path;
    }
}

/// Extracts the lowercase ASCII file extension (without leading `.`), if any.
fn lowercase_ext(file_name: &str) -> Option<String> {
    let (_, ext) = file_name.rsplit_once('.')?;
    if ext.is_empty() {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

/// Returns `true` if `file_name` has one of the 4 AI model weight fingerprint extensions.
pub fn is_ai_weight_fingerprint_file(file_name: &str) -> bool {
    let Some((_, ext)) = file_name.rsplit_once('.') else {
        return false;
    };
    WOF_AI_WEIGHT_FINGERPRINT_EXTS
        .iter()
        .any(|e| ext.eq_ignore_ascii_case(e))
}

/// Pure, cheap (zero-syscall) file exclusion classifier for Spec 08 §6.2.
///
/// Does not evaluate `.bin` against AI weight fingerprint directories (done post-rollup in
/// [`estimate_wof_compression_with`]) or probe hard links / hidden WOF backing (done via
/// [`WofRuntime::probe_file`]).
pub fn classify_cheap_file_exclusion(
    file_name: &str,
    logical_bytes: u64,
    win_attributes: u32,
) -> Option<WofFileExclusionReason> {
    if logical_bytes < WOF_MIN_FILE_LOGICAL_BYTES {
        return Some(WofFileExclusionReason::TooSmall);
    }
    if (win_attributes & (WIN_ATTR_RECALL_ON_OPEN | WIN_ATTR_RECALL_ON_DATA_ACCESS)) != 0 {
        return Some(WofFileExclusionReason::CloudPlaceholder);
    }
    if (win_attributes & WIN_ATTR_COMPRESSED) != 0 {
        return Some(WofFileExclusionReason::NtfsCompressed);
    }
    if (win_attributes & WIN_ATTR_SPARSE_FILE) != 0 {
        return Some(WofFileExclusionReason::SparseFile);
    }
    if (win_attributes & WIN_ATTR_ENCRYPTED) != 0 {
        return Some(WofFileExclusionReason::EncryptedFile);
    }
    if (win_attributes & WIN_ATTR_SYSTEM) != 0 {
        return Some(WofFileExclusionReason::SystemFile);
    }
    if (win_attributes & WIN_ATTR_OFFLINE) != 0 {
        return Some(WofFileExclusionReason::OfflineFile);
    }
    if let Some(ext) = lowercase_ext(file_name) {
        if WOF_EXCLUDED_ARCHIVE_MEDIA_EXTS.contains(&ext.as_str()) {
            return Some(WofFileExclusionReason::AlreadyCompressedExt);
        }
        if WOF_EXCLUDED_DB_RANDOM_WRITE_EXTS.contains(&ext.as_str()) {
            return Some(WofFileExclusionReason::DatabaseOrRandomWriteExt);
        }
        if WOF_EXCLUDED_VHD_AI_WEIGHT_EXTS.contains(&ext.as_str()) {
            return Some(WofFileExclusionReason::VirtualDiskOrAiWeightExt);
        }
    }
    None
}

/// Pure probe-stage file exclusion classifier (hard links + reparse/WOF backing).
pub const fn classify_probe_file_exclusion(probe: WofFileProbe) -> Option<WofFileExclusionReason> {
    match probe.reparse_kind {
        ReparsePointKind::WofFileCompressed | ReparsePointKind::WofWimBacked => {
            Some(WofFileExclusionReason::AlreadyWof)
        }
        ReparsePointKind::CloudPlaceholder => Some(WofFileExclusionReason::CloudPlaceholder),
        ReparsePointKind::NameSurrogate | ReparsePointKind::Other => {
            Some(WofFileExclusionReason::ReparsePoint)
        }
        ReparsePointKind::None => {
            if probe.hard_link_count > 1 {
                Some(WofFileExclusionReason::HardLink)
            } else {
                None
            }
        }
    }
}

/// Returns the deterministic BFS-midpoint traversal order over `0..len` so any prefix spans low,
/// middle, and high elements of a sorted slice evenly.
fn interleaved_midpoint_order(len: usize) -> Vec<usize> {
    let mut out = Vec::with_capacity(len);
    if len == 0 {
        return out;
    }
    let mut queue = VecDeque::new();
    queue.push_back((0usize, len));
    while let Some((lo, hi)) = queue.pop_front() {
        if lo >= hi {
            continue;
        }
        let mid = lo + (hi - lo) / 2;
        out.push(mid);
        if lo < mid {
            queue.push_back((lo, mid));
        }
        if mid + 1 < hi {
            queue.push_back((mid + 1, hi));
        }
    }
    out
}

/// Deterministically selects a stratified sample of up to `max_files` files whose cumulative
/// logical size does not exceed `max_total_bytes`.
///
/// Candidates with `logical_bytes > max_total_bytes` or `logical_bytes < WOF_MIN_FILE_LOGICAL_BYTES`
/// are skipped (they remain part of the caller's `eligible_*` totals).
///
/// Returns indices into `candidates`.
pub fn select_stratified_sample(
    candidates: &[WofCandidate],
    max_files: usize,
    max_total_bytes: u64,
) -> Vec<usize> {
    if candidates.is_empty() || max_files == 0 || max_total_bytes < WOF_MIN_FILE_LOGICAL_BYTES {
        return Vec::new();
    }

    const STRATUM_0_END: u64 = 64 * 1024; // 4 KiB .. 64 KiB
    const STRATUM_1_END: u64 = 1024 * 1024; // 64 KiB .. 1 MiB
    const STRATUM_2_END: u64 = 8 * 1024 * 1024; // 1 MiB .. 8 MiB
                                                // 8 MiB ..= max_total_bytes

    let mut buckets: [Vec<usize>; 4] = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    for (idx, c) in candidates.iter().enumerate() {
        if c.logical_bytes < WOF_MIN_FILE_LOGICAL_BYTES || c.logical_bytes > max_total_bytes {
            continue;
        }
        let b = if c.logical_bytes < STRATUM_0_END {
            0
        } else if c.logical_bytes < STRATUM_1_END {
            1
        } else if c.logical_bytes < STRATUM_2_END {
            2
        } else {
            3
        };
        buckets[b].push(idx);
    }

    let mut ordered_queues: [VecDeque<usize>; 4] = std::array::from_fn(|b| {
        let bucket = &mut buckets[b];
        bucket.sort_by(|&a, &b| {
            candidates[a]
                .logical_bytes
                .cmp(&candidates[b].logical_bytes)
                .then_with(|| {
                    candidates[a]
                        .rel_path_lower
                        .cmp(&candidates[b].rel_path_lower)
                })
        });
        let order = interleaved_midpoint_order(bucket.len());
        order.into_iter().map(|pos| bucket[pos]).collect()
    });

    let mut selected = Vec::new();
    let mut used_bytes: u64 = 0;

    while selected.len() < max_files {
        let mut picked_this_round = false;
        for queue in &mut ordered_queues {
            if selected.len() >= max_files {
                break;
            }
            let remaining = max_total_bytes.saturating_sub(used_bytes);
            if remaining < WOF_MIN_FILE_LOGICAL_BYTES {
                break;
            }
            while let Some(cand_idx) = queue.pop_front() {
                let sz = candidates[cand_idx].logical_bytes;
                if sz <= remaining {
                    used_bytes = used_bytes.saturating_add(sz);
                    selected.push(cand_idx);
                    picked_this_round = true;
                    break;
                }
            }
        }
        if !picked_this_round {
            break;
        }
    }

    selected
}

/// Result of the pure [`compute_wof_estimate_math`] formula (Spec 08 §6.2).
#[derive(Debug, Clone, PartialEq)]
pub struct WofEstimateMath {
    pub saving_ratio: f64,
    pub low_ratio: f64,
    pub high_ratio: f64,
    pub min_bytes: u64,
    pub max_bytes: u64,
    pub expected_saved_bytes: u64,
    pub worth_compressing: bool,
}

/// Computes the Spec 08 §6.2 physical-byte weighted saving ratio and clamped reclaim range:
/// - `saving_ratio = (sample_before_physical - sample_after_physical) / sample_before_physical`
/// - `[low_ratio, high_ratio] = [0.80 * saving_ratio, 1.05 * saving_ratio]` clamped to `[0.0, 0.75]`
/// - `worth_compressing = saving_ratio >= 0.05 && expected_saved_bytes >= 100 MiB`
///
/// Returns `None` when `sample_before_physical == 0`.
pub fn compute_wof_estimate_math(
    sample_before_physical: u64,
    sample_after_physical: u64,
    eligible_physical_bytes: u64,
) -> Option<WofEstimateMath> {
    if sample_before_physical == 0 {
        return None;
    }
    let saved = sample_before_physical.saturating_sub(sample_after_physical);
    let saving_ratio = (saved as f64) / (sample_before_physical as f64);
    let low_ratio =
        (saving_ratio * WOF_SAVING_RATIO_LOW_FACTOR).clamp(0.0, WOF_SAVING_RATIO_MAX_CLAMP);
    let high_ratio =
        (saving_ratio * WOF_SAVING_RATIO_HIGH_FACTOR).clamp(0.0, WOF_SAVING_RATIO_MAX_CLAMP);
    let clamped_point = saving_ratio.clamp(0.0, WOF_SAVING_RATIO_MAX_CLAMP);

    let elig = eligible_physical_bytes as f64;
    let min_bytes = (elig * low_ratio).floor().max(0.0) as u64;
    let max_bytes = ((elig * high_ratio).round().max(0.0) as u64).max(min_bytes);
    let expected_saved_bytes = (elig * clamped_point).round().max(0.0) as u64;
    let worth_compressing =
        saving_ratio >= WOF_WORTH_MIN_RATIO && expected_saved_bytes >= WOF_WORTH_MIN_BYTES;

    Some(WofEstimateMath {
        saving_ratio,
        low_ratio,
        high_ratio,
        min_bytes,
        max_bytes,
        expected_saved_bytes,
        worth_compressing,
    })
}

fn compute_confidence(
    env: &WofSamplingEnvironment,
    report: &WofEstimateReport,
) -> WofEstimateConfidence {
    if !env.temp_dir_on_same_volume
        || env.cluster_size_mismatch
        || report.sampled_files < 8
        || report.exclusions.unreadable_files > 0
        || (report.eligible_physical_bytes > 0
            && u128::from(report.oversized_candidate_bytes) * 2
                > u128::from(report.eligible_physical_bytes))
    {
        return WofEstimateConfidence::Low;
    }
    let all_sampled =
        report.oversized_candidates == 0 && report.sampled_files == report.eligible_files;
    let high_coverage = report.eligible_logical_bytes > 0
        && u128::from(report.sampled_logical_bytes) * 10
            >= u128::from(report.eligible_logical_bytes);
    if all_sampled || (report.sampled_files >= 16 && high_coverage) {
        WofEstimateConfidence::High
    } else {
        WofEstimateConfidence::Medium
    }
}

fn next_unique_temp_dir_name() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    format!(".DiskPulseWofSample-{pid}-{nanos:x}-{seq:04x}")
}

fn check_cancelled(cancel: Option<&CancelToken>) -> Result<(), ActionError> {
    if cancel.is_some_and(CancelToken::is_cancelled) {
        return Err(ActionError::Cancelled {
            phase: "wof_estimate".to_string(),
            message: "WOF 抽样估算已取消，未改动目标目录。".to_string(),
        });
    }
    Ok(())
}

fn write_probe_file(path: &Path, size_bytes: usize) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    let mut remaining = size_bytes;
    let mut block = Vec::with_capacity(4096);
    while block.len() < 4096 {
        let take = (4096 - block.len()).min(PROBE_PATTERN.len());
        block.extend_from_slice(&PROBE_PATTERN[..take]);
    }
    while remaining > 0 {
        let n = remaining.min(block.len());
        file.write_all(&block[..n])?;
        remaining -= n;
    }
    file.flush()
}

fn normalize_dir_key(raw: &str) -> String {
    canonicalize_action_path(raw)
        .unwrap_or_else(|_| raw.replace('/', "\\").trim_end_matches('\\').to_string())
        .to_ascii_lowercase()
}

fn is_under_any_dir(norm_lower: &str, dirs_lower: &[String]) -> bool {
    dirs_lower.iter().any(|root| {
        norm_lower == root
            || norm_lower
                .strip_prefix(root.as_str())
                .is_some_and(|rest| rest.starts_with('\\'))
    })
}

fn file_win_attributes(meta: &fs::Metadata) -> u32 {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes()
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        0
    }
}

fn record_exclusion(counts: &mut WofExclusionCounts, reason: WofFileExclusionReason) {
    match reason {
        WofFileExclusionReason::TooSmall => counts.too_small += 1,
        WofFileExclusionReason::CloudPlaceholder => counts.cloud_placeholders += 1,
        WofFileExclusionReason::NtfsCompressed => counts.ntfs_compressed += 1,
        WofFileExclusionReason::SparseFile => counts.sparse_files += 1,
        WofFileExclusionReason::EncryptedFile => counts.encrypted_files += 1,
        WofFileExclusionReason::SystemFile => counts.system_files += 1,
        WofFileExclusionReason::OfflineFile => counts.offline_files += 1,
        WofFileExclusionReason::AlreadyCompressedExt => counts.already_compressed_ext += 1,
        WofFileExclusionReason::DatabaseOrRandomWriteExt => {
            counts.database_or_random_write_ext += 1;
        }
        WofFileExclusionReason::VirtualDiskOrAiWeightExt => {
            counts.virtual_disk_or_ai_weight_ext += 1;
        }
        WofFileExclusionReason::AiWeightBinFile => counts.ai_weight_bin_files += 1,
        WofFileExclusionReason::AlreadyWof => counts.already_wof += 1,
        WofFileExclusionReason::ReparsePoint => counts.reparse_points += 1,
        WofFileExclusionReason::HardLink => counts.hardlinks += 1,
    }
}

struct DirRollupNode {
    norm_lower: String,
    parent: Option<usize>,
    total_bytes: u64,
    ai_weight_bytes: u64,
    ai_weight_files: u64,
}

fn make_unavailable_report(
    base: WofEstimateReport,
    reason: WofEstimateUnavailableReason,
    message: impl Into<String>,
) -> WofEstimateReport {
    WofEstimateReport {
        estimated_reclaim: None,
        unavailable_reason: Some(reason),
        unavailable_message: Some(message.into()),
        saving_ratio: None,
        expected_saved_bytes: None,
        worth_compressing: false,
        ..base
    }
}

/// Runs WOF volume capability detection and stratified compression-ratio estimation on `target_path`
/// using the production [`WindowsWofRuntime`].
pub fn estimate_wof_compression(
    target_path: &Path,
    algorithm: WofAlgorithm,
    guard: &PathGuard,
    options: &WofEstimateOptions,
    cancel: Option<&CancelToken>,
) -> Result<WofEstimateReport, ActionError> {
    estimate_wof_compression_with(
        target_path,
        algorithm,
        guard,
        options,
        cancel,
        &WindowsWofRuntime,
    )
}

/// Dependency-injected variant of [`estimate_wof_compression`] for deterministic testing.
pub fn estimate_wof_compression_with<R: WofRuntime>(
    target_path: &Path,
    algorithm: WofAlgorithm,
    guard: &PathGuard,
    options: &WofEstimateOptions,
    cancel: Option<&CancelToken>,
    runtime: &R,
) -> Result<WofEstimateReport, ActionError> {
    check_cancelled(cancel)?;

    // 1. Guardrail check (canonicalization, local drive, system blacklist, anti-cheat, symlink target).
    let canonical = guard.ensure_compress_allowed_on_disk(target_path)?;
    let volume = extract_drive_upper_str(&canonical).ok_or_else(|| ActionError::InvalidPath {
        path: target_path.display().to_string(),
        reason: "WOF compression requires a local Windows drive letter path".to_string(),
    })?;

    // 2. Verify target exists and reject directory reparse points (fail-closed).
    let root_meta = match fs::symlink_metadata(target_path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(ActionError::PathNotFound {
                path: target_path.to_path_buf(),
            });
        }
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            let base = empty_report(target_path, &canonical, &volume, "UNKNOWN", algorithm);
            return Ok(make_unavailable_report(
                base,
                WofEstimateUnavailableReason::PermissionDenied,
                "无权限读取目标路径元数据，无法抽样估算。",
            ));
        }
        Err(err) => return Err(ActionError::Io(err)),
    };
    if root_meta.is_dir() && is_metadata_reparse_point(&root_meta) {
        return Err(ActionError::InvalidPath {
            path: target_path.display().to_string(),
            reason:
                "target directory is a reparse point (junction/symlink) and cannot be compressed"
                    .to_string(),
        });
    }

    // 3. Target volume capability check: NTFS required.
    let target_vol = match runtime.query_volume_info(&volume) {
        Ok(v) => v,
        Err(WofRuntimeError::Unsupported(reason)) => {
            return Err(ActionError::UnsupportedFilesystem {
                path: target_path.to_path_buf(),
                filesystem: "UNKNOWN".to_string(),
                reason,
            });
        }
        Err(WofRuntimeError::PermissionDenied(_)) => {
            let base = empty_report(target_path, &canonical, &volume, "UNKNOWN", algorithm);
            return Ok(make_unavailable_report(
                base,
                WofEstimateUnavailableReason::PermissionDenied,
                "无权限查询目标卷文件系统信息，无法抽样估算。",
            ));
        }
        Err(WofRuntimeError::DiskFull(msg)) | Err(WofRuntimeError::Other(msg)) => {
            return Err(ActionError::Io(io::Error::other(msg)));
        }
        Err(WofRuntimeError::Cancelled) => {
            return Err(ActionError::Cancelled {
                phase: "wof_estimate".to_string(),
                message: "WOF 抽样估算已取消，未改动目标目录。".to_string(),
            });
        }
    };

    if !target_vol.filesystem.eq_ignore_ascii_case("NTFS") {
        return Err(ActionError::UnsupportedFilesystem {
            path: target_path.to_path_buf(),
            filesystem: target_vol.filesystem,
            reason: "WOF transparent compression requires an NTFS volume".to_string(),
        });
    }

    let mut report = empty_report(
        target_path,
        &canonical,
        &target_vol.volume,
        &target_vol.filesystem,
        algorithm,
    );

    // 4. Create ACL-protected RAII temp dir (preferring same volume) and run controlled WOF probe.
    let (scoped_temp, temp_vol, sampling_env) =
        match prepare_and_probe_temp_dir(target_path, &target_vol, algorithm, options, runtime)? {
            TempDirPrep::Ready {
                dir,
                temp_vol,
                env,
                warnings,
            } => {
                report.warnings.extend(warnings);
                report.sampling_env = Some(env.clone());
                (dir, temp_vol, env)
            }
            TempDirPrep::Unavailable {
                reason,
                message,
                warnings,
            } => {
                report.warnings.extend(warnings);
                return Ok(make_unavailable_report(report, reason, message));
            }
        };

    check_cancelled(cancel)?;

    // 5. Discover eligible candidates while enforcing hard exclusions and AI weight rollup.
    let known_ai_dirs: Vec<String> = options
        .known_ai_weight_dirs
        .iter()
        .map(|s| normalize_dir_key(s))
        .filter(|s| !s.is_empty())
        .collect();

    let mut dir_nodes: Vec<DirRollupNode> = Vec::new();
    let mut candidates: Vec<WofCandidate> = Vec::new();
    let mut visited_entries: u64 = 0;

    if root_meta.is_dir() {
        let root_read = match fs::read_dir(target_path) {
            Ok(rd) => rd,
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                return Ok(make_unavailable_report(
                    report,
                    WofEstimateUnavailableReason::PermissionDenied,
                    "无权限读取目标目录内容，无法抽样估算。",
                ));
            }
            Err(err) => return Err(ActionError::Io(err)),
        };

        let root_norm_lower = normalize_dir_key(&canonical);
        dir_nodes.push(DirRollupNode {
            norm_lower: root_norm_lower,
            parent: None,
            total_bytes: 0,
            ai_weight_bytes: 0,
            ai_weight_files: 0,
        });

        // DFS stack: (dir_path, dir_id, depth, rel_prefix_lower, optional pre-opened ReadDir).
        let mut stack: Vec<(PathBuf, usize, usize, String, Option<fs::ReadDir>)> = vec![(
            target_path.to_path_buf(),
            0,
            0,
            String::new(),
            Some(root_read),
        )];

        while let Some((dir_path, dir_id, depth, rel_prefix, preopened)) = stack.pop() {
            check_cancelled(cancel)?;
            let read_dir = match preopened {
                Some(rd) => rd,
                None => match fs::read_dir(&dir_path) {
                    Ok(rd) => rd,
                    Err(_) => {
                        report.exclusions.unreadable_entries += 1;
                        continue;
                    }
                },
            };

            for entry_res in read_dir {
                visited_entries += 1;
                if visited_entries.is_multiple_of(256) {
                    check_cancelled(cancel)?;
                }
                let entry = match entry_res {
                    Ok(e) => e,
                    Err(_) => {
                        report.exclusions.unreadable_entries += 1;
                        continue;
                    }
                };
                let entry_path = entry.path();
                let meta = match fs::symlink_metadata(&entry_path) {
                    Ok(m) => m,
                    Err(_) => {
                        report.exclusions.unreadable_entries += 1;
                        continue;
                    }
                };
                let file_name = entry.file_name().to_string_lossy().into_owned();
                let name_lower = file_name.to_ascii_lowercase();
                let rel_lower = if rel_prefix.is_empty() {
                    name_lower
                } else {
                    format!("{rel_prefix}\\{name_lower}")
                };

                if meta.is_dir() {
                    if is_metadata_reparse_point(&meta) {
                        report.exclusions.reparse_points += 1;
                        continue;
                    }
                    if is_anti_cheat_dir_name(&file_name) {
                        report.exclusions.anti_cheat_dirs += 1;
                        continue;
                    }
                    if let Some(entry_str) = entry_path.to_str() {
                        match guard.check_compress_violation(entry_str) {
                            Ok(Some(_)) => {
                                report.exclusions.blacklist_dirs += 1;
                                continue;
                            }
                            Ok(None) => {}
                            Err(_) => {
                                report.exclusions.blacklist_dirs += 1;
                                continue;
                            }
                        }
                    } else {
                        report.exclusions.unreadable_entries += 1;
                        continue;
                    }
                    if depth < WOF_MAX_WALK_DEPTH {
                        let child_id = dir_nodes.len();
                        let child_norm_lower = entry_path
                            .to_str()
                            .map(normalize_dir_key)
                            .unwrap_or_default();
                        dir_nodes.push(DirRollupNode {
                            norm_lower: child_norm_lower,
                            parent: Some(dir_id),
                            total_bytes: 0,
                            ai_weight_bytes: 0,
                            ai_weight_files: 0,
                        });
                        stack.push((entry_path, child_id, depth + 1, rel_lower, None));
                    }
                } else {
                    let mut acc = CandidateAccumulator {
                        dir_id,
                        dir_node: &mut dir_nodes[dir_id],
                        report: &mut report,
                        candidates: &mut candidates,
                    };
                    inspect_file_candidate(
                        &entry_path,
                        &file_name,
                        &rel_lower,
                        &meta,
                        &mut acc,
                        runtime,
                    )?;
                }
            }
        }
    } else {
        // Single-file target.
        let parent_norm_lower = target_path
            .parent()
            .and_then(Path::to_str)
            .map(normalize_dir_key)
            .unwrap_or_else(|| normalize_dir_key(&canonical));
        dir_nodes.push(DirRollupNode {
            norm_lower: parent_norm_lower,
            parent: None,
            total_bytes: 0,
            ai_weight_bytes: 0,
            ai_weight_files: 0,
        });
        let file_name = target_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let rel_lower = file_name.to_ascii_lowercase();
        let mut acc = CandidateAccumulator {
            dir_id: 0,
            dir_node: &mut dir_nodes[0],
            report: &mut report,
            candidates: &mut candidates,
        };
        inspect_file_candidate(
            target_path,
            &file_name,
            &rel_lower,
            &root_meta,
            &mut acc,
            runtime,
        )?;
    }

    // 6. Bottom-up AI weight directory rollup + `.bin` exclusion pass.
    let ai_weight_mask = compute_ai_weight_dir_mask(&mut dir_nodes, &known_ai_dirs);
    candidates.retain(|cand| {
        if ai_weight_mask.get(cand.dir_id).copied().unwrap_or(false)
            && cand.rel_path_lower.ends_with(".bin")
        {
            report.exclusions.ai_weight_bin_files += 1;
            false
        } else {
            true
        }
    });

    // 7. Aggregate candidate totals.
    for cand in &candidates {
        report.eligible_files += 1;
        report.eligible_logical_bytes = report
            .eligible_logical_bytes
            .saturating_add(cand.logical_bytes);
        report.eligible_physical_bytes = report
            .eligible_physical_bytes
            .saturating_add(cand.physical_bytes);
        if cand.logical_bytes > WOF_MAX_SAMPLE_TOTAL_BYTES {
            report.oversized_candidates += 1;
            report.oversized_candidate_bytes = report
                .oversized_candidate_bytes
                .saturating_add(cand.physical_bytes);
        }
    }

    if candidates.is_empty() {
        let all_unreadable = (report.exclusions.unreadable_files > 0
            && report.exclusions.unreadable_files == report.total_files_scanned)
            || (report.total_files_scanned == 0 && report.exclusions.unreadable_entries > 0);
        if all_unreadable {
            return Ok(make_unavailable_report(
                report,
                WofEstimateUnavailableReason::PermissionDenied,
                "目标目录内文件无权限读取，无法抽样估算。",
            ));
        }
        return Ok(make_unavailable_report(
            report,
            WofEstimateUnavailableReason::NoEligibleFiles,
            "没有符合 WOF 压缩条件的候选文件（均已被硬排除规则过滤）。",
        ));
    }

    // 8. Stratified sampling selection (<= 64 files, <= 64 MiB cumulative logical bytes).
    let selected_indices = select_stratified_sample(
        &candidates,
        WOF_MAX_SAMPLE_FILES,
        WOF_MAX_SAMPLE_TOTAL_BYTES,
    );
    if selected_indices.is_empty() {
        return Ok(make_unavailable_report(
            report,
            WofEstimateUnavailableReason::AllCandidatesTooLarge,
            "全部符合条件的候选文件均大于 64 MiB，无法抽样估算。",
        ));
    }

    // 9. Verify temp volume free space before copying samples.
    let planned_sample_logical: u64 = selected_indices
        .iter()
        .map(|&i| candidates[i].logical_bytes)
        .fold(0u64, u64::saturating_add);
    let headroom = options
        .temp_space_headroom_bytes
        .unwrap_or(WOF_TEMP_SPACE_HEADROOM_BYTES);
    let required_temp_bytes = planned_sample_logical.saturating_add(headroom);
    let current_free = runtime
        .query_volume_info(&temp_vol.volume)
        .map(|v| v.free_bytes_available)
        .unwrap_or(temp_vol.free_bytes_available);
    if current_free < required_temp_bytes {
        return Ok(make_unavailable_report(
            report,
            WofEstimateUnavailableReason::InsufficientTempSpace,
            format!(
                "临时抽样卷 {} 可用空间不足（剩余 {} 字节，需 {} 字节），无法抽样估算。",
                temp_vol.volume, current_free, required_temp_bytes
            ),
        ));
    }

    // 10. Copy, compress, and measure each sampled file inside the ACL-protected RAII temp dir.
    let mut sample_permission_errors: u64 = 0;
    let mut sample_other_errors: u64 = 0;
    let mut hit_disk_full = false;

    for (seq, &cand_idx) in selected_indices.iter().enumerate() {
        check_cancelled(cancel)?;
        let cand = &candidates[cand_idx];
        let sample_path = scoped_temp.path.join(format!("s_{seq:03}.tmp"));

        let copied =
            match runtime.copy_sample_file(&cand.path, &sample_path, cand.logical_bytes, cancel) {
                Ok(n) => n,
                Err(WofRuntimeError::Cancelled) => {
                    let _ = fs::remove_file(&sample_path);
                    return Err(ActionError::Cancelled {
                        phase: "wof_estimate".to_string(),
                        message: "WOF 抽样估算已取消，未改动目标目录。".to_string(),
                    });
                }
                Err(WofRuntimeError::PermissionDenied(_)) => {
                    let _ = fs::remove_file(&sample_path);
                    sample_permission_errors += 1;
                    report.exclusions.unreadable_files += 1;
                    continue;
                }
                Err(WofRuntimeError::DiskFull(_)) => {
                    let _ = fs::remove_file(&sample_path);
                    hit_disk_full = true;
                    break;
                }
                Err(_) => {
                    let _ = fs::remove_file(&sample_path);
                    sample_other_errors += 1;
                    continue;
                }
            };

        if copied < WOF_MIN_FILE_LOGICAL_BYTES {
            let _ = fs::remove_file(&sample_path);
            continue;
        }

        let before_phys = runtime.physical_size(&sample_path, copied);
        let outcome = runtime.compress_temp_file(&sample_path, algorithm, false);
        let _ = fs::remove_file(&sample_path);

        match outcome {
            Ok(WofCompressOutcome::Compressed {
                after_physical_bytes,
            })
            | Ok(WofCompressOutcome::NotBeneficial {
                after_physical_bytes,
            }) => {
                report.sampled_files += 1;
                report.sampled_logical_bytes = report.sampled_logical_bytes.saturating_add(copied);
                report.sample_before_physical_bytes = report
                    .sample_before_physical_bytes
                    .saturating_add(before_phys);
                report.sample_after_physical_bytes = report
                    .sample_after_physical_bytes
                    .saturating_add(after_physical_bytes.min(before_phys));
            }
            Err(WofRuntimeError::Unsupported(reason)) => {
                return Err(ActionError::UnsupportedFilesystem {
                    path: target_path.to_path_buf(),
                    filesystem: target_vol.filesystem,
                    reason,
                });
            }
            Err(WofRuntimeError::DiskFull(_)) => {
                hit_disk_full = true;
                break;
            }
            Err(WofRuntimeError::PermissionDenied(_)) => {
                sample_permission_errors += 1;
            }
            Err(WofRuntimeError::Cancelled) => {
                return Err(ActionError::Cancelled {
                    phase: "wof_estimate".to_string(),
                    message: "WOF 抽样估算已取消，未改动目标目录。".to_string(),
                });
            }
            Err(_) => {
                sample_other_errors += 1;
            }
        }
    }

    drop(scoped_temp);

    if hit_disk_full {
        return Ok(make_unavailable_report(
            report,
            WofEstimateUnavailableReason::InsufficientTempSpace,
            "抽样过程中临时卷空间不足，无法完成估算。",
        ));
    }

    if report.sampled_files == 0 || report.sample_before_physical_bytes == 0 {
        if sample_permission_errors > 0 && sample_other_errors == 0 {
            return Ok(make_unavailable_report(
                report,
                WofEstimateUnavailableReason::PermissionDenied,
                "抽样文件无权限读取，无法抽样估算。",
            ));
        }
        return Ok(make_unavailable_report(
            report,
            WofEstimateUnavailableReason::SamplingFailed,
            "未能获得有效抽样压缩样本（文件可能被并发占用或移走）。",
        ));
    }

    // 11. Compute final clamped estimate and confidence.
    let math = compute_wof_estimate_math(
        report.sample_before_physical_bytes,
        report.sample_after_physical_bytes,
        report.eligible_physical_bytes,
    )
    .expect("checked sample_before_physical_bytes > 0");

    let confidence = compute_confidence(&sampling_env, &report);

    if report.oversized_candidates > 0 {
        report.warnings.push(format!(
            "有 {} 个候选文件大于 64 MiB，未参与试压抽样（已按其余样本比例外推，结果仅供参考）。",
            report.oversized_candidates
        ));
    }
    if sample_permission_errors > 0 {
        report.warnings.push(format!(
            "抽样阶段有 {sample_permission_errors} 个文件因权限不足跳过。"
        ));
    }

    report.saving_ratio = Some(math.saving_ratio);
    report.expected_saved_bytes = Some(math.expected_saved_bytes);
    report.worth_compressing = math.worth_compressing;
    report.estimated_reclaim = Some(WofEstimateRange {
        min_bytes: math.min_bytes,
        max_bytes: math.max_bytes,
        confidence,
        basis: WOF_ESTIMATE_BASIS.to_string(),
    });

    Ok(report)
}

struct CandidateAccumulator<'a> {
    dir_id: usize,
    dir_node: &'a mut DirRollupNode,
    report: &'a mut WofEstimateReport,
    candidates: &'a mut Vec<WofCandidate>,
}

fn inspect_file_candidate<R: WofRuntime>(
    path: &Path,
    file_name: &str,
    rel_lower: &str,
    meta: &fs::Metadata,
    acc: &mut CandidateAccumulator<'_>,
    runtime: &R,
) -> Result<(), ActionError> {
    acc.report.total_files_scanned += 1;
    let logical_bytes = meta.len();
    acc.dir_node.total_bytes = acc.dir_node.total_bytes.saturating_add(logical_bytes);
    if is_ai_weight_fingerprint_file(file_name) {
        acc.dir_node.ai_weight_bytes = acc.dir_node.ai_weight_bytes.saturating_add(logical_bytes);
        acc.dir_node.ai_weight_files = acc.dir_node.ai_weight_files.saturating_add(1);
    }

    let attrs = file_win_attributes(meta);
    if let Some(reason) = classify_cheap_file_exclusion(file_name, logical_bytes, attrs) {
        record_exclusion(&mut acc.report.exclusions, reason);
        return Ok(());
    }

    let probe = match runtime.probe_file(path, logical_bytes) {
        Ok(p) => p,
        Err(WofRuntimeError::Cancelled) => {
            return Err(ActionError::Cancelled {
                phase: "wof_estimate".to_string(),
                message: "WOF 抽样估算已取消，未改动目标目录。".to_string(),
            });
        }
        Err(_) => {
            acc.report.exclusions.unreadable_files += 1;
            return Ok(());
        }
    };

    if let Some(reason) = classify_probe_file_exclusion(probe) {
        record_exclusion(&mut acc.report.exclusions, reason);
        return Ok(());
    }

    acc.candidates.push(WofCandidate {
        path: path.to_path_buf(),
        rel_path_lower: rel_lower.to_string(),
        logical_bytes,
        physical_bytes: probe.physical_bytes,
        dir_id: acc.dir_id,
    });
    Ok(())
}

fn compute_ai_weight_dir_mask(nodes: &mut [DirRollupNode], known_ai_dirs: &[String]) -> Vec<bool> {
    let n = nodes.len();
    let mut mask = vec![false; n];
    if n == 0 {
        return mask;
    }
    // `nodes` is constructed in pre-order (parent index < child index), so reverse is post-order.
    for i in (0..n).rev() {
        if let Some(parent) = nodes[i].parent {
            let t = nodes[i].total_bytes;
            let a = nodes[i].ai_weight_bytes;
            let f = nodes[i].ai_weight_files;
            nodes[parent].total_bytes = nodes[parent].total_bytes.saturating_add(t);
            nodes[parent].ai_weight_bytes = nodes[parent].ai_weight_bytes.saturating_add(a);
            nodes[parent].ai_weight_files = nodes[parent].ai_weight_files.saturating_add(f);
        }
    }
    for i in 0..n {
        let parent_hit = nodes[i].parent.is_some_and(|p| mask[p]);
        if parent_hit {
            mask[i] = true;
            continue;
        }
        let known_hit = is_under_any_dir(&nodes[i].norm_lower, known_ai_dirs);
        let rollup_hit = nodes[i].ai_weight_files > 0
            && nodes[i].total_bytes >= WOF_AI_WEIGHT_MIN_DIR_BYTES
            && u128::from(nodes[i].ai_weight_bytes) * 100
                > u128::from(nodes[i].total_bytes) * u128::from(WOF_AI_WEIGHT_MIN_RATIO_PCT);
        if known_hit || rollup_hit {
            mask[i] = true;
        }
    }
    mask
}

enum TempDirPrep {
    Ready {
        dir: ScopedTempDir,
        temp_vol: WofVolumeInfo,
        env: WofSamplingEnvironment,
        warnings: Vec<String>,
    },
    Unavailable {
        reason: WofEstimateUnavailableReason,
        message: String,
        warnings: Vec<String>,
    },
}

fn prepare_and_probe_temp_dir<R: WofRuntime>(
    target_path: &Path,
    target_vol: &WofVolumeInfo,
    algorithm: WofAlgorithm,
    options: &WofEstimateOptions,
    runtime: &R,
) -> Result<TempDirPrep, ActionError> {
    let mut same_vol_parents: Vec<PathBuf> = Vec::new();
    let mut fallback_parents: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let mut push_unique = |p: PathBuf, same: bool| {
        let key = p.to_string_lossy().to_ascii_lowercase();
        if seen.insert(key) {
            if same {
                same_vol_parents.push(p);
            } else {
                fallback_parents.push(p);
            }
        }
    };

    if let Some(pref) = &options.preferred_same_volume_temp_dir {
        if pref
            .to_str()
            .and_then(extract_drive_upper_str)
            .is_some_and(|v| v.eq_ignore_ascii_case(&target_vol.volume))
        {
            push_unique(pref.clone(), true);
        }
    }

    let sys_temp = runtime.system_temp_dir();
    let sys_temp_same = sys_temp
        .to_str()
        .and_then(extract_drive_upper_str)
        .is_some_and(|v| v.eq_ignore_ascii_case(&target_vol.volume));
    push_unique(sys_temp, sys_temp_same);

    // Target volume root (e.g. `D:\`) as last same-volume option.
    push_unique(PathBuf::from(format!(r"{}\", target_vol.volume)), true);

    let ordered: Vec<(PathBuf, bool)> = same_vol_parents
        .into_iter()
        .map(|p| (p, true))
        .chain(fallback_parents.into_iter().map(|p| (p, false)))
        .collect();

    let mut saw_disk_full = false;
    let mut saw_permission_denied = false;

    for (parent, is_same_vol) in ordered {
        let Ok(parent_meta) = fs::symlink_metadata(&parent) else {
            continue;
        };
        if !parent_meta.is_dir() {
            continue;
        }
        let temp_vol = if is_same_vol {
            target_vol.clone()
        } else {
            let Some(v_str) = parent.to_str().and_then(extract_drive_upper_str) else {
                continue;
            };
            match runtime.query_volume_info(&v_str) {
                Ok(v) if v.filesystem.eq_ignore_ascii_case("NTFS") => v,
                _ => continue,
            }
        };

        let probe_size = (temp_vol.cluster_size_bytes as usize)
            .saturating_mul(4)
            .clamp(MIN_PROBE_BYTES, MAX_PROBE_BYTES);
        let min_probe_free = (probe_size as u64).saturating_add(WOF_PROBE_SPACE_HEADROOM_BYTES);
        if temp_vol.free_bytes_available < min_probe_free {
            saw_disk_full = true;
            continue;
        }

        let dir_name = next_unique_temp_dir_name();
        let created = match runtime.create_protected_temp_dir(&parent, &dir_name) {
            Ok(p) => ScopedTempDir { path: p },
            Err(WofRuntimeError::PermissionDenied(_)) => {
                saw_permission_denied = true;
                continue;
            }
            Err(WofRuntimeError::DiskFull(_)) => {
                saw_disk_full = true;
                continue;
            }
            Err(WofRuntimeError::Cancelled) => {
                return Err(ActionError::Cancelled {
                    phase: "wof_estimate".to_string(),
                    message: "WOF 抽样估算已取消，未改动目标目录。".to_string(),
                });
            }
            Err(_) => continue,
        };

        // Controlled WOF capability probe (never relies on Windows version number).
        let probe_path = created.path.join("wof_probe.tmp");
        if let Err(err) = write_probe_file(&probe_path, probe_size) {
            let _ = fs::remove_file(&probe_path);
            if matches!(err.raw_os_error(), Some(112) | Some(39)) {
                saw_disk_full = true;
                continue;
            }
            if err.kind() == io::ErrorKind::PermissionDenied {
                saw_permission_denied = true;
                continue;
            }
            continue;
        }

        let probe_res = runtime.compress_temp_file(&probe_path, algorithm, true);
        let _ = fs::remove_file(&probe_path);

        match probe_res {
            Ok(WofCompressOutcome::Compressed { .. }) => {
                let cluster_mismatch = target_vol.cluster_size_bytes != temp_vol.cluster_size_bytes;
                let mut warnings = Vec::new();
                if !is_same_vol {
                    if cluster_mismatch {
                        warnings.push(format!(
                            "无法在目标卷 {} 创建临时抽样目录，已回退至 {}；两卷簇大小不同（目标 {} 字节 vs 临时 {} 字节），估算置信度已降为低。",
                            target_vol.volume,
                            temp_vol.volume,
                            target_vol.cluster_size_bytes,
                            temp_vol.cluster_size_bytes
                        ));
                    } else {
                        warnings.push(format!(
                            "无法在目标卷 {} 创建临时抽样目录，已回退至簇大小一致（{} 字节）的 {} 执行试压（WOF 能力探针运行于临时卷）。",
                            target_vol.volume,
                            temp_vol.cluster_size_bytes,
                            temp_vol.volume
                        ));
                    }
                }
                let env = WofSamplingEnvironment {
                    temp_volume: temp_vol.volume.clone(),
                    temp_dir_on_same_volume: is_same_vol,
                    target_cluster_size_bytes: target_vol.cluster_size_bytes,
                    temp_cluster_size_bytes: temp_vol.cluster_size_bytes,
                    cluster_size_mismatch: cluster_mismatch,
                    wof_probe_on_target_volume: is_same_vol,
                };
                return Ok(TempDirPrep::Ready {
                    dir: created,
                    temp_vol,
                    env,
                    warnings,
                });
            }
            Ok(WofCompressOutcome::NotBeneficial { .. }) => {
                // Synthetic repeating ASCII probe should always compress if WOF is active.
                return Err(ActionError::UnsupportedFilesystem {
                    path: target_path.to_path_buf(),
                    filesystem: target_vol.filesystem.clone(),
                    reason:
                        "WOF capability probe returned non-beneficial on highly compressible data"
                            .to_string(),
                });
            }
            Err(WofRuntimeError::Unsupported(reason)) => {
                return Err(ActionError::UnsupportedFilesystem {
                    path: target_path.to_path_buf(),
                    filesystem: target_vol.filesystem.clone(),
                    reason,
                });
            }
            Err(WofRuntimeError::DiskFull(_)) => {
                saw_disk_full = true;
                continue;
            }
            Err(WofRuntimeError::PermissionDenied(_)) => {
                saw_permission_denied = true;
                continue;
            }
            Err(WofRuntimeError::Cancelled) => {
                return Err(ActionError::Cancelled {
                    phase: "wof_estimate".to_string(),
                    message: "WOF 抽样估算已取消，未改动目标目录。".to_string(),
                });
            }
            Err(_) => continue,
        }
    }

    if saw_disk_full {
        Ok(TempDirPrep::Unavailable {
            reason: WofEstimateUnavailableReason::InsufficientTempSpace,
            message: "临时抽样卷可用空间不足，无法执行 WOF 试压估算。".to_string(),
            warnings: Vec::new(),
        })
    } else if saw_permission_denied {
        Ok(TempDirPrep::Unavailable {
            reason: WofEstimateUnavailableReason::PermissionDenied,
            message: "无权限创建受保护临时抽样目录，无法抽样估算。".to_string(),
            warnings: Vec::new(),
        })
    } else {
        Ok(TempDirPrep::Unavailable {
            reason: WofEstimateUnavailableReason::TempDirUnavailable,
            message: "未找到可用的 NTFS 临时目录以创建受保护抽样沙盒。".to_string(),
            warnings: Vec::new(),
        })
    }
}

fn empty_report(
    target_path: &Path,
    canonical: &str,
    volume: &str,
    filesystem: &str,
    algorithm: WofAlgorithm,
) -> WofEstimateReport {
    WofEstimateReport {
        target_path: target_path.display().to_string(),
        canonical_path: canonical.to_string(),
        volume: volume.to_string(),
        filesystem: filesystem.to_string(),
        algorithm,
        min_file_logical_bytes: WOF_MIN_FILE_LOGICAL_BYTES,
        estimated_reclaim: None,
        unavailable_reason: None,
        unavailable_message: None,
        saving_ratio: None,
        expected_saved_bytes: None,
        worth_compressing: false,
        total_files_scanned: 0,
        eligible_files: 0,
        eligible_logical_bytes: 0,
        eligible_physical_bytes: 0,
        oversized_candidates: 0,
        oversized_candidate_bytes: 0,
        sampled_files: 0,
        sampled_logical_bytes: 0,
        sample_before_physical_bytes: 0,
        sample_after_physical_bytes: 0,
        exclusions: WofExclusionCounts::default(),
        sampling_env: None,
        warnings: Vec::new(),
    }
}

#[cfg(windows)]
mod win_wof {
    use std::ffi::OsStr;
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::path::{Path, PathBuf};

    use core_protocol::CancelToken;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, LocalFree, GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL,
    };
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows::Win32::Security::{
        GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
        TOKEN_USER,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateDirectoryW, CreateFileW, FileAttributeTagInfo, GetDiskFreeSpaceExW,
        GetDiskFreeSpaceW, GetFileAttributesW, GetFileInformationByHandle,
        GetFileInformationByHandleEx, GetVolumeInformationW, SetFileAttributesW,
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO,
        FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_FLAG_SEQUENTIAL_SCAN, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_MODE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, INVALID_FILE_ATTRIBUTES, OPEN_EXISTING,
    };
    use windows::Win32::System::Ioctl::{FSCTL_GET_EXTERNAL_BACKING, FSCTL_SET_EXTERNAL_BACKING};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows::Win32::System::IO::DeviceIoControl;

    use super::{
        build_protected_temp_sddl, build_wof_file_provider_buffer, WindowsWofRuntime, WofAlgorithm,
        WofCompressOutcome, WofFileProbe, WofRuntime, WofRuntimeError, WofVolumeInfo,
        COPY_CHUNK_BYTES, WIN32_ERROR_COMPRESSION_NOT_BENEFICIAL,
    };
    use crate::guardrails::{
        classify_reparse_tag, parse_wof_external_info, ReparsePointKind, IO_REPARSE_TAG_WOF,
        WOF_CURRENT_VERSION, WOF_PROVIDER_FILE,
    };
    use crate::quarantine::physical_file_size;

    struct OwnedHandle(HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() && !self.0 .0.is_null() {
                // SAFETY: `self.0` was returned by a Win32 handle-creating API and is owned solely here.
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
    }

    fn to_wide_null(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    pub(super) fn clear_readonly_windows(path: &Path) {
        let wide = to_wide_null(path.as_os_str());
        // SAFETY: `wide` is NUL-terminated UTF-16.
        let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
        if attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY.0) != 0 {
            let cleared = attrs & !FILE_ATTRIBUTE_READONLY.0;
            let next = if cleared == 0 {
                FILE_ATTRIBUTE_NORMAL
            } else {
                FILE_FLAGS_AND_ATTRIBUTES(cleared)
            };
            // SAFETY: `wide` is NUL-terminated UTF-16.
            let _ = unsafe { SetFileAttributesW(PCWSTR(wide.as_ptr()), next) };
        }
    }

    fn decode_wide_z(buf: &[u16]) -> String {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }

    fn win_err_code(err: &windows::core::Error) -> u32 {
        (err.code().0 & 0xFFFF) as u32
    }

    fn classify_win_code(code: u32, context: &str) -> WofRuntimeError {
        match code {
            5 => WofRuntimeError::PermissionDenied(format!("{context}: access denied (5)")),
            39 | 112 => WofRuntimeError::DiskFull(format!("{context}: disk full ({code})")),
            1 | 50 | 120 | 668 | 31 => {
                WofRuntimeError::Unsupported(format!("{context}: unsupported ({code})"))
            }
            _ => WofRuntimeError::Other(format!("{context}: win32 error {code}")),
        }
    }

    fn query_external_backing(handle: HANDLE) -> Option<(u32, u32)> {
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
        parse_wof_external_info(&buf[..len])
    }

    fn current_user_sid() -> Result<String, WofRuntimeError> {
        let mut raw_token = HANDLE::default();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `raw_token` is wrapped in `OwnedHandle`.
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) }
            .map_err(|e| classify_win_code(win_err_code(&e), "OpenProcessToken"))?;
        let token = OwnedHandle(raw_token);

        let mut needed = 0u32;
        let _ = unsafe { GetTokenInformation(token.0, TokenUser, None, 0, &mut needed) };
        if needed == 0 {
            return Err(WofRuntimeError::Other(
                "GetTokenInformation(TokenUser) returned length 0".to_string(),
            ));
        }

        let mut buf = vec![0u8; needed as usize];
        // SAFETY: `buf` is allocated with exact required byte length `needed`.
        unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                Some(buf.as_mut_ptr().cast()),
                needed,
                &mut needed,
            )
        }
        .map_err(|e| classify_win_code(win_err_code(&e), "GetTokenInformation"))?;

        if buf.len() < std::mem::size_of::<TOKEN_USER>() {
            return Err(WofRuntimeError::Other(
                "TokenUser buffer smaller than TOKEN_USER".to_string(),
            ));
        }
        // SAFETY: buffer length was verified; `read_unaligned` avoids alignment assumptions.
        let token_user = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<TOKEN_USER>()) };

        let mut sid_pwstr = PWSTR::null();
        // SAFETY: `token_user.User.Sid` points inside live `buf`; `sid_pwstr` is freed via `LocalFree`.
        unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_pwstr) }
            .map_err(|e| classify_win_code(win_err_code(&e), "ConvertSidToStringSidW"))?;

        let sid_res = if sid_pwstr.0.is_null() {
            Err(WofRuntimeError::Other(
                "ConvertSidToStringSidW returned NULL".to_string(),
            ))
        } else {
            // SAFETY: `ConvertSidToStringSidW` guarantees a NUL-terminated UTF-16 string.
            let mut len = 0usize;
            unsafe {
                while *sid_pwstr.0.add(len) != 0 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(sid_pwstr.0, len);
                String::from_utf16(slice).map_err(|_| {
                    WofRuntimeError::Other("ConvertSidToStringSidW produced invalid UTF-16".into())
                })
            }
        };

        if !sid_pwstr.0.is_null() {
            // SAFETY: `sid_pwstr.0` was allocated by `ConvertSidToStringSidW`.
            let _ = unsafe { LocalFree(Some(HLOCAL(sid_pwstr.0.cast()))) };
        }
        sid_res
    }

    impl WofRuntime for WindowsWofRuntime {
        fn query_volume_info(&self, volume: &str) -> Result<WofVolumeInfo, WofRuntimeError> {
            let trimmed = volume.trim().trim_end_matches('\\').to_ascii_uppercase();
            let root = format!(r"{trimmed}\");
            let wide_root = to_wide_null(OsStr::new(&root));

            let mut fs_buf = [0u16; 261];
            let mut serial = 0u32;
            // SAFETY: `wide_root` is NUL-terminated; `fs_buf` and `serial` are writable.
            unsafe {
                GetVolumeInformationW(
                    PCWSTR(wide_root.as_ptr()),
                    None,
                    Some(&mut serial),
                    None,
                    None,
                    Some(&mut fs_buf),
                )
            }
            .map_err(|e| classify_win_code(win_err_code(&e), "GetVolumeInformationW"))?;

            let mut sectors_per_cluster = 0u32;
            let mut bytes_per_sector = 0u32;
            // SAFETY: `wide_root` is NUL-terminated; out pointers are writable.
            let cluster_size_bytes = unsafe {
                GetDiskFreeSpaceW(
                    PCWSTR(wide_root.as_ptr()),
                    Some(&mut sectors_per_cluster),
                    Some(&mut bytes_per_sector),
                    None,
                    None,
                )
            }
            .map(|()| u64::from(sectors_per_cluster).saturating_mul(u64::from(bytes_per_sector)))
            .unwrap_or(4096)
            .max(512);

            let mut free_available = 0u64;
            // SAFETY: `wide_root` is NUL-terminated; `free_available` is writable.
            unsafe {
                GetDiskFreeSpaceExW(
                    PCWSTR(wide_root.as_ptr()),
                    Some(&mut free_available),
                    None,
                    None,
                )
            }
            .map_err(|e| classify_win_code(win_err_code(&e), "GetDiskFreeSpaceExW"))?;

            Ok(WofVolumeInfo {
                volume: trimmed,
                filesystem: decode_wide_z(&fs_buf),
                volume_serial: serial,
                cluster_size_bytes,
                free_bytes_available: free_available,
            })
        }

        fn probe_file(
            &self,
            path: &Path,
            logical_bytes: u64,
        ) -> Result<WofFileProbe, WofRuntimeError> {
            let wide = to_wide_null(path.as_os_str());
            // SAFETY: `wide` is NUL-terminated; returned handle is wrapped in `OwnedHandle`.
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
            .map_err(|e| classify_win_code(win_err_code(&e), "CreateFileW(probe)"))?;
            let handle = OwnedHandle(raw);

            let mut file_info = BY_HANDLE_FILE_INFORMATION::default();
            // SAFETY: `handle.0` is valid and `file_info` is writable stack storage.
            unsafe { GetFileInformationByHandle(handle.0, &mut file_info) }
                .map_err(|e| classify_win_code(win_err_code(&e), "GetFileInformationByHandle"))?;

            let mut tag_info = FILE_ATTRIBUTE_TAG_INFO::default();
            // SAFETY: `handle.0` is valid and `tag_info` is writable stack storage.
            let has_tag = unsafe {
                GetFileInformationByHandleEx(
                    handle.0,
                    FileAttributeTagInfo,
                    (&mut tag_info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
                    std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
                )
            }
            .is_ok();

            let reparse_kind = if has_tag {
                let is_dir = (tag_info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
                if (tag_info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
                    if !is_dir && tag_info.ReparseTag == IO_REPARSE_TAG_WOF {
                        let wof_info = query_external_backing(handle.0);
                        classify_reparse_tag(false, tag_info.ReparseTag, wof_info)
                    } else {
                        classify_reparse_tag(is_dir, tag_info.ReparseTag, None)
                    }
                } else if !is_dir {
                    // Always probe `FSCTL_GET_EXTERNAL_BACKING` because Windows 11 `Wof.sys` masks
                    // `FILE_ATTRIBUTE_REPARSE_POINT` on live WOF-compressed files.
                    match query_external_backing(handle.0) {
                        Some(wof_info) => {
                            classify_reparse_tag(false, IO_REPARSE_TAG_WOF, Some(wof_info))
                        }
                        None => ReparsePointKind::None,
                    }
                } else {
                    ReparsePointKind::None
                }
            } else {
                // Fail-closed if attribute/tag query failed.
                ReparsePointKind::Other
            };

            let hard_link_count = file_info.nNumberOfLinks;
            drop(handle);

            let physical_bytes = if hard_link_count == 1 && reparse_kind == ReparsePointKind::None {
                physical_file_size(path, logical_bytes)
            } else {
                logical_bytes
            };

            Ok(WofFileProbe {
                hard_link_count,
                reparse_kind,
                physical_bytes,
            })
        }

        fn create_protected_temp_dir(
            &self,
            parent: &Path,
            name: &str,
        ) -> Result<PathBuf, WofRuntimeError> {
            let sid = current_user_sid()?;
            let sddl = build_protected_temp_sddl(&sid);
            let wide_sddl = to_wide_null(OsStr::new(&sddl));
            let full_path = parent.join(name);
            let wide_path = to_wide_null(full_path.as_os_str());

            let mut raw_sd = PSECURITY_DESCRIPTOR::default();
            // SAFETY: `wide_sddl` is NUL-terminated; `raw_sd` is freed immediately after `CreateDirectoryW`.
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    PCWSTR(wide_sddl.as_ptr()),
                    SDDL_REVISION_1,
                    &mut raw_sd,
                    None,
                )
            }
            .map_err(|e| {
                classify_win_code(
                    win_err_code(&e),
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                )
            })?;

            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: raw_sd.0,
                bInheritHandle: false.into(),
            };

            // SAFETY: `wide_path` is NUL-terminated and `sa` points to valid `raw_sd`.
            let create_res = unsafe { CreateDirectoryW(PCWSTR(wide_path.as_ptr()), Some(&sa)) };

            if !raw_sd.0.is_null() {
                // SAFETY: `raw_sd.0` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
                let _ = unsafe { LocalFree(Some(HLOCAL(raw_sd.0))) };
            }

            create_res.map_err(|e| classify_win_code(win_err_code(&e), "CreateDirectoryW"))?;
            Ok(full_path)
        }

        fn physical_size(&self, path: &Path, fallback_logical: u64) -> u64 {
            physical_file_size(path, fallback_logical)
        }

        fn compress_temp_file(
            &self,
            path: &Path,
            algorithm: WofAlgorithm,
            verify_backing: bool,
        ) -> Result<WofCompressOutcome, WofRuntimeError> {
            let wide = to_wide_null(path.as_os_str());
            // SAFETY: `wide` is NUL-terminated; handle is wrapped in `OwnedHandle`.
            let raw = unsafe {
                CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    GENERIC_READ.0 | GENERIC_WRITE.0,
                    FILE_SHARE_MODE(0),
                    None,
                    OPEN_EXISTING,
                    FILE_FLAGS_AND_ATTRIBUTES(
                        FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0,
                    ),
                    None,
                )
            }
            .map_err(|e| classify_win_code(win_err_code(&e), "CreateFileW(compress)"))?;
            let handle = OwnedHandle(raw);

            let input = build_wof_file_provider_buffer(algorithm);
            let mut returned = 0u32;
            // SAFETY: `handle.0` is valid and `input` is a valid 20-byte WOF descriptor.
            let ioctl_res = unsafe {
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
            };

            if let Err(err) = ioctl_res {
                let code = win_err_code(&err);
                drop(handle);
                if code == WIN32_ERROR_COMPRESSION_NOT_BENEFICIAL {
                    let fallback = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
                    let after = physical_file_size(path, fallback);
                    return Ok(WofCompressOutcome::NotBeneficial {
                        after_physical_bytes: after,
                    });
                }
                return Err(classify_win_code(code, "FSCTL_SET_EXTERNAL_BACKING"));
            }

            if verify_backing {
                match query_external_backing(handle.0) {
                    Some((WOF_CURRENT_VERSION, WOF_PROVIDER_FILE)) => {}
                    other => {
                        drop(handle);
                        return Err(WofRuntimeError::Unsupported(format!(
                            "FSCTL_SET_EXTERNAL_BACKING succeeded but external backing probe returned {other:?}"
                        )));
                    }
                }
            }

            drop(handle);
            let fallback = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            let after = physical_file_size(path, fallback);
            Ok(WofCompressOutcome::Compressed {
                after_physical_bytes: after,
            })
        }

        fn copy_sample_file(
            &self,
            src: &Path,
            dst: &Path,
            max_bytes: u64,
            cancel: Option<&CancelToken>,
        ) -> Result<u64, WofRuntimeError> {
            let wide_src = to_wide_null(src.as_os_str());
            // SAFETY: `wide_src` is NUL-terminated; transferred directly to `File::from_raw_handle`.
            let raw_src = unsafe {
                CreateFileW(
                    PCWSTR(wide_src.as_ptr()),
                    GENERIC_READ.0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAGS_AND_ATTRIBUTES(
                        FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_SEQUENTIAL_SCAN.0,
                    ),
                    None,
                )
            }
            .map_err(|e| classify_win_code(win_err_code(&e), "CreateFileW(sample_src)"))?;

            let mut src_info = BY_HANDLE_FILE_INFORMATION::default();
            // SAFETY: `raw_src` is valid.
            if let Err(err) = unsafe { GetFileInformationByHandle(raw_src, &mut src_info) } {
                let _ = unsafe { CloseHandle(raw_src) };
                return Err(classify_win_code(
                    win_err_code(&err),
                    "GetFileInformationByHandle(sample_src)",
                ));
            }
            if (src_info.dwFileAttributes
                & (FILE_ATTRIBUTE_DIRECTORY.0 | FILE_ATTRIBUTE_REPARSE_POINT.0))
                != 0
            {
                let _ = unsafe { CloseHandle(raw_src) };
                return Err(WofRuntimeError::Other(
                    "sample source changed to directory or reparse point before copy".to_string(),
                ));
            }
            // SAFETY: ownership of `raw_src` transfers exclusively to `src_file`.
            let mut src_file = unsafe { File::from_raw_handle(raw_src.0) };

            let mut dst_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dst)
                .map_err(map_io_err)?;

            let mut buf = vec![0u8; COPY_CHUNK_BYTES];
            let mut total_copied: u64 = 0;

            while total_copied < max_bytes {
                if cancel.is_some_and(CancelToken::is_cancelled) {
                    return Err(WofRuntimeError::Cancelled);
                }
                let want = ((max_bytes - total_copied) as usize).min(buf.len());
                let n = src_file.read(&mut buf[..want]).map_err(map_io_err)?;
                if n == 0 {
                    break;
                }
                dst_file.write_all(&buf[..n]).map_err(map_io_err)?;
                total_copied += n as u64;
            }
            dst_file.flush().map_err(map_io_err)?;
            Ok(total_copied)
        }
    }

    fn map_io_err(err: io::Error) -> WofRuntimeError {
        if err.kind() == io::ErrorKind::PermissionDenied {
            return WofRuntimeError::PermissionDenied(err.to_string());
        }
        if let Some(code) = err.raw_os_error() {
            return classify_win_code(code as u32, "io");
        }
        WofRuntimeError::Other(err.to_string())
    }
}

#[cfg(not(windows))]
impl WofRuntime for WindowsWofRuntime {
    fn query_volume_info(&self, _volume: &str) -> Result<WofVolumeInfo, WofRuntimeError> {
        Err(WofRuntimeError::Unsupported(
            "WOF compression is only supported on Windows NTFS".to_string(),
        ))
    }

    fn probe_file(
        &self,
        _path: &Path,
        _logical_bytes: u64,
    ) -> Result<WofFileProbe, WofRuntimeError> {
        Err(WofRuntimeError::Unsupported(
            "WOF compression is only supported on Windows NTFS".to_string(),
        ))
    }

    fn create_protected_temp_dir(
        &self,
        parent: &Path,
        name: &str,
    ) -> Result<PathBuf, WofRuntimeError> {
        let p = parent.join(name);
        fs::create_dir(&p).map_err(|e| WofRuntimeError::Other(e.to_string()))?;
        Ok(p)
    }

    fn physical_size(&self, _path: &Path, fallback_logical: u64) -> u64 {
        fallback_logical
    }

    fn compress_temp_file(
        &self,
        _path: &Path,
        _algorithm: WofAlgorithm,
        _verify_backing: bool,
    ) -> Result<WofCompressOutcome, WofRuntimeError> {
        Err(WofRuntimeError::Unsupported(
            "WOF compression is only supported on Windows NTFS".to_string(),
        ))
    }

    fn copy_sample_file(
        &self,
        src: &Path,
        dst: &Path,
        max_bytes: u64,
        cancel: Option<&CancelToken>,
    ) -> Result<u64, WofRuntimeError> {
        use std::io::Read;
        let mut s = fs::File::open(src).map_err(|e| WofRuntimeError::Other(e.to_string()))?;
        let mut d = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dst)
            .map_err(|e| WofRuntimeError::Other(e.to_string()))?;
        let mut buf = vec![0u8; COPY_CHUNK_BYTES];
        let mut total = 0u64;
        while total < max_bytes {
            if cancel.is_some_and(CancelToken::is_cancelled) {
                return Err(WofRuntimeError::Cancelled);
            }
            let want = ((max_bytes - total) as usize).min(buf.len());
            let n = s
                .read(&mut buf[..want])
                .map_err(|e| WofRuntimeError::Other(e.to_string()))?;
            if n == 0 {
                break;
            }
            d.write_all(&buf[..n])
                .map_err(|e| WofRuntimeError::Other(e.to_string()))?;
            total += n as u64;
        }
        Ok(total)
    }
}
