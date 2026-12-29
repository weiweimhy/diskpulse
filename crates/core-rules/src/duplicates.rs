//! Three-stage duplicate file discovery engine and primary-retaining policy evaluator
//! (`E6.3a`, Spec 10 §5.1–§5.2).
//!
//! Pipeline over an already-scanned in-memory [`DirectoryTree`]:
//! 1. **Stage 1 (0 ms in-memory size bucketing)**: groups files by `logical_bytes`, collapses
//!    same-FRN / `is_hardlink_duplicate` hard links into `already_hardlinked_skipped`, and strictly
//!    excludes cloud placeholders, reparse points, `ProtectedBlacklist` paths, `Program Files*`,
//!    `WindowsApps`, developer/package-manager directories (`.git`, `node_modules`, `.cargo`,
//!    `target`, package stores), anti-cheat roots, and user-ignored paths.
//! 2. **Stage 2 (64 KiB head/mid/tail partial `xxh3_64`)**: only opens Stage 1 size-collision
//!    buckets (`len >= 2`), re-verifying live `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | OFFLINE |
//!    REPARSE_POINT` BEFORE and AFTER opening with `FILE_SHARE_READ | FILE_SHARE_WRITE |
//!    FILE_SHARE_DELETE` so OneDrive placeholders are never hydrated and locked files are safely
//!    skipped. Files `<= 192 KiB` are read in one pass; larger files sample 64 KiB from head,
//!    middle, and tail.
//! 3. **Stage 3 (streaming `SHA-256` exact verification)**: only streams Stage 2 collision groups
//!    in `256 KiB` chunks, comparing pre/post handle size and modification timestamp so files
//!    mutated mid-scan are skipped (`skipped_mutated`), and computing honest
//!    `wasted_physical_bytes = sum(non-primary own_allocated_bytes)`.
//!
//! Hard safety invariants:
//! - Every duplicate group ALWAYS retains `>= 1` verified primary copy (`duplicate_group_no_primary_retained`).
//! - Duplicate reclamation is strictly quarantine-only (`DuplicateDispositionMode::QuarantineOnly`).
//! - Automatic NTFS hard-link merging is NEVER offered or performed (`DUPLICATE_HARDLINK_MERGE_ALLOWED = false`).

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;

use core_mft::{
    DirectoryTree, NodeId, TreeNode, FILE_ATTR_DIRECTORY, FILE_ATTR_OFFLINE,
    FILE_ATTR_RECALL_ON_DATA_ACCESS, FILE_ATTR_RECALL_ON_OPEN, FILE_ATTR_REPARSE_POINT,
};
use core_protocol::{normalize_path_for_hash, CancelToken, IpcProgressEvent};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use xxhash_rust::xxh3::{xxh3_64, Xxh3};

use crate::blacklist::{
    is_diskpulse_quarantine_path, is_exact_or_under, ProtectedBlacklist, ProtectedPathKind,
};
use crate::env::{normalize_display_path, EnvContext};
use crate::uninstall_residue::is_anti_cheat_residue_path;

/// Hard-coded safety constant: DiskPulse NEVER auto-merges duplicates via NTFS hard links
/// (Spec 10 §5.2 & §10).
pub const DUPLICATE_HARDLINK_MERGE_ALLOWED: bool = false;

/// Default minimum logical file size for duplicate discovery (`1 MiB`, Spec 10 §5.1).
pub const DEFAULT_DUPLICATE_MIN_FILE_BYTES: u64 = 1024 * 1024;
/// Minimum allowed `min_file_bytes` clamp (`64 KiB`, Spec 10 §5.1).
pub const MIN_DUPLICATE_MIN_FILE_BYTES: u64 = 64 * 1024;
/// Maximum allowed `min_file_bytes` clamp (`10 GiB`, Spec 10 §5.1).
pub const MAX_DUPLICATE_MIN_FILE_BYTES: u64 = 10 * 1024 * 1024 * 1024;

/// Chunk size sampled from head, middle, and tail during Stage 2 partial hashing (`64 KiB`).
pub const DUPLICATE_PARTIAL_HASH_CHUNK_BYTES: usize = 64 * 1024;
/// Threshold at or below which Stage 2 hashes the entire file in a single pass (`192 KiB`).
pub const DUPLICATE_PARTIAL_HASH_FULL_READ_THRESHOLD_BYTES: u64 =
    3 * (DUPLICATE_PARTIAL_HASH_CHUNK_BYTES as u64);
/// Streaming chunk size for Stage 3 full `SHA-256` hashing (`256 KiB`).
pub const DUPLICATE_FULL_HASH_BUFFER_BYTES: usize = 256 * 1024;

/// Default maximum duplicate groups returned to keep UI memory bounded (`500`, Spec 10 §5.1).
pub const DEFAULT_DUPLICATE_MAX_GROUPS: usize = 500;
/// Lower clamp for `max_groups`.
pub const MIN_DUPLICATE_MAX_GROUPS: usize = 1;
/// Upper clamp for `max_groups`.
pub const MAX_DUPLICATE_MAX_GROUPS: usize = 10_000;

/// Machine-readable error code emitted when a selection attempts to delete every copy in a group.
pub const ERR_DUPLICATE_GROUP_NO_PRIMARY_RETAINED: &str = "duplicate_group_no_primary_retained";

/// Windows file attributes that unconditionally forbid opening/reading a file during duplicate scan.
const FORBIDDEN_LIVE_FILE_ATTRS: u32 = FILE_ATTR_DIRECTORY
    | FILE_ATTR_RECALL_ON_DATA_ACCESS
    | FILE_ATTR_RECALL_ON_OPEN
    | FILE_ATTR_OFFLINE
    | FILE_ATTR_REPARSE_POINT;

/// Whole-segment directory names excluded from duplicate discovery (developer, VCS, build outputs,
/// package stores, and DiskPulse's own quarantine).
const EXCLUDED_DEV_AND_STORE_SEGMENTS: &[&str] = &[
    ".git",
    "node_modules",
    ".cargo",
    "target",
    ".rustup",
    ".pnpm-store",
    "pnpm-store",
    ".npm",
    "npm-cache",
    ".pub-cache",
    ".venv",
    "venv",
    "__pycache__",
    ".diskpulsequarantine",
];

/// Multi-segment path suffixes excluded as package-manager stores or DiskPulse internal quarantine.
const EXCLUDED_PACKAGE_STORE_SUFFIXES: &[&str] = &[
    r"\pnpm\store",
    r"\yarn\cache",
    r"\yarnpkg\cache",
    r"\.nuget\packages",
    r"\nuget\packages",
    r"\.gradle\caches",
    r"\.m2\repository",
    r"\go\pkg\mod",
    r"\pip\cache",
    r"\uv\cache",
    r"\conda\pkgs",
    r"\anaconda3\pkgs",
    r"\miniconda3\pkgs",
    r"\programdata\diskpulse\quarantine",
];

/// Cancel check cadence during in-memory Stage 1 traversal.
const STAGE1_CANCEL_CHECK_INTERVAL: u64 = 512;

/// Disposition invariant enforced on all duplicate groups (Spec 10 §5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DuplicateDispositionMode {
    /// Duplicates may ONLY be moved into the dual-mode honest quarantine (never direct delete,
    /// never automatic NTFS hard-link merge).
    #[default]
    QuarantineOnly,
}

/// Primary-copy retention strategy for duplicate file groups (Spec 10 §5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DuplicateRetentionPolicy {
    /// 默认：保留最早修改时间（mtime 最小），同时间优先路径更短且不在 Downloads/Temp 内
    #[default]
    KeepOldest,
    /// 保留最新修改时间（mtime 最大）
    KeepNewest,
    /// 保留目录层级最浅 / 路径最短的副本
    KeepShortestPath,
    /// 优先保留位于结构化目录（非 Downloads / Desktop / Temp）内的副本
    KeepOutsideDownloads,
    /// 手动模式：不预选任何待清理副本，全部交由用户勾选
    Manual,
}

impl DuplicateRetentionPolicy {
    /// Human-readable Chinese reason explaining why the anchor copy was selected under this policy.
    pub const fn primary_reason(self) -> &'static str {
        match self {
            Self::KeepOldest => "保留主本（最早修改时间）",
            Self::KeepNewest => "保留主本（最新修改时间）",
            Self::KeepShortestPath => "保留主本（目录层级最浅 / 路径最短）",
            Self::KeepOutsideDownloads => "保留主本（优先保留非下载/桌面/临时目录副本）",
            Self::Manual => "推荐主本（手动模式未预选任何待隔离副本）",
        }
    }
}

/// Configuration for [`discover_duplicate_files_with_progress_and_cancel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateDiscoveryConfig {
    /// Optional subdirectory root within `tree` (e.g. `C:\Users\Alice\Downloads` or `D:\Media`).
    /// `None` or empty scans the entire volume tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_path: Option<String>,
    /// Minimum logical file size in bytes (default `1 MiB`, clamped to `64 KiB ..= 10 GiB`).
    pub min_file_bytes: u64,
    /// Maximum duplicate groups returned, sorted by `wasted_physical_bytes` DESC (default `500`).
    pub max_groups: usize,
    /// Retention strategy used to elect the protected primary copy and pre-select duplicates.
    pub retention_policy: DuplicateRetentionPolicy,
    /// User-configured ignored paths excluded from duplicate discovery.
    #[serde(default)]
    pub ignored_paths: Vec<String>,
    /// Optional volume serial number associated with the scanned `DirectoryTree` FRNs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_serial: Option<u32>,
}

impl Default for DuplicateDiscoveryConfig {
    fn default() -> Self {
        Self {
            scope_path: None,
            min_file_bytes: DEFAULT_DUPLICATE_MIN_FILE_BYTES,
            max_groups: DEFAULT_DUPLICATE_MAX_GROUPS,
            retention_policy: DuplicateRetentionPolicy::KeepOldest,
            ignored_paths: Vec::new(),
            volume_serial: None,
        }
    }
}

impl DuplicateDiscoveryConfig {
    /// Returns `min_file_bytes` clamped to `[64 KiB, 10 GiB]` (Spec 10 §5.1).
    #[inline]
    pub const fn effective_min_file_bytes(&self) -> u64 {
        if self.min_file_bytes < MIN_DUPLICATE_MIN_FILE_BYTES {
            MIN_DUPLICATE_MIN_FILE_BYTES
        } else if self.min_file_bytes > MAX_DUPLICATE_MIN_FILE_BYTES {
            MAX_DUPLICATE_MIN_FILE_BYTES
        } else {
            self.min_file_bytes
        }
    }

    /// Returns `max_groups` clamped to `[1, 10_000]`.
    #[inline]
    pub const fn effective_max_groups(&self) -> usize {
        if self.max_groups < MIN_DUPLICATE_MAX_GROUPS {
            MIN_DUPLICATE_MAX_GROUPS
        } else if self.max_groups > MAX_DUPLICATE_MAX_GROUPS {
            MAX_DUPLICATE_MAX_GROUPS
        } else {
            self.max_groups
        }
    }
}

/// Active phase of the three-stage duplicate discovery pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DuplicateDiscoveryStage {
    SizeBucketing,
    PartialHashing,
    FullHashing,
    Finalizing,
}

impl DuplicateDiscoveryStage {
    pub const fn phase_key(self) -> &'static str {
        match self {
            Self::SizeBucketing => "duplicate_stage1_size_bucketing",
            Self::PartialHashing => "duplicate_stage2_partial_hashing",
            Self::FullHashing => "duplicate_stage3_full_hashing",
            Self::Finalizing => "duplicate_finalizing",
        }
    }

    pub const fn phase_label(self) -> &'static str {
        match self {
            Self::SizeBucketing => "阶段 1/3：按文件体积快速分桶",
            Self::PartialHashing => "阶段 2/3：头中尾 64 KiB 局部哈希初筛",
            Self::FullHashing => "阶段 3/3：SHA-256 全量精确校验",
            Self::Finalizing => "正在应用保留策略并生成结果",
        }
    }
}

/// Streaming progress update emitted during duplicate discovery (directly maps to `0x04`
/// [`IpcProgressEvent`] for desktop streaming UI in `E6.3b`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateDiscoveryProgress {
    pub stage: DuplicateDiscoveryStage,
    pub phase_label: String,
    pub files_done: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files_total: Option<u64>,
    pub bytes_done: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percent: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_item: Option<String>,
}

impl DuplicateDiscoveryProgress {
    /// Converts this progress snapshot into the standard protocol [`IpcProgressEvent`].
    pub fn to_ipc_progress_event(&self) -> IpcProgressEvent {
        IpcProgressEvent {
            phase: self.stage.phase_key().to_string(),
            phase_label: self.phase_label.clone(),
            files_done: self.files_done,
            files_total: self.files_total,
            bytes_done: self.bytes_done,
            bytes_total: self.bytes_total,
            percent: self.percent,
            cancellable: true,
            current_item: self.current_item.clone(),
        }
    }
}

/// Errors returned by duplicate discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DuplicateDiscoveryError {
    /// Cooperative cancellation was signaled via [`CancelToken`].
    Cancelled,
    /// Requested `scope_path` was not present in the supplied in-memory [`DirectoryTree`].
    ScopeNotFound { scope_path: String },
}

impl fmt::Display for DuplicateDiscoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => write!(f, "duplicate discovery cancelled"),
            Self::ScopeNotFound { scope_path } => {
                write!(
                    f,
                    "duplicate discovery scope path not found in scanned tree: '{scope_path}'"
                )
            }
        }
    }
}

impl std::error::Error for DuplicateDiscoveryError {}

/// Single verified physical file entry inside a [`DuplicateGroup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateFileEntry {
    pub node_id: u32,
    pub path: String,
    pub normalized_path: String,
    pub parent_dir: String,
    pub file_name: String,
    pub logical_bytes: u64,
    pub own_allocated_bytes: u64,
    pub modified_time_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frn: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_serial: Option<u32>,
    pub hard_link_count: u16,
    /// `true` for the single protected primary anchor retained in this group.
    pub is_primary: bool,
    /// `true` when pre-selected for quarantine under the active [`DuplicateRetentionPolicy`].
    /// Always `false` for the primary anchor and always `false` for all members in `Manual` mode.
    pub selected_for_quarantine: bool,
    /// Human-readable reason explaining why this copy is retained as primary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_reason: Option<String>,
}

/// Verified exact-duplicate group sharing identical size and `SHA-256` across `>= 2` independent
/// physical files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateGroup {
    /// Deterministic identifier derived from `sha256` (`dup_<16 hex>`).
    pub group_id: String,
    /// Lowercase 64-character `SHA-256` hex digest.
    pub sha256: String,
    /// Stage 2 `xxh3_64` partial hash.
    pub partial_hash_xxh3: u64,
    /// Exact logical byte length shared by every copy in this group.
    pub logical_bytes: u64,
    /// Sum of `own_allocated_bytes` across all copies (including the retained primary).
    pub total_physical_bytes: u64,
    /// Honest redundant physical footprint: `sum(non-primary own_allocated_bytes)`.
    /// NEVER includes the retained primary copy (Spec 10 §5.1).
    pub wasted_physical_bytes: u64,
    /// Sum of `own_allocated_bytes` across currently pre-selected copies (`0` in `Manual` mode).
    pub selected_reclaimable_bytes: u64,
    /// Active retention policy applied to this group.
    pub retention_policy: DuplicateRetentionPolicy,
    /// Canonical display path of the guaranteed retained primary copy.
    pub primary_path: String,
    /// Disposition invariant: strictly quarantine-only (never direct delete / hardlink merge).
    pub disposition_mode: DuplicateDispositionMode,
    /// All verified independent physical copies (`len() >= 2`), ordered with primary at index `0`.
    pub members: Vec<DuplicateFileEntry>,
}

impl DuplicateGroup {
    /// Counts how many members are currently NOT selected for quarantine.
    #[inline]
    pub fn unselected_count(&self) -> usize {
        self.members
            .iter()
            .filter(|m| !m.selected_for_quarantine)
            .count()
    }

    /// Returns the currently designated primary member (index `0` after policy application).
    #[inline]
    pub fn primary(&self) -> Option<&DuplicateFileEntry> {
        self.members.iter().find(|m| m.is_primary)
    }
}

/// Diagnostic and accounting counters collected across all three discovery stages.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateDiscoveryStats {
    /// Total file nodes inspected under `scope_path` (excluding directories and `$MFT` meta nodes).
    pub total_files_scanned: u64,
    /// Files skipped because `logical_bytes < effective_min_file_bytes`.
    pub skipped_below_min_size: u64,
    /// Secondary hard-linked files collapsed by `(volume_serial, frn)` / `is_hardlink_duplicate`
    /// or live handle identity so they are never misreported as duplicate copies.
    pub already_hardlinked_skipped: u64,
    /// Files skipped as cloud placeholders (`RECALL_ON_DATA_ACCESS`/`RECALL_ON_OPEN`/`OFFLINE`)
    /// or reparse points (both in-memory and live pre/post-open checks).
    pub skipped_cloud_or_reparse: u64,
    /// Files or directories skipped by protected blacklist, `Program Files*`, dev/package-store
    /// exclusions, anti-cheat guard, or user `ignored_paths`.
    pub skipped_excluded: u64,
    /// Files entering Stage 2 (within size buckets of length `>= 2`).
    pub stage1_candidate_files: u64,
    /// Distinct size buckets entering Stage 2.
    pub stage1_size_buckets: u64,
    /// Files entering Stage 3 (within `(size, partial_hash)` collision groups of length `>= 2`).
    pub stage2_candidate_files: u64,
    /// Distinct `(size, partial_hash)` buckets entering Stage 3.
    pub stage2_partial_groups: u64,
    /// Files verified with full streaming `SHA-256` in Stage 3.
    pub stage3_full_hashed_files: u64,
    /// Total file bytes read across Stage 2 and Stage 3.
    pub total_bytes_hashed: u64,
    /// Files skipped because they vanished, were locked, or returned access-denied.
    pub skipped_inaccessible: u64,
    /// Files skipped because their size or modification timestamp changed during scanning.
    pub skipped_mutated: u64,
}

/// Complete report produced by [`discover_duplicate_files_with_progress_and_cancel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateDiscoveryReport {
    pub volume: String,
    pub scope_path: String,
    pub effective_min_file_bytes: u64,
    pub effective_max_groups: usize,
    pub retention_policy: DuplicateRetentionPolicy,
    pub disposition_mode: DuplicateDispositionMode,
    /// Always `false` (Spec 10 §5.2 & §10: never auto hard-link merge).
    pub hardlink_merge_allowed: bool,
    /// Total duplicate groups found before applying `effective_max_groups` truncation.
    pub total_groups_found: usize,
    /// Number of lower-value groups omitted because `total_groups_found > effective_max_groups`.
    pub truncated_groups_count: usize,
    /// Honest redundant physical bytes across ALL discovered groups (before truncation).
    pub total_wasted_physical_bytes: u64,
    /// Honest redundant physical bytes across the returned `groups` slice.
    pub returned_wasted_physical_bytes: u64,
    /// Pre-selected reclaimable physical bytes across the returned `groups` slice (`0` in `Manual`).
    pub selected_reclaimable_bytes: u64,
    pub stats: DuplicateDiscoveryStats,
    pub groups: Vec<DuplicateGroup>,
}

/// Validation errors returned by [`validate_duplicate_selection`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum DuplicateRetentionError {
    /// Selection attempted to quarantine ALL copies of a duplicate group (violating `>= 1` primary).
    NoPrimaryRetained {
        group_id: String,
        sha256: String,
        member_count: usize,
    },
    /// Selection contained a path that does not belong to any verified duplicate group.
    UnknownDuplicatePath { path: String },
    /// Selection targeted a path blocked by [`ProtectedBlacklist`].
    ProtectedPathBlocked {
        path: String,
        kind: ProtectedPathKind,
    },
    /// Selection list was empty.
    EmptySelection,
}

impl DuplicateRetentionError {
    /// Stable machine-readable error code aligned with Spec 10 §5.2.
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::NoPrimaryRetained { .. } => ERR_DUPLICATE_GROUP_NO_PRIMARY_RETAINED,
            Self::UnknownDuplicatePath { .. } => "duplicate_path_not_in_group",
            Self::ProtectedPathBlocked { .. } => "duplicate_path_protected",
            Self::EmptySelection => "duplicate_selection_empty",
        }
    }
}

impl fmt::Display for DuplicateRetentionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoPrimaryRetained {
                group_id,
                sha256,
                member_count,
            } => write!(
                f,
                "{}: duplicate group '{}' (sha256 {}..., {} copies) must retain at least 1 primary copy",
                self.error_code(),
                group_id,
                &sha256[..sha256.len().min(12)],
                member_count
            ),
            Self::UnknownDuplicatePath { path } => write!(
                f,
                "{}: path '{}' is not a member of any verified duplicate group",
                self.error_code(),
                path
            ),
            Self::ProtectedPathBlocked { path, kind } => write!(
                f,
                "{}: path '{}' is blocked by protected blacklist ({kind:?})",
                self.error_code(),
                path
            ),
            Self::EmptySelection => {
                write!(f, "{}: no duplicate files selected for quarantine", self.error_code())
            }
        }
    }
}

impl std::error::Error for DuplicateRetentionError {}

/// Verified per-group quarantine plan output from [`validate_duplicate_selection`], guaranteeing
/// that `retained_primary` is excluded from `quarantine_targets` and both share `sha256`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedDuplicateGroupSelection {
    pub group_id: String,
    pub sha256: String,
    pub logical_bytes: u64,
    pub retained_primary: DuplicateFileEntry,
    pub quarantine_targets: Vec<DuplicateFileEntry>,
    pub total_target_physical_bytes: u64,
    pub disposition_mode: DuplicateDispositionMode,
}

/// Live Windows file identity observed directly on an open handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LiveFileIdentity {
    pub volume_serial: u32,
    pub file_index: u64,
    pub link_count: u32,
}

impl LiveFileIdentity {
    #[inline]
    pub const fn key(self) -> Option<(u32, u64)> {
        if self.file_index == 0 {
            None
        } else {
            Some((self.volume_serial, self.file_index))
        }
    }
}

/// Outcome of Stage 2 safe partial hashing on a single candidate file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartialHashOutcome {
    pub partial_hash_xxh3: u64,
    pub bytes_read: u64,
    pub live_identity: Option<LiveFileIdentity>,
    pub live_mtime_ms: i64,
    pub live_mtime_raw: u64,
}

/// Outcome of Stage 3 safe streaming `SHA-256` hashing on a single file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullHashOutcome {
    pub sha256_hex: String,
    pub size_bytes: u64,
    pub bytes_read: u64,
    pub live_identity: Option<LiveFileIdentity>,
    pub live_mtime_ms: i64,
    pub live_mtime_raw: u64,
}

/// Categorized file-read error produced during Stage 2/3 or pre-quarantine verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DuplicateFileReadError {
    /// File has cloud placeholder (`RECALL_ON_DATA_ACCESS`/`RECALL_ON_OPEN`/`OFFLINE`) or
    /// reparse point attributes; rejected without reading data.
    CloudOrReparse,
    /// File size or modification timestamp changed before or during hashing.
    Mutated,
    /// File disappeared, was locked, or access was denied.
    Inaccessible(String),
    /// Cooperative cancellation was signaled while hashing.
    Cancelled,
}

/// Injectable file-hashing abstraction allowing deterministic unit tests for cloud placeholders,
/// mid-scan mutations, locked files, live hard-link identity, and cancellation alongside real OS I/O.
pub trait DuplicateFileReader {
    /// Safely computes Stage 2 `xxh3_64` partial hash (`<= 192 KiB` full read; `> 192 KiB`
    /// head 64 KiB || mid 64 KiB || tail 64 KiB) with pre/post cloud & reparse checks.
    fn read_partial_hash(
        &self,
        path: &Path,
        expected_logical_bytes: u64,
        cancel: Option<&CancelToken>,
    ) -> Result<PartialHashOutcome, DuplicateFileReadError>;

    /// Safely computes Stage 3 full streaming `SHA-256` (`256 KiB` chunks) with pre/post
    /// cloud/reparse/size/mtime checks and cooperative chunk-level cancellation.
    fn read_full_sha256(
        &self,
        path: &Path,
        expected_logical_bytes: Option<u64>,
        expected_mtime_raw: Option<u64>,
        cancel: Option<&CancelToken>,
        on_chunk_bytes: &mut dyn FnMut(u64),
    ) -> Result<FullHashOutcome, DuplicateFileReadError>;
}

/// Production OS file reader using Win32 `GetFileAttributesW` + `CreateFileW(FILE_SHARE_READ |
/// FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_FLAG_OPEN_REPARSE_POINT)` +
/// `GetFileInformationByHandle` on Windows, with portable `std::fs` fallback on non-Windows.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsDuplicateFileReader;

impl DuplicateFileReader for OsDuplicateFileReader {
    fn read_partial_hash(
        &self,
        path: &Path,
        expected_logical_bytes: u64,
        cancel: Option<&CancelToken>,
    ) -> Result<PartialHashOutcome, DuplicateFileReadError> {
        os_io::read_partial_hash(path, expected_logical_bytes, cancel)
    }

    fn read_full_sha256(
        &self,
        path: &Path,
        expected_logical_bytes: Option<u64>,
        expected_mtime_raw: Option<u64>,
        cancel: Option<&CancelToken>,
        on_chunk_bytes: &mut dyn FnMut(u64),
    ) -> Result<FullHashOutcome, DuplicateFileReadError> {
        os_io::read_full_sha256(
            path,
            expected_logical_bytes,
            expected_mtime_raw,
            cancel,
            on_chunk_bytes,
        )
    }
}

/// Result of live pre-quarantine verification of a duplicate group's retained primary and target
/// copy (`Spec 10 §5.2`, reused by `E6.3b` before moving each duplicate copy into quarantine).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DuplicatePreQuarantineCheck {
    /// Primary copy is alive, unchanged, distinct from `target_path`, and both copies match
    /// `expected_sha256` & `expected_size`. Safe to quarantine `target_path`.
    Verified {
        primary_sha256: String,
        target_sha256: String,
    },
    /// Retained primary disappeared, became cloud/reparse, changed size/mtime/hash, or shares the
    /// same live file identity (hard link) with `target_path`. Caller MUST skip with
    /// `skipped_primary_changed`.
    PrimaryChanged { reason: String },
    /// Target copy disappeared, changed size/hash, or became cloud/reparse; caller should skip.
    TargetChanged { reason: String },
    /// Cooperative cancellation was triggered during verification.
    Cancelled,
}

/// Convenience wrapper for [`discover_duplicate_files_with_progress_and_cancel`] with no
/// cancellation token or progress callback.
pub fn discover_duplicate_files(
    tree: &DirectoryTree,
    env: &EnvContext,
    blacklist: &ProtectedBlacklist,
    config: &DuplicateDiscoveryConfig,
) -> Result<DuplicateDiscoveryReport, DuplicateDiscoveryError> {
    let mut noop = |_p: DuplicateDiscoveryProgress| {};
    discover_duplicate_files_with_progress_and_cancel(tree, env, blacklist, config, None, &mut noop)
}

/// Variant of [`discover_duplicate_files`] allowing callers to opt into scanning system and
/// installed application directories (`include_system_and_app_dirs = true`).
pub fn discover_duplicate_files_with_system_scope(
    tree: &DirectoryTree,
    env: &EnvContext,
    blacklist: &ProtectedBlacklist,
    config: &DuplicateDiscoveryConfig,
    include_system_and_app_dirs: bool,
) -> Result<DuplicateDiscoveryReport, DuplicateDiscoveryError> {
    let reader = OsDuplicateFileReader;
    let mut noop = |_p: DuplicateDiscoveryProgress| {};
    discover_duplicate_files_inner(
        tree,
        env,
        blacklist,
        config,
        &reader,
        None,
        &mut noop,
        include_system_and_app_dirs,
    )
}

/// Runs the three-stage duplicate discovery pipeline over an already-scanned in-memory
/// [`DirectoryTree`] using real OS file I/O, cooperative [`CancelToken`], and progress callbacks.
pub fn discover_duplicate_files_with_progress_and_cancel<F>(
    tree: &DirectoryTree,
    env: &EnvContext,
    blacklist: &ProtectedBlacklist,
    config: &DuplicateDiscoveryConfig,
    cancel: Option<&CancelToken>,
    on_progress: &mut F,
) -> Result<DuplicateDiscoveryReport, DuplicateDiscoveryError>
where
    F: FnMut(DuplicateDiscoveryProgress),
{
    let reader = OsDuplicateFileReader;
    discover_duplicate_files_with_reader(tree, env, blacklist, config, &reader, cancel, on_progress)
}

/// Full testable entry point accepting an injectable [`DuplicateFileReader`].
pub fn discover_duplicate_files_with_reader<R, F>(
    tree: &DirectoryTree,
    env: &EnvContext,
    blacklist: &ProtectedBlacklist,
    config: &DuplicateDiscoveryConfig,
    reader: &R,
    cancel: Option<&CancelToken>,
    on_progress: &mut F,
) -> Result<DuplicateDiscoveryReport, DuplicateDiscoveryError>
where
    R: DuplicateFileReader + ?Sized,
    F: FnMut(DuplicateDiscoveryProgress),
{
    discover_duplicate_files_inner(
        tree,
        env,
        blacklist,
        config,
        reader,
        cancel,
        on_progress,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn discover_duplicate_files_inner<R, F>(
    tree: &DirectoryTree,
    env: &EnvContext,
    blacklist: &ProtectedBlacklist,
    config: &DuplicateDiscoveryConfig,
    reader: &R,
    cancel: Option<&CancelToken>,
    on_progress: &mut F,
    include_system_and_app_dirs: bool,
) -> Result<DuplicateDiscoveryReport, DuplicateDiscoveryError>
where
    R: DuplicateFileReader + ?Sized,
    F: FnMut(DuplicateDiscoveryProgress),
{
    if cancel.is_some_and(CancelToken::is_cancelled) {
        return Err(DuplicateDiscoveryError::Cancelled);
    }

    let effective_min_file_bytes = config.effective_min_file_bytes();
    let effective_max_groups = config.effective_max_groups();
    let tree_volume_serial = config.volume_serial.unwrap_or(0);

    let (scope_root_id, scope_display_path) =
        resolve_scope_root(tree, config.scope_path.as_deref())?;
    let exclusion = DuplicateExclusionFilter::new(
        env,
        blacklist,
        &config.ignored_paths,
        include_system_and_app_dirs,
    );

    let mut stats = DuplicateDiscoveryStats::default();

    on_progress(DuplicateDiscoveryProgress {
        stage: DuplicateDiscoveryStage::SizeBucketing,
        phase_label: DuplicateDiscoveryStage::SizeBucketing
            .phase_label()
            .to_string(),
        files_done: 0,
        files_total: None,
        bytes_done: 0,
        bytes_total: None,
        percent: Some(0),
        current_item: Some(scope_display_path.clone()),
    });

    // If the requested scope root itself (or any ancestor) is excluded, prune immediately with 0 I/O.
    if tree.is_empty() || exclusion.is_scope_root_excluded(&scope_display_path) {
        if !tree.is_empty() && exclusion.is_scope_root_excluded(&scope_display_path) {
            stats.skipped_excluded = 1;
        }
        return Ok(empty_report(
            tree.volume().to_string(),
            scope_display_path,
            effective_min_file_bytes,
            effective_max_groups,
            config.retention_policy,
            stats,
        ));
    }

    // -------------------------------------------------------------------------
    // Stage 1: 0 ms in-memory size bucketing + FRN hard-link dedup + exclusions
    // -------------------------------------------------------------------------
    let mut size_buckets: HashMap<u64, Vec<Stage1Candidate>> = HashMap::new();
    let mut seen_primary_frns: HashMap<(u32, u64), u64> = HashMap::new();
    let mut pending_hardlink_dups: Vec<Option<u64>> = Vec::new();
    let mut visited_nodes: u64 = 0;

    let mut stack: Vec<(NodeId, String)> = Vec::new();
    if let Some(root_node) = tree.get(scope_root_id) {
        if root_node.is_dir {
            if !is_skippable_dir_node(root_node) {
                stack.push((scope_root_id, scope_display_path.clone()));
            } else {
                stats.skipped_cloud_or_reparse = stats.skipped_cloud_or_reparse.saturating_add(1);
            }
        }
    }

    while let Some((dir_id, dir_path)) = stack.pop() {
        for child_id in tree.children(dir_id) {
            visited_nodes = visited_nodes.saturating_add(1);
            if visited_nodes.is_multiple_of(STAGE1_CANCEL_CHECK_INTERVAL)
                && cancel.is_some_and(CancelToken::is_cancelled)
            {
                return Err(DuplicateDiscoveryError::Cancelled);
            }

            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if child.is_meta {
                continue;
            }

            let child_path = join_child_path(&dir_path, &child.name);

            if child.is_dir {
                if is_skippable_dir_node(child) {
                    stats.skipped_cloud_or_reparse =
                        stats.skipped_cloud_or_reparse.saturating_add(1);
                    continue;
                }
                if exclusion.is_dir_excluded(&child_path, &child.name)
                    || (!include_system_and_app_dirs
                        && is_database_storage_dir(tree, child_id, &child.name))
                {
                    stats.skipped_excluded = stats.skipped_excluded.saturating_add(1);
                    continue;
                }
                stack.push((child_id, child_path));
                continue;
            }

            stats.total_files_scanned = stats.total_files_scanned.saturating_add(1);

            if is_skippable_file_node(child) {
                stats.skipped_cloud_or_reparse = stats.skipped_cloud_or_reparse.saturating_add(1);
                continue;
            }

            if exclusion.is_file_excluded(&child_path)
                || (!include_system_and_app_dirs && is_virtual_disk_or_db_file(&child.name))
            {
                stats.skipped_excluded = stats.skipped_excluded.saturating_add(1);
                continue;
            }

            // Hard-link check BEFORE min_file_bytes because `core-mft` zeroes `logical_bytes` on
            // secondary hard-link duplicate nodes (`is_hardlink_duplicate == true`).
            if child.is_hardlink_duplicate {
                pending_hardlink_dups.push(child.frn.filter(|&f| f != 0));
                continue;
            }

            if let Some(frn) = child.frn.filter(|&f| f != 0) {
                let key = (tree_volume_serial, frn);
                if let Some(&prev_size) = seen_primary_frns.get(&key) {
                    if prev_size >= effective_min_file_bytes
                        || child.logical_bytes >= effective_min_file_bytes
                    {
                        stats.already_hardlinked_skipped =
                            stats.already_hardlinked_skipped.saturating_add(1);
                    } else {
                        stats.skipped_below_min_size =
                            stats.skipped_below_min_size.saturating_add(1);
                    }
                    continue;
                }
                seen_primary_frns.insert(key, child.logical_bytes);
            }

            if child.logical_bytes < effective_min_file_bytes {
                stats.skipped_below_min_size = stats.skipped_below_min_size.saturating_add(1);
                continue;
            }

            let normalized_path = normalize_path_for_hash(&child_path);
            size_buckets
                .entry(child.logical_bytes)
                .or_default()
                .push(Stage1Candidate {
                    node_id: child_id.0,
                    path: child_path,
                    normalized_path,
                    parent_dir: dir_path.clone(),
                    file_name: child.name.clone(),
                    own_allocated_bytes: child.own_allocated_bytes,
                    modified_time_ms: child.modified_time_ms,
                    frn: child.frn,
                    volume_serial: config.volume_serial,
                    hard_link_count: child.hard_link_count.max(1),
                });
        }
    }

    // Resolve `is_hardlink_duplicate == true` entries: omit tiny (< min_file_bytes) hardlinks whose
    // primary was observed in scope, while honestly counting all qualifying or out-of-scope links.
    for dup_frn in pending_hardlink_dups {
        let primary_is_known_small = dup_frn
            .and_then(|f| seen_primary_frns.get(&(tree_volume_serial, f)).copied())
            .is_some_and(|sz| sz < effective_min_file_bytes);
        if primary_is_known_small {
            stats.skipped_below_min_size = stats.skipped_below_min_size.saturating_add(1);
        } else {
            stats.already_hardlinked_skipped = stats.already_hardlinked_skipped.saturating_add(1);
        }
    }

    // Keep only size buckets with >= 2 candidates and sort buckets by descending size for determinism.
    let mut stage1_buckets: Vec<(u64, Vec<Stage1Candidate>)> = size_buckets
        .into_iter()
        .filter(|(_, items)| items.len() >= 2)
        .collect();
    stage1_buckets.sort_unstable_by_key(|a| Reverse(a.0));

    stats.stage1_size_buckets = stage1_buckets.len() as u64;
    stats.stage1_candidate_files = stage1_buckets.iter().map(|(_, v)| v.len() as u64).sum();

    if stage1_buckets.is_empty() {
        on_progress(DuplicateDiscoveryProgress {
            stage: DuplicateDiscoveryStage::Finalizing,
            phase_label: DuplicateDiscoveryStage::Finalizing
                .phase_label()
                .to_string(),
            files_done: 0,
            files_total: Some(0),
            bytes_done: 0,
            bytes_total: Some(0),
            percent: Some(100),
            current_item: None,
        });
        return Ok(empty_report(
            tree.volume().to_string(),
            scope_display_path,
            effective_min_file_bytes,
            effective_max_groups,
            config.retention_policy,
            stats,
        ));
    }

    // -------------------------------------------------------------------------
    // Stage 2: 64 KiB head/mid/tail partial `xxh3_64` hash
    // -------------------------------------------------------------------------
    let stage2_total_files = stats.stage1_candidate_files;
    let stage2_est_bytes: u64 = stage1_buckets
        .iter()
        .map(|(size, items)| {
            let per_file = (*size).min(DUPLICATE_PARTIAL_HASH_FULL_READ_THRESHOLD_BYTES);
            per_file.saturating_mul(items.len() as u64)
        })
        .sum();

    on_progress(DuplicateDiscoveryProgress {
        stage: DuplicateDiscoveryStage::PartialHashing,
        phase_label: DuplicateDiscoveryStage::PartialHashing
            .phase_label()
            .to_string(),
        files_done: 0,
        files_total: Some(stage2_total_files),
        bytes_done: 0,
        bytes_total: Some(stage2_est_bytes),
        percent: Some(5),
        current_item: None,
    });

    let mut partial_buckets: HashMap<(u64, u64), Vec<Stage2Candidate>> = HashMap::new();
    let mut stage2_done_files = 0u64;
    let mut stage2_bytes_read = 0u64;

    for (logical_bytes, bucket) in stage1_buckets {
        let mut bucket_live_identities: HashSet<(u32, u64)> = HashSet::new();

        for cand in bucket {
            if cancel.is_some_and(CancelToken::is_cancelled) {
                return Err(DuplicateDiscoveryError::Cancelled);
            }

            stage2_done_files = stage2_done_files.saturating_add(1);
            let outcome =
                match reader.read_partial_hash(Path::new(&cand.path), logical_bytes, cancel) {
                    Ok(out) => out,
                    Err(DuplicateFileReadError::Cancelled) => {
                        return Err(DuplicateDiscoveryError::Cancelled);
                    }
                    Err(DuplicateFileReadError::CloudOrReparse) => {
                        stats.skipped_cloud_or_reparse =
                            stats.skipped_cloud_or_reparse.saturating_add(1);
                        continue;
                    }
                    Err(DuplicateFileReadError::Mutated) => {
                        stats.skipped_mutated = stats.skipped_mutated.saturating_add(1);
                        continue;
                    }
                    Err(DuplicateFileReadError::Inaccessible(_)) => {
                        stats.skipped_inaccessible = stats.skipped_inaccessible.saturating_add(1);
                        continue;
                    }
                };

            stage2_bytes_read = stage2_bytes_read.saturating_add(outcome.bytes_read);
            stats.total_bytes_hashed = stats.total_bytes_hashed.saturating_add(outcome.bytes_read);

            // Live handle hard-link fallback deduplication (protects trees without MFT FRNs).
            if let Some(ident) = outcome.live_identity {
                if let Some(key) = ident.key() {
                    if !bucket_live_identities.insert(key) {
                        stats.already_hardlinked_skipped =
                            stats.already_hardlinked_skipped.saturating_add(1);
                        continue;
                    }
                }
            }

            let effective_mtime_ms = if outcome.live_mtime_ms > 0 {
                outcome.live_mtime_ms
            } else {
                cand.modified_time_ms
            };
            let live_frn = outcome
                .live_identity
                .map(|i| i.file_index)
                .filter(|&id| id != 0)
                .or(cand.frn);
            let live_vol_serial = outcome
                .live_identity
                .map(|i| i.volume_serial)
                .or(cand.volume_serial);
            let live_link_count = outcome
                .live_identity
                .map(|i| u16::try_from(i.link_count).unwrap_or(u16::MAX).max(1))
                .unwrap_or(cand.hard_link_count);

            let current_item_path = cand.path.clone();
            partial_buckets
                .entry((logical_bytes, outcome.partial_hash_xxh3))
                .or_default()
                .push(Stage2Candidate {
                    base: Stage1Candidate {
                        modified_time_ms: effective_mtime_ms,
                        frn: live_frn,
                        volume_serial: live_vol_serial,
                        hard_link_count: live_link_count,
                        ..cand
                    },
                    stage2_mtime_raw: outcome.live_mtime_raw,
                });

            if stage2_done_files == 1
                || stage2_done_files == stage2_total_files
                || stage2_done_files.is_multiple_of(8)
            {
                let pct = progress_percent(5, 40, stage2_done_files, stage2_total_files);
                on_progress(DuplicateDiscoveryProgress {
                    stage: DuplicateDiscoveryStage::PartialHashing,
                    phase_label: DuplicateDiscoveryStage::PartialHashing
                        .phase_label()
                        .to_string(),
                    files_done: stage2_done_files,
                    files_total: Some(stage2_total_files),
                    bytes_done: stage2_bytes_read,
                    bytes_total: Some(stage2_est_bytes),
                    percent: Some(pct),
                    current_item: Some(current_item_path),
                });
            }
        }
    }

    let mut stage2_groups: Vec<((u64, u64), Vec<Stage2Candidate>)> = partial_buckets
        .into_iter()
        .filter(|(_, items)| items.len() >= 2)
        .collect();
    stage2_groups.sort_unstable_by(|a, b| b.0 .0.cmp(&a.0 .0).then_with(|| a.0 .1.cmp(&b.0 .1)));

    stats.stage2_partial_groups = stage2_groups.len() as u64;
    stats.stage2_candidate_files = stage2_groups.iter().map(|(_, v)| v.len() as u64).sum();

    if stage2_groups.is_empty() {
        on_progress(DuplicateDiscoveryProgress {
            stage: DuplicateDiscoveryStage::Finalizing,
            phase_label: DuplicateDiscoveryStage::Finalizing
                .phase_label()
                .to_string(),
            files_done: 0,
            files_total: Some(0),
            bytes_done: stats.total_bytes_hashed,
            bytes_total: Some(stats.total_bytes_hashed),
            percent: Some(100),
            current_item: None,
        });
        return Ok(empty_report(
            tree.volume().to_string(),
            scope_display_path,
            effective_min_file_bytes,
            effective_max_groups,
            config.retention_policy,
            stats,
        ));
    }

    // -------------------------------------------------------------------------
    // Stage 3: Full streaming `SHA-256` exact verification & mutation skip
    // -------------------------------------------------------------------------
    let stage3_total_files = stats.stage2_candidate_files;
    let stage3_total_bytes: u64 = stage2_groups
        .iter()
        .map(|((size, _), items)| size.saturating_mul(items.len() as u64))
        .sum();

    on_progress(DuplicateDiscoveryProgress {
        stage: DuplicateDiscoveryStage::FullHashing,
        phase_label: DuplicateDiscoveryStage::FullHashing
            .phase_label()
            .to_string(),
        files_done: 0,
        files_total: Some(stage3_total_files),
        bytes_done: 0,
        bytes_total: Some(stage3_total_bytes),
        percent: Some(45),
        current_item: None,
    });

    let mut full_groups: HashMap<(u64, String), (u64, Vec<DuplicateFileEntry>)> = HashMap::new();
    let mut stage3_done_files = 0u64;
    let mut stage3_bytes_done = 0u64;

    for ((logical_bytes, partial_hash), candidates) in stage2_groups {
        let mut group_live_identities: HashSet<(u32, u64)> = HashSet::new();
        let mut group_norm_paths: HashSet<String> = HashSet::new();

        for cand in candidates {
            if cancel.is_some_and(CancelToken::is_cancelled) {
                return Err(DuplicateDiscoveryError::Cancelled);
            }

            stage3_done_files = stage3_done_files.saturating_add(1);
            let current_path_display = cand.base.path.clone();
            let mut file_bytes_reported = 0u64;

            let expected_mtime_raw = if cand.stage2_mtime_raw > 0 {
                Some(cand.stage2_mtime_raw)
            } else {
                None
            };

            let mut chunk_cb = |delta: u64| {
                file_bytes_reported = file_bytes_reported.saturating_add(delta);
                stage3_bytes_done = stage3_bytes_done.saturating_add(delta);
                if file_bytes_reported
                    .is_multiple_of((DUPLICATE_FULL_HASH_BUFFER_BYTES as u64) * 16)
                {
                    let pct = progress_percent(45, 95, stage3_bytes_done, stage3_total_bytes);
                    on_progress(DuplicateDiscoveryProgress {
                        stage: DuplicateDiscoveryStage::FullHashing,
                        phase_label: DuplicateDiscoveryStage::FullHashing
                            .phase_label()
                            .to_string(),
                        files_done: stage3_done_files.saturating_sub(1),
                        files_total: Some(stage3_total_files),
                        bytes_done: stage3_bytes_done,
                        bytes_total: Some(stage3_total_bytes),
                        percent: Some(pct),
                        current_item: Some(current_path_display.clone()),
                    });
                }
            };

            let outcome = match reader.read_full_sha256(
                Path::new(&cand.base.path),
                Some(logical_bytes),
                expected_mtime_raw,
                cancel,
                &mut chunk_cb,
            ) {
                Ok(out) => out,
                Err(DuplicateFileReadError::Cancelled) => {
                    return Err(DuplicateDiscoveryError::Cancelled);
                }
                Err(DuplicateFileReadError::CloudOrReparse) => {
                    stats.skipped_cloud_or_reparse =
                        stats.skipped_cloud_or_reparse.saturating_add(1);
                    continue;
                }
                Err(DuplicateFileReadError::Mutated) => {
                    stats.skipped_mutated = stats.skipped_mutated.saturating_add(1);
                    continue;
                }
                Err(DuplicateFileReadError::Inaccessible(_)) => {
                    stats.skipped_inaccessible = stats.skipped_inaccessible.saturating_add(1);
                    continue;
                }
            };

            stats.stage3_full_hashed_files = stats.stage3_full_hashed_files.saturating_add(1);
            stats.total_bytes_hashed = stats.total_bytes_hashed.saturating_add(outcome.bytes_read);
            if outcome.bytes_read > file_bytes_reported {
                stage3_bytes_done =
                    stage3_bytes_done.saturating_add(outcome.bytes_read - file_bytes_reported);
            }

            if !group_norm_paths.insert(cand.base.normalized_path.clone()) {
                continue;
            }
            if let Some(ident) = outcome.live_identity {
                if let Some(key) = ident.key() {
                    if !group_live_identities.insert(key) {
                        stats.already_hardlinked_skipped =
                            stats.already_hardlinked_skipped.saturating_add(1);
                        continue;
                    }
                }
            }

            let final_mtime_ms = if outcome.live_mtime_ms > 0 {
                outcome.live_mtime_ms
            } else {
                cand.base.modified_time_ms
            };
            let final_frn = outcome
                .live_identity
                .map(|i| i.file_index)
                .filter(|&id| id != 0)
                .or(cand.base.frn);
            let final_vol_serial = outcome
                .live_identity
                .map(|i| i.volume_serial)
                .or(cand.base.volume_serial);
            let final_link_count = outcome
                .live_identity
                .map(|i| u16::try_from(i.link_count).unwrap_or(u16::MAX).max(1))
                .unwrap_or(cand.base.hard_link_count);

            let entry = DuplicateFileEntry {
                node_id: cand.base.node_id,
                path: cand.base.path,
                normalized_path: cand.base.normalized_path,
                parent_dir: cand.base.parent_dir,
                file_name: cand.base.file_name,
                logical_bytes,
                own_allocated_bytes: cand.base.own_allocated_bytes,
                modified_time_ms: final_mtime_ms,
                frn: final_frn,
                volume_serial: final_vol_serial,
                hard_link_count: final_link_count,
                is_primary: false,
                selected_for_quarantine: false,
                retention_reason: None,
            };

            let bucket = full_groups
                .entry((logical_bytes, outcome.sha256_hex))
                .or_insert_with(|| (partial_hash, Vec::new()));
            bucket.1.push(entry);

            let pct = progress_percent(45, 95, stage3_bytes_done, stage3_total_bytes);
            on_progress(DuplicateDiscoveryProgress {
                stage: DuplicateDiscoveryStage::FullHashing,
                phase_label: DuplicateDiscoveryStage::FullHashing
                    .phase_label()
                    .to_string(),
                files_done: stage3_done_files,
                files_total: Some(stage3_total_files),
                bytes_done: stage3_bytes_done,
                bytes_total: Some(stage3_total_bytes),
                percent: Some(pct),
                current_item: Some(current_path_display),
            });
        }
    }

    // -------------------------------------------------------------------------
    // Finalization: Apply Retention Policy + Sort + Budget Truncation
    // -------------------------------------------------------------------------
    let mut groups: Vec<DuplicateGroup> = Vec::new();
    for ((logical_bytes, sha256), (partial_hash_xxh3, members)) in full_groups {
        if members.len() < 2 {
            continue;
        }
        let group_id = format!("dup_{}", &sha256[..sha256.len().min(16)]);
        let mut group = DuplicateGroup {
            group_id,
            sha256,
            partial_hash_xxh3,
            logical_bytes,
            total_physical_bytes: 0,
            wasted_physical_bytes: 0,
            selected_reclaimable_bytes: 0,
            retention_policy: config.retention_policy,
            primary_path: String::new(),
            disposition_mode: DuplicateDispositionMode::QuarantineOnly,
            members,
        };
        apply_retention_policy_to_group(&mut group, config.retention_policy, env);
        groups.push(group);
    }

    sort_duplicate_groups(&mut groups);

    let total_groups_found = groups.len();
    let total_wasted_physical_bytes: u64 = groups
        .iter()
        .fold(0u64, |acc, g| acc.saturating_add(g.wasted_physical_bytes));

    let truncated_groups_count = total_groups_found.saturating_sub(effective_max_groups);
    if groups.len() > effective_max_groups {
        groups.truncate(effective_max_groups);
    }

    let returned_wasted_physical_bytes: u64 = groups
        .iter()
        .fold(0u64, |acc, g| acc.saturating_add(g.wasted_physical_bytes));
    let selected_reclaimable_bytes: u64 = groups.iter().fold(0u64, |acc, g| {
        acc.saturating_add(g.selected_reclaimable_bytes)
    });

    on_progress(DuplicateDiscoveryProgress {
        stage: DuplicateDiscoveryStage::Finalizing,
        phase_label: DuplicateDiscoveryStage::Finalizing
            .phase_label()
            .to_string(),
        files_done: stage3_done_files,
        files_total: Some(stage3_total_files),
        bytes_done: stage3_bytes_done,
        bytes_total: Some(stage3_total_bytes),
        percent: Some(100),
        current_item: None,
    });

    Ok(DuplicateDiscoveryReport {
        volume: tree.volume().to_string(),
        scope_path: scope_display_path,
        effective_min_file_bytes,
        effective_max_groups,
        retention_policy: config.retention_policy,
        disposition_mode: DuplicateDispositionMode::QuarantineOnly,
        hardlink_merge_allowed: DUPLICATE_HARDLINK_MERGE_ALLOWED,
        total_groups_found,
        truncated_groups_count,
        total_wasted_physical_bytes,
        returned_wasted_physical_bytes,
        selected_reclaimable_bytes,
        stats,
        groups,
    })
}

/// Applies `policy` to a single [`DuplicateGroup`], placing the guaranteed retained primary at
/// index `0` (`is_primary = true`, `selected_for_quarantine = false`) and recomputing honest
/// `wasted_physical_bytes` (strictly excluding the retained primary copy).
pub fn apply_retention_policy_to_group(
    group: &mut DuplicateGroup,
    policy: DuplicateRetentionPolicy,
    env: &EnvContext,
) {
    if group.members.is_empty() {
        return;
    }

    let transient_roots = TransientLocationMatcher::from_env(env);

    group
        .members
        .sort_by(|a, b| compare_members_for_policy(a, b, policy, &transient_roots));

    // Hard-coded primary-retention invariant: index 0 is ALWAYS retained as primary and NEVER
    // selected for quarantine regardless of policy.
    let reason = policy.primary_reason().to_string();
    let preselect_duplicates = !matches!(policy, DuplicateRetentionPolicy::Manual);

    for (idx, member) in group.members.iter_mut().enumerate() {
        if idx == 0 {
            member.is_primary = true;
            member.selected_for_quarantine = false;
            member.retention_reason = Some(reason.clone());
        } else {
            member.is_primary = false;
            member.selected_for_quarantine = preselect_duplicates;
            member.retention_reason = None;
        }
    }

    // Defensive safeguard: guarantee at least 1 unselected primary even under future edits.
    if group.unselected_count() == 0 {
        if let Some(first) = group.members.first_mut() {
            first.is_primary = true;
            first.selected_for_quarantine = false;
            first.retention_reason = Some(reason);
        }
    }

    group.retention_policy = policy;
    group.disposition_mode = DuplicateDispositionMode::QuarantineOnly;
    group.primary_path = group.members[0].path.clone();

    group.total_physical_bytes = group
        .members
        .iter()
        .fold(0u64, |acc, m| acc.saturating_add(m.own_allocated_bytes));
    // Honest wasted bytes: sum(non-primary own_allocated_bytes), NEVER counting the retained primary.
    group.wasted_physical_bytes = group
        .members
        .iter()
        .filter(|m| !m.is_primary)
        .fold(0u64, |acc, m| acc.saturating_add(m.own_allocated_bytes));
    group.selected_reclaimable_bytes = group
        .members
        .iter()
        .filter(|m| m.selected_for_quarantine)
        .fold(0u64, |acc, m| acc.saturating_add(m.own_allocated_bytes));
}

/// Re-applies `policy` across all groups in an existing [`DuplicateDiscoveryReport`] without
/// re-hashing files on disk, refreshing group ordering and summary totals.
pub fn apply_retention_policy_to_report(
    report: &mut DuplicateDiscoveryReport,
    policy: DuplicateRetentionPolicy,
    env: &EnvContext,
) {
    for group in &mut report.groups {
        apply_retention_policy_to_group(group, policy, env);
    }
    sort_duplicate_groups(&mut report.groups);
    report.retention_policy = policy;
    report.disposition_mode = DuplicateDispositionMode::QuarantineOnly;
    report.hardlink_merge_allowed = DUPLICATE_HARDLINK_MERGE_ALLOWED;
    report.returned_wasted_physical_bytes = report
        .groups
        .iter()
        .fold(0u64, |acc, g| acc.saturating_add(g.wasted_physical_bytes));
    report.selected_reclaimable_bytes = report.groups.iter().fold(0u64, |acc, g| {
        acc.saturating_add(g.selected_reclaimable_bytes)
    });
    if report.truncated_groups_count == 0 {
        report.total_wasted_physical_bytes = report.returned_wasted_physical_bytes;
    }
}

/// Backend hard-gate validator enforcing the Spec 10 §5.2 Primary-Never-Lost iron law.
///
/// Validates any caller-supplied `selected_paths` against discovered `groups` and `blacklist`:
/// - Rejects empty selections (`EmptySelection`).
/// - Rejects any path outside discovered groups (`UnknownDuplicatePath`).
/// - Rejects any path blocked by [`ProtectedBlacklist`] (`ProtectedPathBlocked`).
/// - **Hard-rejects with [`DuplicateRetentionError::NoPrimaryRetained`]
///   (`duplicate_group_no_primary_retained`) whenever any group would have `< 1` unselected copy
///   remaining**.
pub fn validate_duplicate_selection(
    groups: &[DuplicateGroup],
    selected_paths: &[String],
    blacklist: &ProtectedBlacklist,
) -> Result<Vec<ValidatedDuplicateGroupSelection>, DuplicateRetentionError> {
    if selected_paths.is_empty() {
        return Err(DuplicateRetentionError::EmptySelection);
    }

    // Map normalized path -> (group_index, member_index)
    let mut path_index: HashMap<String, (usize, usize)> = HashMap::new();
    for (g_idx, group) in groups.iter().enumerate() {
        for (m_idx, member) in group.members.iter().enumerate() {
            path_index.insert(member.normalized_path.clone(), (g_idx, m_idx));
        }
    }

    let mut per_group_selected: HashMap<usize, HashSet<usize>> = HashMap::new();
    for raw_path in selected_paths {
        let trimmed = raw_path.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(kind) = blacklist.check_delete_forbidden(trimmed) {
            return Err(DuplicateRetentionError::ProtectedPathBlocked {
                path: trimmed.to_string(),
                kind,
            });
        }
        let norm = normalize_path_for_hash(trimmed);
        let Some(&(g_idx, m_idx)) = path_index.get(&norm) else {
            return Err(DuplicateRetentionError::UnknownDuplicatePath {
                path: trimmed.to_string(),
            });
        };
        per_group_selected.entry(g_idx).or_default().insert(m_idx);
    }

    if per_group_selected.is_empty() {
        return Err(DuplicateRetentionError::EmptySelection);
    }

    let mut group_indices: Vec<usize> = per_group_selected.keys().copied().collect();
    group_indices.sort_unstable();

    let mut validated = Vec::with_capacity(group_indices.len());
    for g_idx in group_indices {
        let group = &groups[g_idx];
        let selected_set = &per_group_selected[&g_idx];

        let remaining_unselected: Vec<&DuplicateFileEntry> = group
            .members
            .iter()
            .enumerate()
            .filter(|(m_idx, _)| !selected_set.contains(m_idx))
            .map(|(_, member)| member)
            .collect();

        if remaining_unselected.is_empty() {
            return Err(DuplicateRetentionError::NoPrimaryRetained {
                group_id: group.group_id.clone(),
                sha256: group.sha256.clone(),
                member_count: group.members.len(),
            });
        }

        // Prefer the group's designated primary if it remains unselected; otherwise promote the
        // highest-ranked surviving unselected member to retained primary.
        let retained_primary = remaining_unselected
            .iter()
            .copied()
            .find(|m| m.is_primary)
            .unwrap_or(remaining_unselected[0])
            .clone();

        let mut quarantine_targets: Vec<DuplicateFileEntry> = group
            .members
            .iter()
            .enumerate()
            .filter(|(m_idx, _)| selected_set.contains(m_idx))
            .map(|(_, m)| m.clone())
            .collect();
        quarantine_targets.retain(|m| m.normalized_path != retained_primary.normalized_path);

        let total_target_physical_bytes = quarantine_targets
            .iter()
            .fold(0u64, |acc, m| acc.saturating_add(m.own_allocated_bytes));

        validated.push(ValidatedDuplicateGroupSelection {
            group_id: group.group_id.clone(),
            sha256: group.sha256.clone(),
            logical_bytes: group.logical_bytes,
            retained_primary,
            quarantine_targets,
            total_target_physical_bytes,
            disposition_mode: DuplicateDispositionMode::QuarantineOnly,
        });
    }

    Ok(validated)
}

/// Live pre-quarantine liveness & anti-race check for a duplicate group's retained primary and a
/// candidate duplicate target (Spec 10 §5.2, consumed by `E6.3b` before moving each duplicate).
pub fn verify_primary_and_target_before_quarantine(
    primary_path: &Path,
    target_path: &Path,
    expected_logical_bytes: u64,
    expected_primary_mtime_ms: Option<i64>,
    expected_sha256: &str,
    cancel: Option<&CancelToken>,
) -> DuplicatePreQuarantineCheck {
    let reader = OsDuplicateFileReader;
    verify_primary_and_target_with_reader(
        &reader,
        primary_path,
        target_path,
        expected_logical_bytes,
        expected_primary_mtime_ms,
        expected_sha256,
        cancel,
    )
}

/// Injectable variant of [`verify_primary_and_target_before_quarantine`] for deterministic testing.
pub fn verify_primary_and_target_with_reader<R: DuplicateFileReader + ?Sized>(
    reader: &R,
    primary_path: &Path,
    target_path: &Path,
    expected_logical_bytes: u64,
    expected_primary_mtime_ms: Option<i64>,
    expected_sha256: &str,
    cancel: Option<&CancelToken>,
) -> DuplicatePreQuarantineCheck {
    if normalize_path_for_hash(&primary_path.to_string_lossy())
        == normalize_path_for_hash(&target_path.to_string_lossy())
    {
        return DuplicatePreQuarantineCheck::PrimaryChanged {
            reason: "primary and target resolve to the same path".to_string(),
        };
    }

    let mut noop = |_n: u64| {};
    let primary_res = match reader.read_full_sha256(
        primary_path,
        Some(expected_logical_bytes),
        None,
        cancel,
        &mut noop,
    ) {
        Ok(out) => out,
        Err(DuplicateFileReadError::Cancelled) => return DuplicatePreQuarantineCheck::Cancelled,
        Err(DuplicateFileReadError::CloudOrReparse) => {
            return DuplicatePreQuarantineCheck::PrimaryChanged {
                reason: "retained primary became a cloud placeholder or reparse point".to_string(),
            };
        }
        Err(DuplicateFileReadError::Mutated) => {
            return DuplicatePreQuarantineCheck::PrimaryChanged {
                reason: "retained primary size or modification time changed".to_string(),
            };
        }
        Err(DuplicateFileReadError::Inaccessible(msg)) => {
            return DuplicatePreQuarantineCheck::PrimaryChanged {
                reason: format!("retained primary is missing or inaccessible: {msg}"),
            };
        }
    };

    if let Some(expected_mtime) = expected_primary_mtime_ms.filter(|&ms| ms > 0) {
        if primary_res.live_mtime_ms > 0 && primary_res.live_mtime_ms != expected_mtime {
            return DuplicatePreQuarantineCheck::PrimaryChanged {
                reason: format!(
                    "retained primary mtime changed ({} -> {})",
                    expected_mtime, primary_res.live_mtime_ms
                ),
            };
        }
    }

    if !primary_res.sha256_hex.eq_ignore_ascii_case(expected_sha256) {
        return DuplicatePreQuarantineCheck::PrimaryChanged {
            reason: "retained primary SHA-256 no longer matches preflight fingerprint".to_string(),
        };
    }

    let target_res = match reader.read_full_sha256(
        target_path,
        Some(expected_logical_bytes),
        None,
        cancel,
        &mut noop,
    ) {
        Ok(out) => out,
        Err(DuplicateFileReadError::Cancelled) => return DuplicatePreQuarantineCheck::Cancelled,
        Err(DuplicateFileReadError::CloudOrReparse) => {
            return DuplicatePreQuarantineCheck::TargetChanged {
                reason: "target copy became a cloud placeholder or reparse point".to_string(),
            };
        }
        Err(DuplicateFileReadError::Mutated) => {
            return DuplicatePreQuarantineCheck::TargetChanged {
                reason: "target copy size or modification time changed".to_string(),
            };
        }
        Err(DuplicateFileReadError::Inaccessible(msg)) => {
            return DuplicatePreQuarantineCheck::TargetChanged {
                reason: format!("target copy is missing or inaccessible: {msg}"),
            };
        }
    };

    if let (Some(p_id), Some(t_id)) = (
        primary_res.live_identity.and_then(LiveFileIdentity::key),
        target_res.live_identity.and_then(LiveFileIdentity::key),
    ) {
        if p_id == t_id {
            return DuplicatePreQuarantineCheck::PrimaryChanged {
                reason: "target copy shares the same live NTFS file identity (hard link) as retained primary".to_string(),
            };
        }
    }

    if !target_res.sha256_hex.eq_ignore_ascii_case(expected_sha256) {
        return DuplicatePreQuarantineCheck::TargetChanged {
            reason: "target copy SHA-256 no longer matches preflight fingerprint".to_string(),
        };
    }

    DuplicatePreQuarantineCheck::Verified {
        primary_sha256: primary_res.sha256_hex,
        target_sha256: target_res.sha256_hex,
    }
}

// =============================================================================
// Internal pipeline structures, exclusion matcher & retention comparator
// =============================================================================

#[derive(Debug, Clone)]
struct Stage1Candidate {
    node_id: u32,
    path: String,
    normalized_path: String,
    parent_dir: String,
    file_name: String,
    own_allocated_bytes: u64,
    modified_time_ms: i64,
    frn: Option<u64>,
    volume_serial: Option<u32>,
    hard_link_count: u16,
}

#[derive(Debug, Clone)]
struct Stage2Candidate {
    base: Stage1Candidate,
    stage2_mtime_raw: u64,
}

/// Reusable path exclusion filter for both metadata-only (`size_only`) and full-hash duplicate
/// discovery. By default (`include_system_and_app_dirs == false`), excludes Windows system
/// subtrees, `Program Files*`, `ProgramData`, `AppData\Local\Programs`, `WindowsApps`, anti-cheat
/// roots, developer/package stores, and user-ignored paths.
pub struct DuplicateExclusionFilter<'a> {
    blacklist: &'a ProtectedBlacklist,
    app_install_roots: Vec<String>,
    ignored_paths: Vec<String>,
    include_system_and_app_dirs: bool,
}

impl<'a> DuplicateExclusionFilter<'a> {
    pub fn new(
        env: &EnvContext,
        blacklist: &'a ProtectedBlacklist,
        ignored_paths: &[String],
        include_system_and_app_dirs: bool,
    ) -> Self {
        let mut app_install_roots = Vec::new();
        for key in [
            "PROGRAMFILES",
            "PROGRAMFILES(X86)",
            "PROGRAMW6432",
            "PROGRAMDATA",
        ] {
            if let Some(val) = env.get(key) {
                let norm = normalize_path_for_hash(val);
                if !norm.is_empty() && !app_install_roots.contains(&norm) {
                    app_install_roots.push(norm);
                }
            }
        }
        if let Some(local) = env.get("LOCALAPPDATA") {
            let norm = format!(r"{}\programs", normalize_path_for_hash(local));
            if !norm.is_empty() && !app_install_roots.contains(&norm) {
                app_install_roots.push(norm);
            }
        }
        let mut norm_ignored = Vec::new();
        for raw in ignored_paths {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let norm = normalize_path_for_hash(trimmed);
            if !norm.is_empty() && !norm_ignored.contains(&norm) {
                norm_ignored.push(norm);
            }
        }
        Self {
            blacklist,
            app_install_roots,
            ignored_paths: norm_ignored,
            include_system_and_app_dirs,
        }
    }

    pub fn is_scope_root_excluded(&self, scope_path: &str) -> bool {
        let norm = normalize_path_for_hash(scope_path);
        if norm.is_empty() {
            return true;
        }
        if is_drive_root_only(&norm) {
            return false;
        }
        // Check the scope path itself AND every ancestor segment against directory exclusions.
        let mut segments = norm.split('\\');
        let Some(first) = segments.next() else {
            return true;
        };
        let mut cursor = first.to_string();
        for seg in segments {
            cursor.push('\\');
            cursor.push_str(seg);
            if self.is_dir_excluded(&cursor, seg) {
                return true;
            }
        }
        false
    }

    pub fn is_dir_excluded(&self, dir_path: &str, dir_name: &str) -> bool {
        let norm = normalize_path_for_hash(dir_path);
        if self.is_user_ignored(&norm) {
            return true;
        }
        let lower_name = dir_name.to_ascii_lowercase();
        if lower_name == ".diskpulsequarantine" || is_diskpulse_quarantine_path(&norm) {
            return true;
        }

        // Security invariant: `--include-system` may opt into scanning installed application roots
        // and dev/package stores, but MUST NEVER bypass hardcoded OS/cloud/WSL/anti-cheat guards.
        if self.blacklist.is_protected_subtree_pruned(dir_path) {
            return true;
        }

        // Prune other users' protected subtrees (`Packages`, `OneDrive`, `WSL`, built-in
        // `Default`/`All Users` profiles) while keeping normal structural containers
        // (`C:\Users`, `%USERPROFILE%`, `Downloads`, `Documents`, `AppData`, etc.) traversable.
        if let Some(kind) = self.blacklist.check_delete_forbidden(dir_path) {
            let is_traversable_container = self
                .blacklist
                .classify_structural_container(dir_path)
                .is_some();
            if !is_traversable_container && kind != ProtectedPathKind::StructuralRoot {
                return true;
            }
            if !is_traversable_container
                && kind == ProtectedPathKind::StructuralRoot
                && is_builtin_profile_template(&norm)
            {
                return true;
            }
        }

        if is_anti_cheat_residue_path(dir_path).is_some() {
            return true;
        }

        if self.include_system_and_app_dirs {
            return false;
        }

        if EXCLUDED_DEV_AND_STORE_SEGMENTS.contains(&lower_name.as_str()) {
            return true;
        }

        if self.is_under_app_install_root(&norm) {
            return true;
        }
        if EXCLUDED_PACKAGE_STORE_SUFFIXES
            .iter()
            .any(|suffix| norm.ends_with(suffix))
        {
            return true;
        }
        false
    }

    pub fn is_file_excluded(&self, file_path: &str) -> bool {
        let norm = normalize_path_for_hash(file_path);
        if self.is_user_ignored(&norm) || is_diskpulse_quarantine_path(&norm) {
            return true;
        }
        if self.blacklist.check_delete_forbidden(file_path).is_some() {
            return true;
        }
        if is_anti_cheat_residue_path(file_path).is_some() {
            return true;
        }
        if self.include_system_and_app_dirs {
            return false;
        }
        if self.is_under_app_install_root(&norm) {
            return true;
        }
        false
    }

    fn is_under_app_install_root(&self, norm: &str) -> bool {
        if self
            .app_install_roots
            .iter()
            .any(|root| is_exact_or_under(norm, root))
        {
            return true;
        }
        let bytes = norm.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
        {
            let rest = &norm[3..];
            if is_exact_or_under(rest, "program files")
                || is_exact_or_under(rest, "program files (x86)")
                || is_exact_or_under(rest, "programdata")
            {
                return true;
            }
        }
        norm.contains(r"\appdata\local\programs\") || norm.ends_with(r"\appdata\local\programs")
    }

    fn is_user_ignored(&self, norm: &str) -> bool {
        self.ignored_paths
            .iter()
            .any(|ignored| is_exact_or_under(norm, ignored))
    }
}

/// Detects active database storage roots and WAL/segment directories (PostgreSQL, MySQL/InnoDB,
/// MongoDB WiredTiger, LMDB) so duplicate discovery never treats fixed-size database shards as
/// redundant copies or hashes live database files.
pub fn is_database_storage_dir(tree: &DirectoryTree, dir_id: NodeId, dir_name: &str) -> bool {
    let lower = dir_name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "pg_wal"
            | "pg_xlog"
            | "pg_tblspc"
            | "pg_multixact"
            | "pg_subtrans"
            | "pg_commit_ts"
            | "pg_clog"
            | "#innodb_temp"
            | "#innodb_redo"
    ) {
        return true;
    }

    let mut has_data_mdb = false;
    let mut has_lock_mdb = false;
    let mut has_pg_base = false;
    let mut has_pg_global = false;
    for cid in tree.children(dir_id) {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let cname = child.name.to_ascii_lowercase();
        if !child.is_dir {
            if matches!(
                cname.as_str(),
                "pg_version"
                    | "ibdata1"
                    | "ib_logfile0"
                    | "ibtmp1"
                    | "wiredtiger"
                    | "mongod.lock"
                    | "postmaster.pid"
            ) {
                return true;
            }
            if cname == "data.mdb" {
                has_data_mdb = true;
            } else if cname == "lock.mdb" {
                has_lock_mdb = true;
            }
        } else if cname == "base" {
            has_pg_base = true;
        } else if cname == "global" {
            has_pg_global = true;
        } else if cname == "pg_wal" || cname == "pg_xlog" {
            return true;
        }
    }
    (has_data_mdb && has_lock_mdb) || (has_pg_base && has_pg_global)
}

/// Detects virtual disk images and database engine block/log files that are frequently fixed-size
/// pre-allocated containers and should not be grouped as user duplicates by default.
pub fn is_virtual_disk_or_db_file(file_name: &str) -> bool {
    let Some((_, ext)) = file_name.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "vdi"
            | "vmdk"
            | "vhdx"
            | "vhd"
            | "qcow2"
            | "mdf"
            | "ldf"
            | "ndf"
            | "ibd"
            | "frm"
            | "wal"
            | "shm"
    )
}

/// Returns `true` when `file_name` looks like a fixed-size database or storage-engine shard file:
/// - No extension at all (e.g. PostgreSQL relation `28074`, WAL `000000010000000000000001`,
///   Ollama/content-addressed shard, or numeric/hex segment);
/// - Numeric relation overflow segment `<digits>.<digits>` (e.g. PostgreSQL `28074.1`, `28074.2`)
///   or `<digits>_fsm` / `<digits>_vm`.
pub fn is_fixed_size_shard_filename(file_name: &str) -> bool {
    let trimmed = file_name.trim();
    if trimmed.is_empty() {
        return false;
    }
    match trimmed.rsplit_once('.') {
        None => true,
        Some((stem, ext)) => {
            !stem.is_empty()
                && !ext.is_empty()
                && stem.bytes().all(|b| b.is_ascii_digit())
                && ext.bytes().all(|b| b.is_ascii_digit())
        }
    }
}

struct TransientLocationMatcher {
    downloads_roots: Vec<String>,
    desktop_roots: Vec<String>,
    temp_roots: Vec<String>,
}

impl TransientLocationMatcher {
    fn from_env(env: &EnvContext) -> Self {
        let mut downloads_roots = Vec::new();
        let mut desktop_roots = Vec::new();
        let mut temp_roots = Vec::new();

        if let Some(profile) = env.get("USERPROFILE") {
            let p = normalize_path_for_hash(profile);
            if !p.is_empty() {
                downloads_roots.push(format!(r"{p}\downloads"));
                desktop_roots.push(format!(r"{p}\desktop"));
                temp_roots.push(format!(r"{p}\appdata\local\temp"));
            }
        }
        for key in ["TEMP", "TMP"] {
            if let Some(v) = env.get(key) {
                let norm = normalize_path_for_hash(v);
                if !norm.is_empty() && !temp_roots.contains(&norm) {
                    temp_roots.push(norm);
                }
            }
        }
        if let Some(local) = env.get("LOCALAPPDATA") {
            let norm = format!(r"{}\temp", normalize_path_for_hash(local));
            if !temp_roots.contains(&norm) {
                temp_roots.push(norm);
            }
        }

        Self {
            downloads_roots,
            desktop_roots,
            temp_roots,
        }
    }

    fn is_downloads_or_temp(&self, norm_path: &str) -> bool {
        if self
            .downloads_roots
            .iter()
            .chain(self.temp_roots.iter())
            .any(|root| is_exact_or_under(norm_path, root))
        {
            return true;
        }
        has_any_user_library_segment(norm_path, "downloads") || has_temp_segment(norm_path)
    }

    fn is_downloads_desktop_or_temp(&self, norm_path: &str) -> bool {
        if self.is_downloads_or_temp(norm_path) {
            return true;
        }
        if self
            .desktop_roots
            .iter()
            .any(|root| is_exact_or_under(norm_path, root))
        {
            return true;
        }
        has_any_user_library_segment(norm_path, "desktop")
    }
}

fn compare_members_for_policy(
    a: &DuplicateFileEntry,
    b: &DuplicateFileEntry,
    policy: DuplicateRetentionPolicy,
    transient: &TransientLocationMatcher,
) -> std::cmp::Ordering {
    let a_oldest = effective_oldest_mtime(a.modified_time_ms);
    let b_oldest = effective_oldest_mtime(b.modified_time_ms);
    let a_newest = effective_newest_mtime(a.modified_time_ms);
    let b_newest = effective_newest_mtime(b.modified_time_ms);

    let a_dl_temp = transient.is_downloads_or_temp(&a.normalized_path);
    let b_dl_temp = transient.is_downloads_or_temp(&b.normalized_path);
    let a_dl_desk_temp = transient.is_downloads_desktop_or_temp(&a.normalized_path);
    let b_dl_desk_temp = transient.is_downloads_desktop_or_temp(&b.normalized_path);

    let a_depth = path_depth(&a.normalized_path);
    let b_depth = path_depth(&b.normalized_path);
    let a_len = a.normalized_path.len();
    let b_len = b.normalized_path.len();

    match policy {
        DuplicateRetentionPolicy::KeepOldest | DuplicateRetentionPolicy::Manual => a_oldest
            .cmp(&b_oldest)
            .then_with(|| a_dl_temp.cmp(&b_dl_temp))
            .then_with(|| a_len.cmp(&b_len))
            .then_with(|| a_depth.cmp(&b_depth))
            .then_with(|| a.normalized_path.cmp(&b.normalized_path)),
        DuplicateRetentionPolicy::KeepNewest => Reverse(a_newest)
            .cmp(&Reverse(b_newest))
            .then_with(|| a_dl_temp.cmp(&b_dl_temp))
            .then_with(|| a_len.cmp(&b_len))
            .then_with(|| a_depth.cmp(&b_depth))
            .then_with(|| a.normalized_path.cmp(&b.normalized_path)),
        DuplicateRetentionPolicy::KeepShortestPath => a_depth
            .cmp(&b_depth)
            .then_with(|| a_len.cmp(&b_len))
            .then_with(|| a_dl_temp.cmp(&b_dl_temp))
            .then_with(|| a_oldest.cmp(&b_oldest))
            .then_with(|| a.normalized_path.cmp(&b.normalized_path)),
        DuplicateRetentionPolicy::KeepOutsideDownloads => a_dl_desk_temp
            .cmp(&b_dl_desk_temp)
            .then_with(|| a_depth.cmp(&b_depth))
            .then_with(|| a_len.cmp(&b_len))
            .then_with(|| a_oldest.cmp(&b_oldest))
            .then_with(|| a.normalized_path.cmp(&b.normalized_path)),
    }
}

fn sort_duplicate_groups(groups: &mut [DuplicateGroup]) {
    groups.sort_unstable_by(|a, b| {
        b.wasted_physical_bytes
            .cmp(&a.wasted_physical_bytes)
            .then_with(|| b.logical_bytes.cmp(&a.logical_bytes))
            .then_with(|| b.members.len().cmp(&a.members.len()))
            .then_with(|| a.sha256.cmp(&b.sha256))
    });
}

fn empty_report(
    volume: String,
    scope_path: String,
    effective_min_file_bytes: u64,
    effective_max_groups: usize,
    retention_policy: DuplicateRetentionPolicy,
    stats: DuplicateDiscoveryStats,
) -> DuplicateDiscoveryReport {
    DuplicateDiscoveryReport {
        volume,
        scope_path,
        effective_min_file_bytes,
        effective_max_groups,
        retention_policy,
        disposition_mode: DuplicateDispositionMode::QuarantineOnly,
        hardlink_merge_allowed: DUPLICATE_HARDLINK_MERGE_ALLOWED,
        total_groups_found: 0,
        truncated_groups_count: 0,
        total_wasted_physical_bytes: 0,
        returned_wasted_physical_bytes: 0,
        selected_reclaimable_bytes: 0,
        stats,
        groups: Vec::new(),
    }
}

fn resolve_scope_root(
    tree: &DirectoryTree,
    scope_path: Option<&str>,
) -> Result<(NodeId, String), DuplicateDiscoveryError> {
    if tree.is_empty() {
        return Ok((
            NodeId::ROOT,
            scope_path
                .map(|s| normalize_display_path(s.trim()))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| tree.volume().to_string()),
        ));
    }

    let Some(raw) = scope_path.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((NodeId::ROOT, tree.full_path(NodeId::ROOT)));
    };

    let Some(node_id) = tree.find_by_path(raw) else {
        return Err(DuplicateDiscoveryError::ScopeNotFound {
            scope_path: raw.to_string(),
        });
    };

    Ok((node_id, tree.full_path(node_id)))
}

#[inline]
fn is_skippable_dir_node(node: &TreeNode) -> bool {
    node.is_meta
        || node.is_name_surrogate_reparse()
        || node.is_reparse_point
        || (node.file_attributes & FILE_ATTR_REPARSE_POINT) != 0
}

#[inline]
fn is_skippable_file_node(node: &TreeNode) -> bool {
    node.is_meta
        || node.is_cloud_placeholder
        || node.is_name_surrogate_reparse()
        || node.is_reparse_point
        || (node.file_attributes & FORBIDDEN_LIVE_FILE_ATTRS) != 0
}

#[inline]
fn effective_oldest_mtime(mtime_ms: i64) -> i64 {
    if mtime_ms > 0 {
        mtime_ms
    } else {
        i64::MAX
    }
}

#[inline]
fn effective_newest_mtime(mtime_ms: i64) -> i64 {
    if mtime_ms > 0 {
        mtime_ms
    } else {
        i64::MIN
    }
}

#[inline]
fn path_depth(norm_path: &str) -> usize {
    norm_path.bytes().filter(|&b| b == b'\\').count()
}

fn has_any_user_library_segment(norm_path: &str, library_name: &str) -> bool {
    let bytes = norm_path.as_bytes();
    if bytes.len() < 10
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || &bytes[2..9] != b"\\users\\"
    {
        return false;
    }
    let after_users = &norm_path[9..];
    let Some((_, rest)) = after_users.split_once('\\') else {
        return false;
    };
    is_exact_or_under(rest, library_name)
}

fn has_temp_segment(norm_path: &str) -> bool {
    // Check directory segments (exclude the final file name).
    let Some((dir_part, _)) = norm_path.rsplit_once('\\') else {
        return false;
    };
    dir_part
        .split('\\')
        .any(|seg| matches!(seg, "temp" | "tmp"))
}

fn is_builtin_profile_template(norm: &str) -> bool {
    let bytes = norm.as_bytes();
    if bytes.len() < 10
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || &bytes[2..9] != b"\\users\\"
    {
        return false;
    }
    let after_users = &norm[9..];
    let user_seg = after_users.split('\\').next().unwrap_or("");
    matches!(user_seg, "default" | "default user" | "all users")
}

#[inline]
fn is_drive_root_only(norm: &str) -> bool {
    let b = norm.as_bytes();
    b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

#[inline]
fn join_child_path(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        return name.to_string();
    }
    if parent.ends_with('\\') {
        let mut out = String::with_capacity(parent.len() + name.len());
        out.push_str(parent);
        out.push_str(name);
        out
    } else {
        let mut out = String::with_capacity(parent.len() + 1 + name.len());
        out.push_str(parent);
        out.push('\\');
        out.push_str(name);
        out
    }
}

#[inline]
fn progress_percent(base: u8, span: u8, done: u64, total: u64) -> u8 {
    if total == 0 {
        return base.saturating_add(span);
    }
    let ratio = done.min(total).saturating_mul(u64::from(span)) / total;
    base.saturating_add(u8::try_from(ratio).unwrap_or(span))
}

fn format_sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Computes `xxh3_64(head_64k || mid_64k || tail_64k)` (or full slice for `<= 192 KiB`) directly
/// over an in-memory byte slice — exposed internally and for test cross-checking.
pub fn compute_partial_hash_from_slice(data: &[u8]) -> u64 {
    let len = data.len() as u64;
    if len <= DUPLICATE_PARTIAL_HASH_FULL_READ_THRESHOLD_BYTES {
        return xxh3_64(data);
    }
    let chunk = DUPLICATE_PARTIAL_HASH_CHUNK_BYTES;
    let mid_start = (data.len() - chunk) / 2;
    let tail_start = data.len() - chunk;
    let mut hasher = Xxh3::new();
    hasher.update(&data[..chunk]);
    hasher.update(&data[mid_start..mid_start + chunk]);
    hasher.update(&data[tail_start..]);
    hasher.digest()
}

/// Computes lowercase hex `SHA-256` directly over an in-memory byte slice.
pub fn compute_sha256_hex_from_slice(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    format_sha256_hex(&digest)
}

// =============================================================================
// Platform-specific safe OS file I/O (zero cloud recall, anti-reparse, shared)
// =============================================================================

#[cfg(windows)]
mod os_io {
    use std::ffi::OsStr;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    use core_mft::filetime_to_unix_ms;
    use core_protocol::CancelToken;
    use sha2::{Digest, Sha256};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, GetFileAttributesW, GetFileInformationByHandle, ReadFile, SetFilePointerEx,
        BY_HANDLE_FILE_INFORMATION, FILE_BEGIN, FILE_FLAGS_AND_ATTRIBUTES,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_SEQUENTIAL_SCAN, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, INVALID_FILE_ATTRIBUTES, OPEN_EXISTING,
    };
    use xxhash_rust::xxh3::Xxh3;

    use super::{
        format_sha256_hex, DuplicateFileReadError, FullHashOutcome, LiveFileIdentity,
        PartialHashOutcome, DUPLICATE_FULL_HASH_BUFFER_BYTES, DUPLICATE_PARTIAL_HASH_CHUNK_BYTES,
        DUPLICATE_PARTIAL_HASH_FULL_READ_THRESHOLD_BYTES, FORBIDDEN_LIVE_FILE_ATTRS,
    };

    #[derive(Debug, Clone, Copy)]
    struct HandleSnapshot {
        attributes: u32,
        size: u64,
        mtime_raw: u64,
        mtime_ms: i64,
        identity: LiveFileIdentity,
    }

    struct SafeWinReadHandle {
        handle: HANDLE,
    }

    impl SafeWinReadHandle {
        fn open(
            path: &Path,
            sequential: bool,
        ) -> Result<(Self, HandleSnapshot), DuplicateFileReadError> {
            let wide = path_to_wide_extended(path);

            // Pre-open attribute inspection: NEVER opens a data handle or triggers OneDrive recall.
            // SAFETY: `wide` is a valid NUL-terminated UTF-16 string.
            let pre_attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
            if pre_attrs == INVALID_FILE_ATTRIBUTES {
                let err = io::Error::last_os_error();
                return Err(DuplicateFileReadError::Inaccessible(err.to_string()));
            }
            if (pre_attrs & FORBIDDEN_LIVE_FILE_ATTRS) != 0 {
                return Err(DuplicateFileReadError::CloudOrReparse);
            }

            let mut flags = FILE_FLAG_OPEN_REPARSE_POINT.0;
            if sequential {
                flags |= FILE_FLAG_SEQUENTIAL_SCAN.0;
            }

            // Open with full sharing so active/indexed files are not disrupted, and
            // `FILE_FLAG_OPEN_REPARSE_POINT` so a TOCTOU-swapped symlink/cloud point is never followed.
            // SAFETY: `wide` is NUL-terminated UTF-16; returned handle is owned and closed in Drop.
            let handle = unsafe {
                CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    GENERIC_READ.0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAGS_AND_ATTRIBUTES(flags),
                    None,
                )
            }
            .map_err(|e| DuplicateFileReadError::Inaccessible(e.to_string()))?;

            if handle == INVALID_HANDLE_VALUE {
                let err = io::Error::last_os_error();
                return Err(DuplicateFileReadError::Inaccessible(err.to_string()));
            }

            let wrapper = Self { handle };

            // Post-open handle attribute & identity verification BEFORE reading a single byte.
            let snap = wrapper.query_snapshot()?;
            if (snap.attributes & FORBIDDEN_LIVE_FILE_ATTRS) != 0 {
                return Err(DuplicateFileReadError::CloudOrReparse);
            }

            Ok((wrapper, snap))
        }

        fn query_snapshot(&self) -> Result<HandleSnapshot, DuplicateFileReadError> {
            let mut info = BY_HANDLE_FILE_INFORMATION::default();
            // SAFETY: `self.handle` is a valid open handle and `info` is a stack struct.
            unsafe { GetFileInformationByHandle(self.handle, &mut info) }
                .map_err(|e| DuplicateFileReadError::Inaccessible(e.to_string()))?;

            let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
            let file_index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
            let mtime_raw = (u64::from(info.ftLastWriteTime.dwHighDateTime) << 32)
                | u64::from(info.ftLastWriteTime.dwLowDateTime);

            Ok(HandleSnapshot {
                attributes: info.dwFileAttributes,
                size,
                mtime_raw,
                mtime_ms: filetime_to_unix_ms(mtime_raw),
                identity: LiveFileIdentity {
                    volume_serial: info.dwVolumeSerialNumber,
                    file_index,
                    link_count: info.nNumberOfLinks,
                },
            })
        }

        fn seek_to(&self, offset: u64) -> Result<(), DuplicateFileReadError> {
            let pos = i64::try_from(offset).map_err(|_| {
                DuplicateFileReadError::Inaccessible("seek offset overflow".to_string())
            })?;
            // SAFETY: `self.handle` is a valid open file handle.
            unsafe { SetFilePointerEx(self.handle, pos, None, FILE_BEGIN) }
                .map_err(|e| DuplicateFileReadError::Inaccessible(e.to_string()))?;
            Ok(())
        }

        fn read_once(&self, buf: &mut [u8]) -> Result<usize, DuplicateFileReadError> {
            let mut read_bytes = 0u32;
            // SAFETY: `self.handle` is valid and `buf` is a valid mutable byte slice.
            unsafe { ReadFile(self.handle, Some(buf), Some(&mut read_bytes), None) }
                .map_err(|e| DuplicateFileReadError::Inaccessible(e.to_string()))?;
            Ok(read_bytes as usize)
        }

        fn read_exact_mut(&self, mut buf: &mut [u8]) -> Result<(), DuplicateFileReadError> {
            while !buf.is_empty() {
                let n = self.read_once(buf)?;
                if n == 0 {
                    // File shrank before delivering expected bytes.
                    return Err(DuplicateFileReadError::Mutated);
                }
                buf = &mut buf[n..];
            }
            Ok(())
        }
    }

    impl Drop for SafeWinReadHandle {
        fn drop(&mut self) {
            if !self.handle.is_invalid() {
                // SAFETY: `self.handle` is exclusively owned by `SafeWinReadHandle`.
                let _ = unsafe { CloseHandle(self.handle) };
            }
        }
    }

    pub fn read_partial_hash(
        path: &Path,
        expected_logical_bytes: u64,
        cancel: Option<&CancelToken>,
    ) -> Result<PartialHashOutcome, DuplicateFileReadError> {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(DuplicateFileReadError::Cancelled);
        }

        let (handle, before) = SafeWinReadHandle::open(path, false)?;
        if before.size != expected_logical_bytes {
            return Err(DuplicateFileReadError::Mutated);
        }

        let mut hasher = Xxh3::new();
        let bytes_read: u64 = if before.size <= DUPLICATE_PARTIAL_HASH_FULL_READ_THRESHOLD_BYTES {
            let mut buf = vec![0u8; before.size as usize];
            handle.read_exact_mut(&mut buf)?;
            hasher.update(&buf);
            before.size
        } else {
            let mut chunk = vec![0u8; DUPLICATE_PARTIAL_HASH_CHUNK_BYTES];
            let chunk_u64 = DUPLICATE_PARTIAL_HASH_CHUNK_BYTES as u64;

            // Head 64 KiB (offset 0)
            handle.read_exact_mut(&mut chunk)?;
            hasher.update(&chunk);

            if cancel.is_some_and(CancelToken::is_cancelled) {
                return Err(DuplicateFileReadError::Cancelled);
            }

            // Middle 64 KiB
            let mid_offset = (before.size - chunk_u64) / 2;
            handle.seek_to(mid_offset)?;
            handle.read_exact_mut(&mut chunk)?;
            hasher.update(&chunk);

            if cancel.is_some_and(CancelToken::is_cancelled) {
                return Err(DuplicateFileReadError::Cancelled);
            }

            // Tail 64 KiB
            let tail_offset = before.size - chunk_u64;
            handle.seek_to(tail_offset)?;
            handle.read_exact_mut(&mut chunk)?;
            hasher.update(&chunk);

            chunk_u64 * 3
        };

        let after = handle.query_snapshot()?;
        if after.size != before.size || after.mtime_raw != before.mtime_raw {
            return Err(DuplicateFileReadError::Mutated);
        }

        Ok(PartialHashOutcome {
            partial_hash_xxh3: hasher.digest(),
            bytes_read,
            live_identity: Some(before.identity),
            live_mtime_ms: before.mtime_ms,
            live_mtime_raw: before.mtime_raw,
        })
    }

    pub fn read_full_sha256(
        path: &Path,
        expected_logical_bytes: Option<u64>,
        expected_mtime_raw: Option<u64>,
        cancel: Option<&CancelToken>,
        on_chunk_bytes: &mut dyn FnMut(u64),
    ) -> Result<FullHashOutcome, DuplicateFileReadError> {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(DuplicateFileReadError::Cancelled);
        }

        let (handle, before) = SafeWinReadHandle::open(path, true)?;
        if let Some(exp_size) = expected_logical_bytes {
            if before.size != exp_size {
                return Err(DuplicateFileReadError::Mutated);
            }
        }
        if let Some(exp_mtime) = expected_mtime_raw.filter(|&m| m > 0) {
            if before.mtime_raw != exp_mtime {
                return Err(DuplicateFileReadError::Mutated);
            }
        }

        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; DUPLICATE_FULL_HASH_BUFFER_BYTES];
        let mut total_read = 0u64;

        loop {
            if cancel.is_some_and(CancelToken::is_cancelled) {
                return Err(DuplicateFileReadError::Cancelled);
            }
            let n = handle.read_once(&mut buf)?;
            if n == 0 {
                break;
            }
            total_read = total_read.saturating_add(n as u64);
            if total_read > before.size {
                return Err(DuplicateFileReadError::Mutated);
            }
            hasher.update(&buf[..n]);
            on_chunk_bytes(n as u64);
        }

        if total_read != before.size {
            return Err(DuplicateFileReadError::Mutated);
        }

        let after = handle.query_snapshot()?;
        if after.size != before.size || after.mtime_raw != before.mtime_raw {
            return Err(DuplicateFileReadError::Mutated);
        }

        let digest = hasher.finalize();
        Ok(FullHashOutcome {
            sha256_hex: format_sha256_hex(&digest),
            size_bytes: before.size,
            bytes_read: total_read,
            live_identity: Some(before.identity),
            live_mtime_ms: before.mtime_ms,
            live_mtime_raw: before.mtime_raw,
        })
    }

    fn path_to_wide_extended(path: &Path) -> Vec<u16> {
        let raw_units: Vec<u16> = path.as_os_str().encode_wide().collect();
        if raw_units.len() < 240 {
            return raw_units.into_iter().chain(std::iter::once(0)).collect();
        }
        const SLASH: u16 = b'/' as u16;
        const BACKSLASH: u16 = b'\\' as u16;
        const COLON: u16 = b':' as u16;

        let normalized: Vec<u16> = raw_units
            .iter()
            .map(|&u| if u == SLASH { BACKSLASH } else { u })
            .collect();

        if normalized.starts_with(&[BACKSLASH, BACKSLASH, b'?' as u16, BACKSLASH])
            || normalized.starts_with(&[BACKSLASH, BACKSLASH, b'.' as u16, BACKSLASH])
        {
            return normalized.into_iter().chain(std::iter::once(0)).collect();
        }

        if normalized.len() >= 2 && normalized[0] == BACKSLASH && normalized[1] == BACKSLASH {
            let mut out: Vec<u16> = OsStr::new(r"\\?\UNC\").encode_wide().collect();
            out.extend_from_slice(&normalized[2..]);
            out.push(0);
            return out;
        }

        if normalized.len() >= 3
            && ((b'A' as u16..=b'Z' as u16).contains(&normalized[0])
                || (b'a' as u16..=b'z' as u16).contains(&normalized[0]))
            && normalized[1] == COLON
            && normalized[2] == BACKSLASH
        {
            let mut out: Vec<u16> = OsStr::new(r"\\?\").encode_wide().collect();
            out.extend_from_slice(&normalized);
            out.push(0);
            return out;
        }

        normalized.into_iter().chain(std::iter::once(0)).collect()
    }
}

#[cfg(not(windows))]
mod os_io {
    use std::fs::{self, File};
    use std::io::{Read, Seek, SeekFrom};
    use std::path::Path;

    use core_mft::system_time_to_unix_ms;
    use core_protocol::CancelToken;
    use sha2::{Digest, Sha256};
    use xxhash_rust::xxh3::Xxh3;

    use super::{
        format_sha256_hex, DuplicateFileReadError, FullHashOutcome, PartialHashOutcome,
        DUPLICATE_FULL_HASH_BUFFER_BYTES, DUPLICATE_PARTIAL_HASH_CHUNK_BYTES,
        DUPLICATE_PARTIAL_HASH_FULL_READ_THRESHOLD_BYTES,
    };

    fn meta_mtime_raw(meta: &fs::Metadata) -> (i64, u64) {
        let ms = meta.modified().map(system_time_to_unix_ms).unwrap_or(0);
        (ms, u64::try_from(ms.max(0)).unwrap_or(0))
    }

    pub fn read_partial_hash(
        path: &Path,
        expected_logical_bytes: u64,
        cancel: Option<&CancelToken>,
    ) -> Result<PartialHashOutcome, DuplicateFileReadError> {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(DuplicateFileReadError::Cancelled);
        }
        let pre = fs::symlink_metadata(path)
            .map_err(|e| DuplicateFileReadError::Inaccessible(e.to_string()))?;
        if pre.file_type().is_symlink() || pre.is_dir() {
            return Err(DuplicateFileReadError::CloudOrReparse);
        }
        let mut file =
            File::open(path).map_err(|e| DuplicateFileReadError::Inaccessible(e.to_string()))?;
        let before = file
            .metadata()
            .map_err(|e| DuplicateFileReadError::Inaccessible(e.to_string()))?;
        if before.len() != expected_logical_bytes {
            return Err(DuplicateFileReadError::Mutated);
        }
        let (mtime_ms, mtime_raw) = meta_mtime_raw(&before);

        let mut hasher = Xxh3::new();
        let bytes_read = if before.len() <= DUPLICATE_PARTIAL_HASH_FULL_READ_THRESHOLD_BYTES {
            let mut buf = vec![0u8; before.len() as usize];
            file.read_exact(&mut buf)
                .map_err(|_| DuplicateFileReadError::Mutated)?;
            hasher.update(&buf);
            before.len()
        } else {
            let mut chunk = vec![0u8; DUPLICATE_PARTIAL_HASH_CHUNK_BYTES];
            let chunk_u64 = DUPLICATE_PARTIAL_HASH_CHUNK_BYTES as u64;
            file.read_exact(&mut chunk)
                .map_err(|_| DuplicateFileReadError::Mutated)?;
            hasher.update(&chunk);

            let mid_offset = (before.len() - chunk_u64) / 2;
            file.seek(SeekFrom::Start(mid_offset))
                .map_err(|e| DuplicateFileReadError::Inaccessible(e.to_string()))?;
            file.read_exact(&mut chunk)
                .map_err(|_| DuplicateFileReadError::Mutated)?;
            hasher.update(&chunk);

            let tail_offset = before.len() - chunk_u64;
            file.seek(SeekFrom::Start(tail_offset))
                .map_err(|e| DuplicateFileReadError::Inaccessible(e.to_string()))?;
            file.read_exact(&mut chunk)
                .map_err(|_| DuplicateFileReadError::Mutated)?;
            hasher.update(&chunk);
            chunk_u64 * 3
        };

        let after = file
            .metadata()
            .map_err(|e| DuplicateFileReadError::Inaccessible(e.to_string()))?;
        let (_, after_mtime_raw) = meta_mtime_raw(&after);
        if after.len() != before.len() || after_mtime_raw != mtime_raw {
            return Err(DuplicateFileReadError::Mutated);
        }

        Ok(PartialHashOutcome {
            partial_hash_xxh3: hasher.digest(),
            bytes_read,
            live_identity: None,
            live_mtime_ms: mtime_ms,
            live_mtime_raw: mtime_raw,
        })
    }

    pub fn read_full_sha256(
        path: &Path,
        expected_logical_bytes: Option<u64>,
        expected_mtime_raw: Option<u64>,
        cancel: Option<&CancelToken>,
        on_chunk_bytes: &mut dyn FnMut(u64),
    ) -> Result<FullHashOutcome, DuplicateFileReadError> {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(DuplicateFileReadError::Cancelled);
        }
        let pre = fs::symlink_metadata(path)
            .map_err(|e| DuplicateFileReadError::Inaccessible(e.to_string()))?;
        if pre.file_type().is_symlink() || pre.is_dir() {
            return Err(DuplicateFileReadError::CloudOrReparse);
        }
        let mut file =
            File::open(path).map_err(|e| DuplicateFileReadError::Inaccessible(e.to_string()))?;
        let before = file
            .metadata()
            .map_err(|e| DuplicateFileReadError::Inaccessible(e.to_string()))?;
        if let Some(exp) = expected_logical_bytes {
            if before.len() != exp {
                return Err(DuplicateFileReadError::Mutated);
            }
        }
        let (mtime_ms, mtime_raw) = meta_mtime_raw(&before);
        if let Some(exp_mtime) = expected_mtime_raw.filter(|&m| m > 0) {
            if mtime_raw != exp_mtime {
                return Err(DuplicateFileReadError::Mutated);
            }
        }

        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; DUPLICATE_FULL_HASH_BUFFER_BYTES];
        let mut total_read = 0u64;
        loop {
            if cancel.is_some_and(CancelToken::is_cancelled) {
                return Err(DuplicateFileReadError::Cancelled);
            }
            let n = file
                .read(&mut buf)
                .map_err(|e| DuplicateFileReadError::Inaccessible(e.to_string()))?;
            if n == 0 {
                break;
            }
            total_read = total_read.saturating_add(n as u64);
            if total_read > before.len() {
                return Err(DuplicateFileReadError::Mutated);
            }
            hasher.update(&buf[..n]);
            on_chunk_bytes(n as u64);
        }

        if total_read != before.len() {
            return Err(DuplicateFileReadError::Mutated);
        }

        let after = file
            .metadata()
            .map_err(|e| DuplicateFileReadError::Inaccessible(e.to_string()))?;
        let (_, after_mtime_raw) = meta_mtime_raw(&after);
        if after.len() != before.len() || after_mtime_raw != mtime_raw {
            return Err(DuplicateFileReadError::Mutated);
        }

        Ok(FullHashOutcome {
            sha256_hex: format_sha256_hex(&hasher.finalize()),
            size_bytes: before.len(),
            bytes_read: total_read,
            live_identity: None,
            live_mtime_ms: mtime_ms,
            live_mtime_raw: mtime_raw,
        })
    }
}

// =============================================================================
// Comprehensive unit tests (real disk fixtures, NTFS hard links, synthetic trees,
// 5 retention policies, primary-never-lost iron law, mutations & cancellation)
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    use core_mft::{
        build_tree_from_mft, walk_directory_tree, DataStream, FileNameAttr, FileNameNamespace,
        FileReference, MftRecord, WalkOptions, FILE_ATTR_RECALL_ON_DATA_ACCESS, FRN_ROOT_DIR,
        IO_REPARSE_TAG_CLOUD, IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK,
    };

    const FILETIME_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;

    fn unix_ms_to_filetime(ms: i64) -> u64 {
        FILETIME_UNIX_EPOCH_TICKS.saturating_add(u64::try_from(ms.max(0)).unwrap_or(0) * 10_000)
    }

    fn test_env() -> EnvContext {
        EnvContext::from_user_profile(r"C:\Users\Alice")
    }

    fn temp_test_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("diskpulse_dup_test_{tag}_{pid}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn make_pattern_bytes(size: usize, seed: u8) -> Vec<u8> {
        let mut out = vec![0u8; size];
        for (i, b) in out.iter_mut().enumerate() {
            *b = seed.wrapping_add((i.wrapping_mul(31) ^ (i >> 7)) as u8);
        }
        out
    }

    struct SyntheticTreeBuilder {
        records: Vec<MftRecord>,
        next_frn: u64,
    }

    impl SyntheticTreeBuilder {
        fn new() -> Self {
            let root = MftRecord {
                frn: FRN_ROOT_DIR,
                sequence_number: 5,
                is_directory: true,
                is_meta: false,
                file_attributes: FILE_ATTR_DIRECTORY,
                created_time: unix_ms_to_filetime(1_700_000_000_000),
                modified_time: unix_ms_to_filetime(1_700_000_000_000),
                hard_link_count: 1,
                reparse_tag: None,
                names: vec![FileNameAttr {
                    parent_ref: FileReference::from_parts(FRN_ROOT_DIR, 5),
                    created_time: 0,
                    modified_time: 0,
                    mft_modified_time: 0,
                    accessed_time: 0,
                    allocated_size: 0,
                    real_size: 0,
                    flags: 0,
                    reparse_value: 0,
                    namespace: FileNameNamespace::Win32,
                    name: ".".to_string(),
                }],
                streams: Vec::new(),
                allocated_size: 0,
                logical_size: 0,
                is_compressed_or_sparse: false,
                merged_extension_count: 0,
            };
            Self {
                records: vec![root],
                next_frn: 100,
            }
        }

        fn add_dir(&mut self, parent_frn: u64, name: &str) -> u64 {
            let frn = self.next_frn;
            self.next_frn += 1;
            self.records.push(MftRecord {
                frn,
                sequence_number: 1,
                is_directory: true,
                is_meta: false,
                file_attributes: FILE_ATTR_DIRECTORY,
                created_time: unix_ms_to_filetime(1_700_000_000_000),
                modified_time: unix_ms_to_filetime(1_700_000_000_000),
                hard_link_count: 1,
                reparse_tag: None,
                names: vec![FileNameAttr {
                    parent_ref: FileReference::from_parts(parent_frn, 1),
                    created_time: 0,
                    modified_time: 0,
                    mft_modified_time: 0,
                    accessed_time: 0,
                    allocated_size: 0,
                    real_size: 0,
                    flags: 0,
                    reparse_value: 0,
                    namespace: FileNameNamespace::Win32,
                    name: name.to_string(),
                }],
                streams: Vec::new(),
                allocated_size: 0,
                logical_size: 0,
                is_compressed_or_sparse: false,
                merged_extension_count: 0,
            });
            frn
        }

        fn add_reparse_dir(&mut self, parent_frn: u64, name: &str, tag: u32) -> u64 {
            let frn = self.next_frn;
            self.next_frn += 1;
            self.records.push(MftRecord {
                frn,
                sequence_number: 1,
                is_directory: true,
                is_meta: false,
                file_attributes: FILE_ATTR_DIRECTORY | FILE_ATTR_REPARSE_POINT,
                created_time: unix_ms_to_filetime(1_700_000_000_000),
                modified_time: unix_ms_to_filetime(1_700_000_000_000),
                hard_link_count: 1,
                reparse_tag: Some(tag),
                names: vec![FileNameAttr {
                    parent_ref: FileReference::from_parts(parent_frn, 1),
                    created_time: 0,
                    modified_time: 0,
                    mft_modified_time: 0,
                    accessed_time: 0,
                    allocated_size: 0,
                    real_size: 0,
                    flags: 0,
                    reparse_value: tag,
                    namespace: FileNameNamespace::Win32,
                    name: name.to_string(),
                }],
                streams: Vec::new(),
                allocated_size: 0,
                logical_size: 0,
                is_compressed_or_sparse: false,
                merged_extension_count: 0,
            });
            frn
        }

        #[allow(clippy::too_many_arguments)]
        fn add_file(
            &mut self,
            parent_frn: u64,
            name: &str,
            logical_bytes: u64,
            physical_bytes: u64,
            mtime_ms: i64,
            attrs: u32,
            reparse_tag: Option<u32>,
        ) -> u64 {
            let frn = self.next_frn;
            self.next_frn += 1;
            self.records.push(MftRecord {
                frn,
                sequence_number: 1,
                is_directory: false,
                is_meta: false,
                file_attributes: attrs,
                created_time: unix_ms_to_filetime(mtime_ms),
                modified_time: unix_ms_to_filetime(mtime_ms),
                hard_link_count: 1,
                reparse_tag,
                names: vec![FileNameAttr {
                    parent_ref: FileReference::from_parts(parent_frn, 1),
                    created_time: 0,
                    modified_time: 0,
                    mft_modified_time: 0,
                    accessed_time: 0,
                    allocated_size: physical_bytes,
                    real_size: logical_bytes,
                    flags: attrs,
                    reparse_value: reparse_tag.unwrap_or(0),
                    namespace: FileNameNamespace::Win32,
                    name: name.to_string(),
                }],
                streams: vec![DataStream {
                    name: String::new(),
                    is_resident: false,
                    is_compressed: physical_bytes < logical_bytes,
                    is_sparse: false,
                    compression_unit: 0,
                    allocated_size: physical_bytes,
                    logical_size: logical_bytes,
                }],
                allocated_size: physical_bytes,
                logical_size: logical_bytes,
                is_compressed_or_sparse: physical_bytes < logical_bytes,
                merged_extension_count: 0,
            });
            frn
        }

        fn add_hardlink_file(
            &mut self,
            links: &[(u64, &str)],
            logical_bytes: u64,
            physical_bytes: u64,
            mtime_ms: i64,
        ) -> u64 {
            let frn = self.next_frn;
            self.next_frn += 1;
            let names = links
                .iter()
                .map(|&(parent_frn, name)| FileNameAttr {
                    parent_ref: FileReference::from_parts(parent_frn, 1),
                    created_time: 0,
                    modified_time: 0,
                    mft_modified_time: 0,
                    accessed_time: 0,
                    allocated_size: physical_bytes,
                    real_size: logical_bytes,
                    flags: 0,
                    reparse_value: 0,
                    namespace: FileNameNamespace::Win32,
                    name: name.to_string(),
                })
                .collect();
            self.records.push(MftRecord {
                frn,
                sequence_number: 1,
                is_directory: false,
                is_meta: false,
                file_attributes: 0,
                created_time: unix_ms_to_filetime(mtime_ms),
                modified_time: unix_ms_to_filetime(mtime_ms),
                hard_link_count: links.len() as u16,
                reparse_tag: None,
                names,
                streams: vec![DataStream {
                    name: String::new(),
                    is_resident: false,
                    is_compressed: false,
                    is_sparse: false,
                    compression_unit: 0,
                    allocated_size: physical_bytes,
                    logical_size: logical_bytes,
                }],
                allocated_size: physical_bytes,
                logical_size: logical_bytes,
                is_compressed_or_sparse: false,
                merged_extension_count: 0,
            });
            frn
        }

        fn build(self, volume: &str) -> DirectoryTree {
            build_tree_from_mft(volume, &self.records).unwrap()
        }
    }

    #[derive(Clone)]
    enum MockFileBehavior {
        Content {
            bytes: Vec<u8>,
            mtime_ms: i64,
            mtime_raw: u64,
            identity: Option<LiveFileIdentity>,
        },
        CloudOrReparse,
        MutateDuringStage3 {
            bytes: Vec<u8>,
            mtime_ms: i64,
            mtime_raw: u64,
        },
        Inaccessible,
    }

    struct MockReader {
        files: BTreeMap<String, MockFileBehavior>,
        partial_opens: Mutex<Vec<String>>,
        full_opens: Mutex<Vec<String>>,
        cancel_after_partial_reads: Option<(usize, CancelToken)>,
        cancel_after_full_reads: Option<(usize, CancelToken)>,
        partial_counter: AtomicUsize,
        full_counter: AtomicUsize,
    }

    impl MockReader {
        fn new() -> Self {
            Self {
                files: BTreeMap::new(),
                partial_opens: Mutex::new(Vec::new()),
                full_opens: Mutex::new(Vec::new()),
                cancel_after_partial_reads: None,
                cancel_after_full_reads: None,
                partial_counter: AtomicUsize::new(0),
                full_counter: AtomicUsize::new(0),
            }
        }

        fn insert_bytes(&mut self, path: &str, bytes: Vec<u8>, mtime_ms: i64) {
            self.files.insert(
                normalize_path_for_hash(path),
                MockFileBehavior::Content {
                    bytes,
                    mtime_ms,
                    mtime_raw: u64::try_from(mtime_ms.max(1)).unwrap_or(1),
                    identity: None,
                },
            );
        }

        fn insert_bytes_with_identity(
            &mut self,
            path: &str,
            bytes: Vec<u8>,
            mtime_ms: i64,
            identity: LiveFileIdentity,
        ) {
            self.files.insert(
                normalize_path_for_hash(path),
                MockFileBehavior::Content {
                    bytes,
                    mtime_ms,
                    mtime_raw: u64::try_from(mtime_ms.max(1)).unwrap_or(1),
                    identity: Some(identity),
                },
            );
        }

        fn insert_behavior(&mut self, path: &str, behavior: MockFileBehavior) {
            self.files.insert(normalize_path_for_hash(path), behavior);
        }

        fn partial_opened_paths(&self) -> Vec<String> {
            self.partial_opens.lock().unwrap().clone()
        }

        fn full_opened_paths(&self) -> Vec<String> {
            self.full_opens.lock().unwrap().clone()
        }
    }

    impl DuplicateFileReader for MockReader {
        fn read_partial_hash(
            &self,
            path: &Path,
            expected_logical_bytes: u64,
            cancel: Option<&CancelToken>,
        ) -> Result<PartialHashOutcome, DuplicateFileReadError> {
            if cancel.is_some_and(CancelToken::is_cancelled) {
                return Err(DuplicateFileReadError::Cancelled);
            }
            let norm = normalize_path_for_hash(&path.to_string_lossy());
            self.partial_opens.lock().unwrap().push(norm.clone());
            let count = self.partial_counter.fetch_add(1, Ordering::SeqCst) + 1;
            if let Some((limit, tok)) = &self.cancel_after_partial_reads {
                if count >= *limit {
                    tok.cancel();
                }
            }
            let Some(behavior) = self.files.get(&norm) else {
                return Err(DuplicateFileReadError::Inaccessible("missing".to_string()));
            };
            match behavior {
                MockFileBehavior::Content {
                    bytes,
                    mtime_ms,
                    mtime_raw,
                    identity,
                } => {
                    if bytes.len() as u64 != expected_logical_bytes {
                        return Err(DuplicateFileReadError::Mutated);
                    }
                    let bytes_read =
                        (bytes.len() as u64).min(DUPLICATE_PARTIAL_HASH_FULL_READ_THRESHOLD_BYTES);
                    Ok(PartialHashOutcome {
                        partial_hash_xxh3: compute_partial_hash_from_slice(bytes),
                        bytes_read,
                        live_identity: *identity,
                        live_mtime_ms: *mtime_ms,
                        live_mtime_raw: *mtime_raw,
                    })
                }
                MockFileBehavior::MutateDuringStage3 {
                    bytes,
                    mtime_ms,
                    mtime_raw,
                } => {
                    if bytes.len() as u64 != expected_logical_bytes {
                        return Err(DuplicateFileReadError::Mutated);
                    }
                    Ok(PartialHashOutcome {
                        partial_hash_xxh3: compute_partial_hash_from_slice(bytes),
                        bytes_read: (bytes.len() as u64)
                            .min(DUPLICATE_PARTIAL_HASH_FULL_READ_THRESHOLD_BYTES),
                        live_identity: None,
                        live_mtime_ms: *mtime_ms,
                        live_mtime_raw: *mtime_raw,
                    })
                }
                MockFileBehavior::CloudOrReparse => Err(DuplicateFileReadError::CloudOrReparse),
                MockFileBehavior::Inaccessible => {
                    Err(DuplicateFileReadError::Inaccessible("locked".to_string()))
                }
            }
        }

        fn read_full_sha256(
            &self,
            path: &Path,
            expected_logical_bytes: Option<u64>,
            expected_mtime_raw: Option<u64>,
            cancel: Option<&CancelToken>,
            on_chunk_bytes: &mut dyn FnMut(u64),
        ) -> Result<FullHashOutcome, DuplicateFileReadError> {
            if cancel.is_some_and(CancelToken::is_cancelled) {
                return Err(DuplicateFileReadError::Cancelled);
            }
            let norm = normalize_path_for_hash(&path.to_string_lossy());
            self.full_opens.lock().unwrap().push(norm.clone());
            let count = self.full_counter.fetch_add(1, Ordering::SeqCst) + 1;
            if let Some((limit, tok)) = &self.cancel_after_full_reads {
                if count >= *limit {
                    tok.cancel();
                }
            }
            let Some(behavior) = self.files.get(&norm) else {
                return Err(DuplicateFileReadError::Inaccessible("missing".to_string()));
            };
            match behavior {
                MockFileBehavior::Content {
                    bytes,
                    mtime_ms,
                    mtime_raw,
                    identity,
                } => {
                    if let Some(exp) = expected_logical_bytes {
                        if bytes.len() as u64 != exp {
                            return Err(DuplicateFileReadError::Mutated);
                        }
                    }
                    if let Some(exp_m) = expected_mtime_raw.filter(|&m| m > 0) {
                        if *mtime_raw != exp_m {
                            return Err(DuplicateFileReadError::Mutated);
                        }
                    }
                    on_chunk_bytes(bytes.len() as u64);
                    Ok(FullHashOutcome {
                        sha256_hex: compute_sha256_hex_from_slice(bytes),
                        size_bytes: bytes.len() as u64,
                        bytes_read: bytes.len() as u64,
                        live_identity: *identity,
                        live_mtime_ms: *mtime_ms,
                        live_mtime_raw: *mtime_raw,
                    })
                }
                MockFileBehavior::MutateDuringStage3 { .. } => Err(DuplicateFileReadError::Mutated),
                MockFileBehavior::CloudOrReparse => Err(DuplicateFileReadError::CloudOrReparse),
                MockFileBehavior::Inaccessible => {
                    Err(DuplicateFileReadError::Inaccessible("locked".to_string()))
                }
            }
        }
    }

    #[test]
    fn real_disk_three_stage_pipeline_catches_partial_collision_and_real_hardlinks() {
        let dir = temp_test_dir("real_disk_pipeline");
        let _guard = TempDirGuard(dir.clone());

        let sub_a = dir.join("archive");
        let sub_b = dir.join("downloads");
        fs::create_dir_all(&sub_a).unwrap();
        fs::create_dir_all(&sub_b).unwrap();

        // 1. True duplicate > 192 KiB (300 KiB): tests head/mid/tail 64 KiB + full SHA-256.
        let payload_big = make_pattern_bytes(300 * 1024, 0x11);
        let big_1 = sub_a.join("video_copy1.bin");
        let big_2 = sub_b.join("video_copy2.bin");
        fs::write(&big_1, &payload_big).unwrap();
        fs::write(&big_2, &payload_big).unwrap();

        // 2. Partial-hash collision bait: SAME size (300 KiB), IDENTICAL head 64 KiB, mid 64 KiB,
        //    and tail 64 KiB, but different bytes in the gap between head and mid (offset 80 KiB)!
        //    Must pass Stage 2 partial hash and be eliminated in Stage 3 full SHA-256.
        let mut bait = payload_big.clone();
        bait[80 * 1024] ^= 0xFF;
        bait[80 * 1024 + 1] ^= 0xAA;
        let bait_path = sub_b.join("video_mutated_gap.bin");
        fs::write(&bait_path, &bait).unwrap();
        assert_eq!(
            compute_partial_hash_from_slice(&payload_big),
            compute_partial_hash_from_slice(&bait),
            "bait must collide on Stage 2 partial hash"
        );
        assert_ne!(
            compute_sha256_hex_from_slice(&payload_big),
            compute_sha256_hex_from_slice(&bait),
            "bait must diverge on Stage 3 SHA-256"
        );

        // 3. True duplicate <= 192 KiB (96 KiB): tests single-pass Stage 2 + Stage 3 SHA-256.
        let payload_small = make_pattern_bytes(96 * 1024, 0x55);
        let small_1 = sub_a.join("doc_a.bin");
        let small_2 = sub_b.join("doc_b.bin");
        fs::write(&small_1, &payload_small).unwrap();
        fs::write(&small_2, &payload_small).unwrap();

        // 4. Real NTFS hard link pair (256 KiB): MUST be collapsed and counted in
        //    `already_hardlinked_skipped`, NEVER reported as duplicate!
        let payload_hl = make_pattern_bytes(256 * 1024, 0x99);
        let hl_1 = sub_a.join("hardlink_origin.bin");
        let hl_2 = sub_b.join("hardlink_alias.bin");
        fs::write(&hl_1, &payload_hl).unwrap();
        fs::hard_link(&hl_1, &hl_2).unwrap();

        // 5. Excluded `.git` directory containing an identical copy of `payload_big` — MUST NOT appear!
        let git_dir = dir.join(".git");
        fs::create_dir_all(&git_dir).unwrap();
        fs::write(git_dir.join("packed.bin"), &payload_big).unwrap();

        // Walk real directory into `DirectoryTree` (exact production fallback tree structure).
        let dir_label = dir.to_string_lossy().into_owned();
        let tree = walk_directory_tree(&dir, &dir_label, &WalkOptions::default()).unwrap();
        let env = test_env();
        let blacklist = ProtectedBlacklist::from_env(&env);
        let config = DuplicateDiscoveryConfig {
            min_file_bytes: MIN_DUPLICATE_MIN_FILE_BYTES, // 64 KiB
            max_groups: DEFAULT_DUPLICATE_MAX_GROUPS,
            retention_policy: DuplicateRetentionPolicy::KeepShortestPath,
            ..Default::default()
        };

        let mut progress_events = Vec::new();
        let report = discover_duplicate_files_with_progress_and_cancel(
            &tree,
            &env,
            &blacklist,
            &config,
            None,
            &mut |p| progress_events.push(p),
        )
        .unwrap();

        assert_eq!(
            report.disposition_mode,
            DuplicateDispositionMode::QuarantineOnly
        );
        assert!(!report.hardlink_merge_allowed);
        assert_eq!(report.total_groups_found, 2);
        assert_eq!(report.groups.len(), 2);
        assert_eq!(report.truncated_groups_count, 0);
        assert_eq!(
            report.stats.already_hardlinked_skipped, 1,
            "NTFS hard link alias must be counted in already_hardlinked_skipped"
        );
        assert!(
            report.stats.stage3_full_hashed_files >= 5,
            "Stage 3 should full-hash both 300 KiB copies + bait + both 96 KiB copies"
        );
        assert!(!progress_events.is_empty());
        assert_eq!(progress_events.last().unwrap().percent, Some(100));

        // Verify groups sorted descending by wasted_physical_bytes (300 KiB group first, 96 KiB second).
        let g_big = &report.groups[0];
        assert_eq!(g_big.logical_bytes, 300 * 1024);
        assert_eq!(g_big.members.len(), 2);
        assert_eq!(g_big.sha256, compute_sha256_hex_from_slice(&payload_big));
        assert!(g_big.members.iter().all(|m| !m.path.contains(".git")));
        assert!(g_big
            .members
            .iter()
            .all(|m| !m.path.contains("video_mutated_gap")));
        assert_eq!(g_big.unselected_count(), 1);
        assert_eq!(
            g_big.wasted_physical_bytes, g_big.members[1].own_allocated_bytes,
            "wasted_physical_bytes must strictly exclude retained primary"
        );

        let g_small = &report.groups[1];
        assert_eq!(g_small.logical_bytes, 96 * 1024);
        assert_eq!(g_small.members.len(), 2);
        assert_eq!(
            g_small.sha256,
            compute_sha256_hex_from_slice(&payload_small)
        );
        assert_eq!(g_small.unselected_count(), 1);
    }

    #[test]
    fn stage1_excludes_system_program_files_cloud_reparse_dev_stores_and_ignored_paths() {
        let mut b = SyntheticTreeBuilder::new();
        let media = b.add_dir(FRN_ROOT_DIR, "Media");
        let windows = b.add_dir(FRN_ROOT_DIR, "Windows");
        let sys32 = b.add_dir(windows, "System32");
        let prog_files = b.add_dir(FRN_ROOT_DIR, "Program Files");
        let prog_x86 = b.add_dir(FRN_ROOT_DIR, "Program Files (x86)");
        let users = b.add_dir(FRN_ROOT_DIR, "Users");
        let alice = b.add_dir(users, "Alice");
        let onedrive = b.add_dir(alice, "OneDrive");
        let projects = b.add_dir(FRN_ROOT_DIR, "Projects");
        let app = b.add_dir(projects, "demo");
        let git = b.add_dir(app, ".git");
        let node_mods = b.add_dir(app, "node_modules");
        let cargo_dir = b.add_dir(alice, ".cargo");
        let target_dir = b.add_dir(app, "target");
        let pnpm_store = b.add_dir(alice, ".pnpm-store");
        let ignored_dir = b.add_dir(media, "KeepIgnored");
        let _junction_dir = b.add_reparse_dir(media, "LinkedMedia", IO_REPARSE_TAG_MOUNT_POINT);
        // Non-surrogate reparse dir (e.g. Cloud Filter folder) keeps children attached in MFT tree
        // and MUST still be pruned by Stage 1 before touching any file inside.
        let cloud_reparse_dir = b.add_reparse_dir(media, "CloudSyncDir", IO_REPARSE_TAG_CLOUD);

        let sz = 2 * 1024 * 1024;
        let big_payload = make_pattern_bytes(sz as usize, 0x33);

        // Legitimate duplicates in `C:\Media`
        b.add_file(media, "dup_a.dat", sz, sz, 1_700_000_000_000, 0, None);
        b.add_file(media, "dup_b.dat", sz, sz, 1_700_000_100_000, 0, None);

        // Cloud placeholder & symlink files directly in `C:\Media` (must NEVER be opened!)
        b.add_file(
            media,
            "cloud_placeholder.dat",
            sz,
            0,
            1_700_000_000_000,
            FILE_ATTR_RECALL_ON_DATA_ACCESS,
            None,
        );
        b.add_file(
            media,
            "offline_placeholder.dat",
            sz,
            0,
            1_700_000_000_000,
            FILE_ATTR_OFFLINE,
            None,
        );
        b.add_file(
            media,
            "symlink_file.dat",
            sz,
            0,
            1_700_000_000_000,
            FILE_ATTR_REPARSE_POINT,
            Some(IO_REPARSE_TAG_SYMLINK),
        );

        // Hard-linked pair in `C:\Media` (same FRN -> 1 primary + 1 duplicate skipped)
        b.add_hardlink_file(
            &[(media, "hl_one.dat"), (media, "hl_two.dat")],
            sz,
            sz,
            1_700_000_000_000,
        );

        // Files inside excluded directories (must NEVER be opened!)
        b.add_file(sys32, "sys.dll", sz, sz, 1_700_000_000_000, 0, None);
        b.add_file(prog_files, "pf.bin", sz, sz, 1_700_000_000_000, 0, None);
        b.add_file(prog_x86, "pf86.bin", sz, sz, 1_700_000_000_000, 0, None);
        b.add_file(onedrive, "od.bin", sz, sz, 1_700_000_000_000, 0, None);
        b.add_file(git, "pack.idx", sz, sz, 1_700_000_000_000, 0, None);
        b.add_file(node_mods, "dep.js", sz, sz, 1_700_000_000_000, 0, None);
        b.add_file(cargo_dir, "crate.tar", sz, sz, 1_700_000_000_000, 0, None);
        b.add_file(target_dir, "app.exe", sz, sz, 1_700_000_000_000, 0, None);
        b.add_file(pnpm_store, "pkg.tgz", sz, sz, 1_700_000_000_000, 0, None);
        b.add_file(ignored_dir, "ign.dat", sz, sz, 1_700_000_000_000, 0, None);
        b.add_file(
            cloud_reparse_dir,
            "cloud_child.dat",
            sz,
            sz,
            1_700_000_000_000,
            0,
            None,
        );

        let tree = b.build("C:");
        let env = test_env();
        let blacklist = ProtectedBlacklist::from_env(&env);

        let mut reader = MockReader::new();
        reader.insert_bytes(
            r"C:\Media\dup_a.dat",
            big_payload.clone(),
            1_700_000_000_000,
        );
        reader.insert_bytes(r"C:\Media\dup_b.dat", big_payload, 1_700_000_100_000);
        // `hl_one.dat` has unique content so it won't group with `dup_a.dat`.
        let mut other_payload = make_pattern_bytes(sz as usize, 0x77);
        other_payload[0] ^= 0xFF;
        reader.insert_bytes(r"C:\Media\hl_one.dat", other_payload, 1_700_000_000_000);

        let config = DuplicateDiscoveryConfig {
            min_file_bytes: DEFAULT_DUPLICATE_MIN_FILE_BYTES,
            ignored_paths: vec![r"C:\Media\KeepIgnored".to_string()],
            ..Default::default()
        };

        let mut noop = |_| {};
        let report = discover_duplicate_files_with_reader(
            &tree, &env, &blacklist, &config, &reader, None, &mut noop,
        )
        .unwrap();

        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].members.len(), 2);
        assert_eq!(report.stats.already_hardlinked_skipped, 1);
        assert!(report.stats.skipped_cloud_or_reparse >= 4);
        assert!(report.stats.skipped_excluded >= 10);

        // Verify NONE of the excluded / cloud / reparse / hardlink-duplicate paths were EVER opened!
        let opened = reader.partial_opened_paths();
        assert_eq!(
            opened.len(),
            3,
            "only dup_a, dup_b, and primary hl_one should be hashed"
        );
        for forbidden_substr in [
            "windows",
            "program files",
            "onedrive",
            ".git",
            "node_modules",
            ".cargo",
            "target",
            ".pnpm-store",
            "keepignored",
            "linkedmedia",
            "cloudsyncdir",
            "cloud_child",
            "cloud_placeholder",
            "offline_placeholder",
            "symlink_file",
            "hl_two",
        ] {
            assert!(
                opened.iter().all(|p| !p.contains(forbidden_substr)),
                "forbidden path containing '{forbidden_substr}' was opened: {opened:?}"
            );
        }
    }

    #[test]
    fn all_five_retention_policies_elect_expected_primary_and_keep_at_least_one() {
        let env = test_env();
        let sha = "a".repeat(64);
        let mk_entry = |id: u32, path: &str, mtime: i64, alloc: u64| DuplicateFileEntry {
            node_id: id,
            path: path.to_string(),
            normalized_path: normalize_path_for_hash(path),
            parent_dir: path
                .rsplit_once('\\')
                .map(|(p, _)| p)
                .unwrap_or("")
                .to_string(),
            file_name: path
                .rsplit_once('\\')
                .map(|(_, n)| n)
                .unwrap_or(path)
                .to_string(),
            logical_bytes: 5_000_000,
            own_allocated_bytes: alloc,
            modified_time_ms: mtime,
            frn: Some(u64::from(id)),
            volume_serial: Some(1),
            hard_link_count: 1,
            is_primary: false,
            selected_for_quarantine: false,
            retention_reason: None,
        };

        let base_members = vec![
            // Oldest (mtime 100), inside Downloads (deep, transient)
            mk_entry(1, r"C:\Users\Alice\Downloads\sub\file.iso", 100, 5_000_000),
            // Newest (mtime 500), inside structured archive (deep)
            mk_entry(2, r"C:\Archive\2026\Media\Backup\file.iso", 500, 5_000_000),
            // Shallowest & shortest path (depth 2, mtime 300), outside Downloads/Desktop/Temp
            mk_entry(3, r"C:\Data\f.iso", 300, 4_000_000),
        ];

        let make_group = || DuplicateGroup {
            group_id: "dup_aaaaaaaaaaaa".to_string(),
            sha256: sha.clone(),
            partial_hash_xxh3: 42,
            logical_bytes: 5_000_000,
            total_physical_bytes: 0,
            wasted_physical_bytes: 0,
            selected_reclaimable_bytes: 0,
            retention_policy: DuplicateRetentionPolicy::KeepOldest,
            primary_path: String::new(),
            disposition_mode: DuplicateDispositionMode::QuarantineOnly,
            members: base_members.clone(),
        };

        // 1. KeepOldest -> node 1 (mtime 100)
        let mut g = make_group();
        apply_retention_policy_to_group(&mut g, DuplicateRetentionPolicy::KeepOldest, &env);
        assert_eq!(g.primary_path, r"C:\Users\Alice\Downloads\sub\file.iso");
        assert!(g.members[0].is_primary && !g.members[0].selected_for_quarantine);
        assert_eq!(g.unselected_count(), 1);
        assert_eq!(g.wasted_physical_bytes, 9_000_000); // 5M + 4M (excludes primary 5M)
        assert_eq!(g.selected_reclaimable_bytes, 9_000_000);

        // 2. KeepNewest -> node 2 (mtime 500)
        let mut g = make_group();
        apply_retention_policy_to_group(&mut g, DuplicateRetentionPolicy::KeepNewest, &env);
        assert_eq!(g.primary_path, r"C:\Archive\2026\Media\Backup\file.iso");
        assert_eq!(g.unselected_count(), 1);
        assert_eq!(g.wasted_physical_bytes, 9_000_000);

        // 3. KeepShortestPath -> node 3 (`C:\Data\f.iso`)
        let mut g = make_group();
        apply_retention_policy_to_group(&mut g, DuplicateRetentionPolicy::KeepShortestPath, &env);
        assert_eq!(g.primary_path, r"C:\Data\f.iso");
        assert_eq!(g.unselected_count(), 1);
        assert_eq!(g.wasted_physical_bytes, 10_000_000); // 5M + 5M (excludes primary 4M)

        // 4. KeepOutsideDownloads -> node 3 (outside Downloads/Desktop/Temp, shallower than node 2)
        let mut g = make_group();
        apply_retention_policy_to_group(
            &mut g,
            DuplicateRetentionPolicy::KeepOutsideDownloads,
            &env,
        );
        assert_eq!(g.primary_path, r"C:\Data\f.iso");
        assert_eq!(g.unselected_count(), 1);

        // Also test KeepOutsideDownloads when the ONLY non-Downloads/Desktop/Temp file is deeper:
        let mut g_out = DuplicateGroup {
            members: vec![
                mk_entry(1, r"C:\Users\Alice\Downloads\a.iso", 100, 5_000_000),
                mk_entry(2, r"C:\Users\Alice\Desktop\b.iso", 100, 5_000_000),
                mk_entry(
                    3,
                    r"C:\Users\Alice\AppData\Local\Temp\c.iso",
                    100,
                    5_000_000,
                ),
                mk_entry(
                    4,
                    r"C:\Projects\Deep\Structured\Folder\d.iso",
                    999,
                    5_000_000,
                ),
            ],
            ..make_group()
        };
        apply_retention_policy_to_group(
            &mut g_out,
            DuplicateRetentionPolicy::KeepOutsideDownloads,
            &env,
        );
        assert_eq!(
            g_out.primary_path,
            r"C:\Projects\Deep\Structured\Folder\d.iso"
        );
        assert_eq!(g_out.unselected_count(), 1);

        // 5. Manual -> primary still marked for invariant, ZERO pre-selected for quarantine
        let mut g = make_group();
        apply_retention_policy_to_group(&mut g, DuplicateRetentionPolicy::Manual, &env);
        assert!(g.members[0].is_primary);
        assert!(g.members.iter().all(|m| !m.selected_for_quarantine));
        assert_eq!(g.unselected_count(), 3);
        assert_eq!(g.selected_reclaimable_bytes, 0);
        assert_eq!(g.wasted_physical_bytes, 9_000_000);

        // Tie-breaker for KeepOldest: equal mtime prefers non-Downloads/Temp and shorter path
        let mut g_tie = DuplicateGroup {
            members: vec![
                mk_entry(1, r"C:\Users\Alice\Downloads\x.iso", 200, 5_000_000),
                mk_entry(2, r"C:\Media\LongFolderName\x.iso", 200, 5_000_000),
                mk_entry(3, r"C:\Media\x.iso", 200, 5_000_000),
            ],
            ..make_group()
        };
        apply_retention_policy_to_group(&mut g_tie, DuplicateRetentionPolicy::KeepOldest, &env);
        assert_eq!(g_tie.primary_path, r"C:\Media\x.iso");
    }

    #[test]
    fn validate_selection_hard_blocks_deleting_all_copies_in_group() {
        let env = test_env();
        let blacklist = ProtectedBlacklist::from_env(&env);
        let mut group = DuplicateGroup {
            group_id: "dup_1234567890abcdef".to_string(),
            sha256: "1234567890abcdef".repeat(4),
            partial_hash_xxh3: 7,
            logical_bytes: 2_000_000,
            total_physical_bytes: 0,
            wasted_physical_bytes: 0,
            selected_reclaimable_bytes: 0,
            retention_policy: DuplicateRetentionPolicy::KeepOldest,
            primary_path: String::new(),
            disposition_mode: DuplicateDispositionMode::QuarantineOnly,
            members: vec![
                DuplicateFileEntry {
                    node_id: 1,
                    path: r"C:\Media\a.bin".to_string(),
                    normalized_path: normalize_path_for_hash(r"C:\Media\a.bin"),
                    parent_dir: r"C:\Media".to_string(),
                    file_name: "a.bin".to_string(),
                    logical_bytes: 2_000_000,
                    own_allocated_bytes: 2_000_000,
                    modified_time_ms: 100,
                    frn: Some(1),
                    volume_serial: Some(1),
                    hard_link_count: 1,
                    is_primary: false,
                    selected_for_quarantine: false,
                    retention_reason: None,
                },
                DuplicateFileEntry {
                    node_id: 2,
                    path: r"C:\Media\b.bin".to_string(),
                    normalized_path: normalize_path_for_hash(r"C:\Media\b.bin"),
                    parent_dir: r"C:\Media".to_string(),
                    file_name: "b.bin".to_string(),
                    logical_bytes: 2_000_000,
                    own_allocated_bytes: 2_000_000,
                    modified_time_ms: 200,
                    frn: Some(2),
                    volume_serial: Some(1),
                    hard_link_count: 1,
                    is_primary: false,
                    selected_for_quarantine: false,
                    retention_reason: None,
                },
            ],
        };
        apply_retention_policy_to_group(&mut group, DuplicateRetentionPolicy::KeepOldest, &env);

        // Selecting ALL members MUST fail with `duplicate_group_no_primary_retained`
        let err = validate_duplicate_selection(
            &[group.clone()],
            &[r"C:\Media\a.bin".to_string(), r"C:\Media\b.bin".to_string()],
            &blacklist,
        )
        .unwrap_err();
        assert_eq!(err.error_code(), ERR_DUPLICATE_GROUP_NO_PRIMARY_RETAINED);
        assert!(matches!(
            err,
            DuplicateRetentionError::NoPrimaryRetained { .. }
        ));

        // Selecting a protected path MUST fail
        let err_prot = validate_duplicate_selection(
            &[group.clone()],
            &[r"C:\Windows\System32\kernel32.dll".to_string()],
            &blacklist,
        )
        .unwrap_err();
        assert!(matches!(
            err_prot,
            DuplicateRetentionError::ProtectedPathBlocked { .. }
        ));

        // Selecting only `a.bin` (even though `a.bin` was auto-primary) is valid because `b.bin`
        // remains unselected and becomes `retained_primary`.
        let ok =
            validate_duplicate_selection(&[group], &[r"C:\Media\a.bin".to_string()], &blacklist)
                .unwrap();
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].retained_primary.path, r"C:\Media\b.bin");
        assert_eq!(ok[0].quarantine_targets.len(), 1);
        assert_eq!(ok[0].quarantine_targets[0].path, r"C:\Media\a.bin");
        assert_eq!(
            ok[0].disposition_mode,
            DuplicateDispositionMode::QuarantineOnly
        );
    }

    #[test]
    fn skips_mutated_inaccessible_live_cloud_and_live_hardlinks() {
        let mut b = SyntheticTreeBuilder::new();
        let media = b.add_dir(FRN_ROOT_DIR, "Media");
        let sz = 2 * 1024 * 1024;
        b.add_file(media, "ok_1.bin", sz, sz, 100, 0, None);
        b.add_file(media, "ok_2.bin", sz, sz, 200, 0, None);
        b.add_file(media, "mutating.bin", sz, sz, 300, 0, None);
        b.add_file(media, "locked.bin", sz, sz, 400, 0, None);
        b.add_file(media, "turned_cloud.bin", sz, sz, 500, 0, None);
        b.add_file(media, "live_hl_1.bin", sz, sz, 600, 0, None);
        b.add_file(media, "live_hl_2.bin", sz, sz, 700, 0, None);

        let tree = b.build("C:");
        let env = test_env();
        let blacklist = ProtectedBlacklist::from_env(&env);

        let payload_ok = make_pattern_bytes(sz as usize, 0x10);
        let payload_hl = make_pattern_bytes(sz as usize, 0x20);
        let shared_ident = LiveFileIdentity {
            volume_serial: 0xDEAD_BEEF,
            file_index: 99_999,
            link_count: 2,
        };

        let mut reader = MockReader::new();
        reader.insert_bytes(r"C:\Media\ok_1.bin", payload_ok.clone(), 100);
        reader.insert_bytes(r"C:\Media\ok_2.bin", payload_ok.clone(), 200);
        reader.insert_behavior(
            r"C:\Media\mutating.bin",
            MockFileBehavior::MutateDuringStage3 {
                bytes: payload_ok,
                mtime_ms: 300,
                mtime_raw: 300,
            },
        );
        reader.insert_behavior(r"C:\Media\locked.bin", MockFileBehavior::Inaccessible);
        reader.insert_behavior(
            r"C:\Media\turned_cloud.bin",
            MockFileBehavior::CloudOrReparse,
        );
        reader.insert_bytes_with_identity(
            r"C:\Media\live_hl_1.bin",
            payload_hl.clone(),
            600,
            shared_ident,
        );
        reader.insert_bytes_with_identity(r"C:\Media\live_hl_2.bin", payload_hl, 700, shared_ident);

        let config = DuplicateDiscoveryConfig::default();
        let mut noop = |_| {};
        let report = discover_duplicate_files_with_reader(
            &tree, &env, &blacklist, &config, &reader, None, &mut noop,
        )
        .unwrap();

        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].members.len(), 2);
        assert_eq!(report.stats.skipped_mutated, 1);
        assert_eq!(report.stats.skipped_inaccessible, 1);
        assert_eq!(report.stats.skipped_cloud_or_reparse, 1);
        assert_eq!(report.stats.already_hardlinked_skipped, 1);
    }

    #[test]
    fn respects_cancel_token_across_stage1_stage2_and_stage3() {
        let mut b = SyntheticTreeBuilder::new();
        let media = b.add_dir(FRN_ROOT_DIR, "Media");
        let sz = 2 * 1024 * 1024;
        b.add_file(media, "a.bin", sz, sz, 100, 0, None);
        b.add_file(media, "b.bin", sz, sz, 200, 0, None);
        let tree = b.build("C:");
        let env = test_env();
        let blacklist = ProtectedBlacklist::from_env(&env);
        let payload = make_pattern_bytes(sz as usize, 0x44);

        // 1. Pre-cancelled before Stage 1
        let pre_cancel = CancelToken::new();
        pre_cancel.cancel();
        let reader = MockReader::new();
        let mut noop = |_| {};
        let res = discover_duplicate_files_with_reader(
            &tree,
            &env,
            &blacklist,
            &DuplicateDiscoveryConfig::default(),
            &reader,
            Some(&pre_cancel),
            &mut noop,
        );
        assert_eq!(res.unwrap_err(), DuplicateDiscoveryError::Cancelled);
        assert!(reader.partial_opened_paths().is_empty());

        // 2. Cancelled mid-Stage 2
        let s2_cancel = CancelToken::new();
        let mut reader2 = MockReader::new();
        reader2.insert_bytes(r"C:\Media\a.bin", payload.clone(), 100);
        reader2.insert_bytes(r"C:\Media\b.bin", payload.clone(), 200);
        reader2.cancel_after_partial_reads = Some((1, s2_cancel.clone()));
        let res2 = discover_duplicate_files_with_reader(
            &tree,
            &env,
            &blacklist,
            &DuplicateDiscoveryConfig::default(),
            &reader2,
            Some(&s2_cancel),
            &mut noop,
        );
        assert_eq!(res2.unwrap_err(), DuplicateDiscoveryError::Cancelled);
        assert_eq!(reader2.partial_opened_paths().len(), 1);
        assert!(reader2.full_opened_paths().is_empty());

        // 3. Cancelled mid-Stage 3
        let s3_cancel = CancelToken::new();
        let mut reader3 = MockReader::new();
        reader3.insert_bytes(r"C:\Media\a.bin", payload.clone(), 100);
        reader3.insert_bytes(r"C:\Media\b.bin", payload, 200);
        reader3.cancel_after_full_reads = Some((1, s3_cancel.clone()));
        let res3 = discover_duplicate_files_with_reader(
            &tree,
            &env,
            &blacklist,
            &DuplicateDiscoveryConfig::default(),
            &reader3,
            Some(&s3_cancel),
            &mut noop,
        );
        assert_eq!(res3.unwrap_err(), DuplicateDiscoveryError::Cancelled);
        assert_eq!(reader3.full_opened_paths().len(), 1);
    }

    #[test]
    fn enforces_max_groups_budget_min_size_clamp_and_scope_path() {
        let mut b = SyntheticTreeBuilder::new();
        let media = b.add_dir(FRN_ROOT_DIR, "Media");
        let other = b.add_dir(FRN_ROOT_DIR, "Other");
        let mut reader = MockReader::new();

        // Create 3 duplicate groups of different sizes in `C:\Media`, plus 1 in `C:\Other`.
        for (idx, sz) in [
            (1u8, 100 * 1024u64),
            (2u8, 300 * 1024u64),
            (3u8, 200 * 1024u64),
        ] {
            let data = make_pattern_bytes(sz as usize, idx.wrapping_mul(17));
            let n1 = format!("g{idx}_a.bin");
            let n2 = format!("g{idx}_b.bin");
            b.add_file(media, &n1, sz, sz, 100, 0, None);
            b.add_file(media, &n2, sz, sz, 200, 0, None);
            reader.insert_bytes(&format!(r"C:\Media\{n1}"), data.clone(), 100);
            reader.insert_bytes(&format!(r"C:\Media\{n2}"), data, 200);
        }
        let other_data = make_pattern_bytes(500 * 1024, 0xEE);
        b.add_file(other, "o1.bin", 500 * 1024, 500 * 1024, 100, 0, None);
        b.add_file(other, "o2.bin", 500 * 1024, 500 * 1024, 200, 0, None);
        reader.insert_bytes(r"C:\Other\o1.bin", other_data.clone(), 100);
        reader.insert_bytes(r"C:\Other\o2.bin", other_data, 200);

        let tree = b.build("C:");
        let env = test_env();
        let blacklist = ProtectedBlacklist::from_env(&env);

        let config = DuplicateDiscoveryConfig {
            scope_path: Some(r"C:\Media".to_string()),
            min_file_bytes: 128, // Below 64 KiB -> must clamp to 64 KiB
            max_groups: 2,
            ..Default::default()
        };
        assert_eq!(
            config.effective_min_file_bytes(),
            MIN_DUPLICATE_MIN_FILE_BYTES
        );
        let huge_cfg = DuplicateDiscoveryConfig {
            min_file_bytes: u64::MAX,
            ..Default::default()
        };
        assert_eq!(
            huge_cfg.effective_min_file_bytes(),
            MAX_DUPLICATE_MIN_FILE_BYTES
        );

        let mut noop = |_| {};
        let report = discover_duplicate_files_with_reader(
            &tree, &env, &blacklist, &config, &reader, None, &mut noop,
        )
        .unwrap();

        assert_eq!(report.scope_path, r"C:\Media");
        assert_eq!(report.total_groups_found, 3);
        assert_eq!(report.groups.len(), 2);
        assert_eq!(report.truncated_groups_count, 1);
        // Sorted descending: 300 KiB, then 200 KiB (100 KiB truncated)
        assert_eq!(report.groups[0].logical_bytes, 300 * 1024);
        assert_eq!(report.groups[1].logical_bytes, 200 * 1024);
        assert_eq!(report.total_wasted_physical_bytes, 600 * 1024);
        assert_eq!(report.returned_wasted_physical_bytes, 500 * 1024);

        // Non-existent scope returns ScopeNotFound
        let bad_cfg = DuplicateDiscoveryConfig {
            scope_path: Some(r"C:\DoesNotExist".to_string()),
            ..Default::default()
        };
        let err = discover_duplicate_files_with_reader(
            &tree, &env, &blacklist, &bad_cfg, &reader, None, &mut noop,
        )
        .unwrap_err();
        assert!(matches!(err, DuplicateDiscoveryError::ScopeNotFound { .. }));
    }

    #[test]
    fn pre_quarantine_liveness_check_detects_missing_modified_and_hardlinked_primary() {
        let dir = temp_test_dir("pre_quarantine_check");
        let _guard = TempDirGuard(dir.clone());

        let payload = make_pattern_bytes(96 * 1024, 0xAB);
        let sha = compute_sha256_hex_from_slice(&payload);
        let p_path = dir.join("primary.bin");
        let t_path = dir.join("copy.bin");
        let hl_path = dir.join("hardlink_to_primary.bin");
        fs::write(&p_path, &payload).unwrap();
        fs::write(&t_path, &payload).unwrap();
        fs::hard_link(&p_path, &hl_path).unwrap();

        // 1. Healthy independent pair -> Verified
        let ok = verify_primary_and_target_before_quarantine(
            &p_path,
            &t_path,
            payload.len() as u64,
            None,
            &sha,
            None,
        );
        assert!(matches!(ok, DuplicatePreQuarantineCheck::Verified { .. }));

        // 2. Hardlinked to primary -> PrimaryChanged (never allow unlinking a hardlink as duplicate)
        let hl_res = verify_primary_and_target_before_quarantine(
            &p_path,
            &hl_path,
            payload.len() as u64,
            None,
            &sha,
            None,
        );
        assert!(matches!(
            hl_res,
            DuplicatePreQuarantineCheck::PrimaryChanged { .. }
        ));

        // 3. Primary content mutated -> PrimaryChanged
        let mut altered = payload.clone();
        altered[0] ^= 0xFF;
        fs::write(&p_path, &altered).unwrap();
        let mod_res = verify_primary_and_target_before_quarantine(
            &p_path,
            &t_path,
            payload.len() as u64,
            None,
            &sha,
            None,
        );
        assert!(matches!(
            mod_res,
            DuplicatePreQuarantineCheck::PrimaryChanged { .. }
        ));

        // 4. Primary deleted -> PrimaryChanged
        fs::remove_file(&p_path).unwrap();
        let del_res = verify_primary_and_target_before_quarantine(
            &p_path,
            &t_path,
            payload.len() as u64,
            None,
            &sha,
            None,
        );
        assert!(matches!(
            del_res,
            DuplicatePreQuarantineCheck::PrimaryChanged { .. }
        ));
    }

    #[test]
    fn real_disk_cancel_mid_stream_and_policy_serde_roundtrip() {
        // 1. Verify exact snake_case serde contract for all 5 DuplicateRetentionPolicy variants.
        let pairs = [
            (DuplicateRetentionPolicy::KeepOldest, "\"keep_oldest\""),
            (DuplicateRetentionPolicy::KeepNewest, "\"keep_newest\""),
            (
                DuplicateRetentionPolicy::KeepShortestPath,
                "\"keep_shortest_path\"",
            ),
            (
                DuplicateRetentionPolicy::KeepOutsideDownloads,
                "\"keep_outside_downloads\"",
            ),
            (DuplicateRetentionPolicy::Manual, "\"manual\""),
        ];
        for (variant, expected_json) in pairs {
            let encoded = serde_json::to_string(&variant).unwrap();
            assert_eq!(encoded, expected_json);
            let decoded: DuplicateRetentionPolicy = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, variant);
        }

        // 2. Real OS file reader: cancel mid-stream during 256 KiB chunked SHA-256 read.
        let dir = temp_test_dir("real_disk_cancel_stream");
        let _guard = TempDirGuard(dir.clone());
        let big = make_pattern_bytes(640 * 1024, 0x7E); // > 2 chunks of 256 KiB
        let f = dir.join("stream.bin");
        fs::write(&f, &big).unwrap();

        let token = CancelToken::new();
        let reader = OsDuplicateFileReader;
        let mut chunks_seen = 0usize;
        let res =
            reader.read_full_sha256(&f, Some(big.len() as u64), None, Some(&token), &mut |_| {
                chunks_seen += 1;
                if chunks_seen == 1 {
                    token.cancel();
                }
            });
        assert_eq!(res.unwrap_err(), DuplicateFileReadError::Cancelled);
        assert_eq!(chunks_seen, 1);

        // 3. Re-applying policy to a full report switches selection without re-hashing.
        let f2 = dir.join("sub").join("stream_copy.bin");
        fs::create_dir_all(f2.parent().unwrap()).unwrap();
        fs::write(&f2, &big).unwrap();
        let dir_label = dir.to_string_lossy().into_owned();
        let tree = walk_directory_tree(&dir, &dir_label, &WalkOptions::default()).unwrap();
        let env = test_env();
        let blacklist = ProtectedBlacklist::from_env(&env);
        let cfg = DuplicateDiscoveryConfig {
            min_file_bytes: MIN_DUPLICATE_MIN_FILE_BYTES,
            retention_policy: DuplicateRetentionPolicy::KeepShortestPath,
            ..Default::default()
        };
        let mut report = discover_duplicate_files(&tree, &env, &blacklist, &cfg).unwrap();
        assert_eq!(report.groups.len(), 1);
        assert!(report.selected_reclaimable_bytes > 0);

        apply_retention_policy_to_report(&mut report, DuplicateRetentionPolicy::Manual, &env);
        assert_eq!(report.retention_policy, DuplicateRetentionPolicy::Manual);
        assert_eq!(report.selected_reclaimable_bytes, 0);
        assert_eq!(report.groups[0].unselected_count(), 2);
        assert!(report.groups[0].wasted_physical_bytes > 0);
    }
}
