//! Deterministic dormant project build-artifact discovery (`ArtifactRoot`) over an already-scanned
//! in-memory [`DirectoryTree`] (zero secondary disk traversal).
//!
//! Implements `docs/specs/08-V1.6空间回收与软件治理规格.md §4.1–§4.3`:
//! - 5 ecosystems: `cargo` (`target`), `node` (`node_modules`, lockfile-aware), `dotnet`
//!   (`bin`/`obj`, project files only — never `.sln` alone), `gradle` (`build` with standard output
//!   subdirs), and `python` (`.venv`/`venv` with `pyvenv.cfg` + manifest, unchecked by default).
//! - Strict separation of regular file timestamps vs. directory timestamps (skipping artifact roots
//!   and `.git/objects`), plus conservative degradation to `ArtifactConfidence::Low` with
//!   `default_selected = false` on missing timestamps (`walker.rs:174`), missing file identities
//!   (`walker.rs:325–335`), future clock-skew anomalies (`> now + 1 day`), partial scan errors
//!   (`walk_errors > 0`), or insufficient USN coverage.
//! - Unified cross-ecosystem nested deduplication so inner artifact directories under any matched
//!   artifact root are folded into the outermost root without double-counting.
//! - Honest hard-link sharing flags when files with `hard_link_count > 1` (or
//!   `is_hardlink_duplicate`) exist inside an artifact root.
//! - **Safety invariant**: `ArtifactRoot` candidates are NEVER automatically mapped to
//!   `RiskLevel::Safe` and are intended exclusively for dual-mode honest quarantine in V1.6.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use core_mft::{DirectoryTree, NodeId, TreeNode};
use serde::{Deserialize, Serialize};

use crate::blacklist::{is_diskpulse_quarantine_path, ProtectedBlacklist};

/// Default minimum inactivity age in days before reporting a project artifact root (`Spec 08 §4.2`).
pub const DEFAULT_DORMANT_MIN_DAYS: u32 = 30;
/// Supported dormancy preset thresholds in days (`Spec 08 §4.2`).
pub const DORMANT_DAY_PRESETS: [u32; 7] = [7, 14, 30, 60, 90, 180, 365];
/// Default minimum deduplicated physical allocated bytes for an artifact root (1 MiB).
pub const DEFAULT_DORMANT_MIN_BYTES: u64 = 1024 * 1024;
/// Maximum tolerated positive clock skew for file modification timestamps (+1 day).
pub const MAX_FUTURE_CLOCK_SKEW_MS: i64 = 86_400_000;

const MS_PER_DAY: i64 = 86_400_000;

/// Standard honest warning emitted when an artifact root contains shared hard-linked files.
pub const SHARED_HARDLINK_WARNING: &str =
    "含硬链接共享文件（如 pnpm store），仅在全部引用移除后才彻底释放物理块。";

/// Supported project ecosystem for deterministic `ArtifactRoot` discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectEcosystem {
    Cargo,
    Node,
    Dotnet,
    Gradle,
    Python,
}

impl ProjectEcosystem {
    /// All 5 supported ecosystems in canonical order.
    pub const ALL: [Self; 5] = [
        Self::Cargo,
        Self::Node,
        Self::Dotnet,
        Self::Gradle,
        Self::Python,
    ];

    /// Human-readable display label.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Cargo => "Cargo (Rust)",
            Self::Node => "Node.js",
            Self::Dotnet => ".NET",
            Self::Gradle => "Gradle",
            Self::Python => "Python",
        }
    }
}

/// Confidence tier for both artifact recognition and project activity assessment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactConfidence {
    Low,
    Medium,
    High,
}

/// Source used to derive a project's last activity timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityTimeSource {
    /// Derived strictly from the maximum valid `modified_time_ms` of regular files.
    RegularFiles,
    /// No regular file had a valid timestamp; fell back to directory `modified_time_ms` only.
    DirectoryFallback,
    /// Neither regular files nor directories yielded a valid modification timestamp.
    Unavailable,
}

/// Explicit reason explaining why a project's `activity_confidence` was degraded to `Low`
/// (and `default_selected` forced to `false`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityDegradeReason {
    /// One or more regular files had missing/zero modification time (`walker.rs:174`).
    MissingFileMtime,
    /// No regular file had a valid modification time; fell back to directory timestamps only.
    DirectoryTimeFallbackOnly,
    /// Neither regular files nor directories yielded a valid modification timestamp.
    UnavailableActivityTime,
    /// One or more regular files lacked FRN/file identity (`walker.rs:325–335`).
    MissingFileIdentity,
    /// One or more timestamps exceeded `now + 1 day` clock-skew tolerance.
    FutureTimestampAnomaly,
    /// The underlying scan reported skipped I/O or permission errors (`walk_errors > 0`).
    PartialScanInaccessible,
    /// Caller reported insufficient USN Change Journal coverage for the volume.
    UsnCoverageInsufficient,
}

impl ActivityDegradeReason {
    /// Human-readable Chinese diagnostic note for UI tooltips and warnings.
    pub const fn description(self) -> &'static str {
        match self {
            Self::MissingFileMtime => "部分常规文件缺少有效修改时间（时间读取失败），已降级并取消默认勾选。",
            Self::DirectoryTimeFallbackOnly => {
                "项目内缺少有效常规文件修改时间，仅能参考目录时间戳，已降级并取消默认勾选。"
            }
            Self::UnavailableActivityTime => "无法获取项目有效修改时间，已降级并取消默认勾选。",
            Self::MissingFileIdentity => {
                "部分常规文件缺少文件身份标识（FRN），无法准确核验硬链接共享状态，已降级并取消默认勾选。"
            }
            Self::FutureTimestampAnomaly => {
                "检测到晚于当前系统时间超过 1 天的异常修改时间，已降级并取消默认勾选。"
            }
            Self::PartialScanInaccessible => {
                "底层扫描存在跳过或不可访问的目录/文件，已降级并取消默认勾选。"
            }
            Self::UsnCoverageInsufficient => {
                "当前卷 USN 变更日志覆盖不足，活跃度判断已降级并取消默认勾选。"
            }
        }
    }
}

/// Configuration for in-memory dormant project artifact discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DormantDiscoveryConfig {
    /// Minimum inactivity age in days (default: `30`).
    pub min_dormant_days: u32,
    /// Minimum deduplicated physical allocated bytes of the artifact root (default: `1 MiB`).
    pub min_bytes: u64,
    /// Optional ecosystem allowlist (`None` or empty means all 5 ecosystems).
    #[serde(default)]
    pub ecosystems: Option<Vec<ProjectEcosystem>>,
    /// Whether to include candidates whose activity time could not be determined.
    /// They are always marked `ArtifactConfidence::Low` with `default_selected = false`.
    pub include_unknown_activity: bool,
    /// Caller-supplied flag indicating USN Change Journal coverage is insufficient for this volume.
    pub usn_coverage_insufficient: bool,
    /// Optional reference wall-clock time (Unix epoch ms) for deterministic tests.
    pub now_unix_ms: Option<i64>,
}

impl Default for DormantDiscoveryConfig {
    fn default() -> Self {
        Self {
            min_dormant_days: DEFAULT_DORMANT_MIN_DAYS,
            min_bytes: DEFAULT_DORMANT_MIN_BYTES,
            ecosystems: None,
            include_unknown_activity: true,
            usn_coverage_insufficient: false,
            now_unix_ms: None,
        }
    }
}

/// Hard-link sharing accounting for an artifact root's subtree.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactHardlinkInfo {
    /// `true` when at least one file has `hard_link_count > 1` or `is_hardlink_duplicate == true`.
    pub has_shared_hardlinks: bool,
    /// Total file entries inside the artifact root participating in multi-link sharing.
    pub shared_hardlink_file_count: u64,
    /// Subset of shared entries whose `is_hardlink_duplicate` flag is `true` (credited `0` bytes).
    pub deduped_duplicate_count: u64,
    /// Physical allocated bytes of primary shared hard-link entries counted in this artifact root
    /// (removing only this directory will NOT reclaim those blocks while other links remain).
    pub primary_shared_allocated_bytes: u64,
    /// Regular files inside the artifact root missing FRN/file identity (`frn == None`).
    pub missing_identity_file_count: u64,
}

/// Project-level activity assessment derived strictly from the in-memory [`DirectoryTree`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectActivity {
    /// Effective last activity timestamp (Unix epoch ms), preferring regular files over directories.
    pub last_activity_ms: Option<i64>,
    /// Whole days elapsed since `last_activity_ms` (`None` if unavailable).
    pub days_since_activity: Option<u32>,
    /// Whether `last_activity_ms` came from regular files, directory fallback, or was unavailable.
    pub time_source: ActivityTimeSource,
    /// Maximum valid `modified_time_ms` observed among regular project files (excluding artifact
    /// roots and `.git/objects`), tracked separately from directory timestamps.
    pub latest_file_mtime_ms: Option<i64>,
    /// Maximum valid `modified_time_ms` observed among project directories (diagnostic comparison).
    pub latest_dir_mtime_ms: Option<i64>,
    /// Count of regular project files with valid timestamps.
    pub valid_file_count: u64,
    /// Count of regular project files with `modified_time_ms <= 0`.
    pub missing_mtime_file_count: u64,
    /// Count of regular project files with `modified_time_ms > now + 1 day`.
    pub future_mtime_file_count: u64,
    /// Count of regular project files missing FRN/file identity (`frn == None`).
    pub missing_identity_file_count: u64,
    /// Activity confidence (`High` only when no degrade reason is present).
    pub confidence: ArtifactConfidence,
    /// Sorted, deduplicated list of reasons that degraded `confidence` to `Low`.
    pub degrade_reasons: Vec<ActivityDegradeReason>,
}

/// Transparent recognition evidence for a single matched [`ArtifactRoot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactEvidence {
    /// Matched marker files/directories (e.g. `["Cargo.toml", "target/debug"]`).
    pub matched_markers: Vec<String>,
    /// For `ProjectEcosystem::Node`, whether a lockfile (`package-lock.json` / `pnpm-lock.yaml` /
    /// `yarn.lock`) was found beside `package.json`; `None` for other ecosystems.
    pub has_lockfile: Option<bool>,
    /// Number of inner artifact directories (same or different ecosystem) folded into this root.
    pub folded_nested_count: u32,
    /// Distinct ecosystems represented among folded nested artifact directories.
    pub folded_nested_ecosystems: Vec<ProjectEcosystem>,
}

/// A single deduplicated dormant project build-artifact directory.
///
/// **Safety boundary**: `ArtifactRoot` is intentionally NOT mapped to `RiskLevel::Safe`.
/// In V1.6 it may only be dispatched through the dual-mode honest quarantine flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRoot {
    /// Arena node ID of the artifact directory (e.g. `...\my-app\target`).
    pub node_id: NodeId,
    /// Arena node ID of the owning project root directory (e.g. `...\my-app`).
    pub project_root_id: NodeId,
    /// Canonical Windows path of the artifact directory.
    pub artifact_path: String,
    /// Canonical Windows path of the owning project root directory.
    pub project_root_path: String,
    /// Directory name of the artifact root (e.g. `target`, `node_modules`).
    pub artifact_name: String,
    /// Directory name of the owning project root (e.g. `my-app`).
    pub project_name: String,
    /// Detected ecosystem.
    pub ecosystem: ProjectEcosystem,
    /// FRN-deduplicated physical allocated bytes of the artifact subtree.
    pub allocated_bytes: u64,
    /// Deduplicated logical byte size of the artifact subtree.
    pub logical_bytes: u64,
    /// Unique file count inside the artifact subtree.
    pub file_count: u64,
    /// Subdirectory count inside the artifact subtree.
    pub dir_count: u64,
    /// Rule-level detection confidence (`High` or `Medium`).
    pub detection_confidence: ArtifactConfidence,
    /// Project-level activity assessment (with artifact-level identity & scan degradations merged).
    pub activity: ProjectActivity,
    /// Whether this candidate may be checked by default before caller-side overlays (ignore list,
    /// USN recent writes, Restart Manager lock checks).
    pub default_selected: bool,
    /// Hard-link sharing statistics for honest reclaim messaging.
    pub hardlinks: ArtifactHardlinkInfo,
    /// Transparent matching markers and nested-folding metadata.
    pub evidence: ArtifactEvidence,
    /// Human-readable warnings (lockfile absence, manual review, shared hard links, degradations).
    pub warnings: Vec<String>,
}

/// Aggregated result of running [`discover_dormant_artifacts`] on one scanned volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DormantDiscoveryReport {
    pub volume: String,
    pub now_unix_ms: i64,
    pub min_dormant_days: u32,
    pub min_bytes: u64,
    pub walk_errors: u64,
    pub artifacts: Vec<ArtifactRoot>,
    /// Sum of `allocated_bytes` across all returned (already nested-deduplicated) artifacts.
    pub total_allocated_bytes: u64,
    /// Sum of `allocated_bytes` across returned artifacts with `default_selected == true`.
    pub default_selected_allocated_bytes: u64,
    /// Total inner artifact directories folded across all returned artifacts.
    pub folded_nested_total: u32,
    /// Outermost matched artifacts excluded because `days_since_activity < min_dormant_days`.
    pub skipped_active_count: u32,
    /// Outermost matched artifacts excluded because `allocated_bytes < min_bytes`.
    pub skipped_below_min_bytes_count: u32,
    /// Outermost matched artifacts excluded by `config.ecosystems`.
    pub skipped_ecosystem_count: u32,
    /// Outermost matched artifacts excluded because `last_activity_ms` was `None` while
    /// `config.include_unknown_activity == false`.
    pub skipped_unknown_activity_count: u32,
}

#[derive(Debug, Clone)]
struct RawArtifactMatch {
    ecosystem: ProjectEcosystem,
    detection_confidence: ArtifactConfidence,
    rule_default_selected: bool,
    matched_markers: Vec<String>,
    has_lockfile: Option<bool>,
    rule_warning: Option<&'static str>,
}

#[derive(Debug, Clone)]
struct OutermostCandidate {
    node_id: NodeId,
    project_root_id: NodeId,
    artifact_path: String,
    project_root_path: String,
    raw: RawArtifactMatch,
}

#[derive(Debug, Default)]
struct ArtifactSubtreeScan {
    hardlinks: ArtifactHardlinkInfo,
    folded_nested_count: u32,
    folded_nested_ecosystems: BTreeSet<ProjectEcosystem>,
}

#[derive(Debug, Clone)]
struct BaseProjectActivity {
    latest_file_mtime_ms: Option<i64>,
    latest_dir_mtime_ms: Option<i64>,
    valid_file_count: u64,
    missing_mtime_file_count: u64,
    future_mtime_file_count: u64,
    missing_identity_file_count: u64,
}

/// Discovers dormant project build-artifact roots directly from an already-scanned in-memory
/// [`DirectoryTree`] without touching the filesystem.
pub fn discover_dormant_artifacts(
    tree: &DirectoryTree,
    blacklist: &ProtectedBlacklist,
    config: &DormantDiscoveryConfig,
) -> DormantDiscoveryReport {
    let now_ms = config.now_unix_ms.unwrap_or_else(current_unix_ms);
    let walk_errors = tree.stats().walk_errors;

    let mut report = DormantDiscoveryReport {
        volume: tree.volume().to_string(),
        now_unix_ms: now_ms,
        min_dormant_days: config.min_dormant_days,
        min_bytes: config.min_bytes,
        walk_errors,
        artifacts: Vec::new(),
        total_allocated_bytes: 0,
        default_selected_allocated_bytes: 0,
        folded_nested_total: 0,
        skipped_active_count: 0,
        skipped_below_min_bytes_count: 0,
        skipped_ecosystem_count: 0,
        skipped_unknown_activity_count: 0,
    };

    if tree.is_empty() {
        return report;
    }

    // Pass 1: Top-down traversal collecting outermost non-protected artifact roots across ALL 5
    // ecosystems first, so cross-ecosystem nesting (e.g. `target` containing `build` or
    // `node_modules`) is always folded cleanly before ecosystem/size/dormancy filtering.
    let candidates = collect_outermost_candidates(tree, blacklist);
    if candidates.is_empty() {
        return report;
    }

    let artifact_node_set: HashSet<NodeId> = candidates.iter().map(|c| c.node_id).collect();
    let ecosystem_filter: Option<HashSet<ProjectEcosystem>> = config
        .ecosystems
        .as_ref()
        .filter(|list| !list.is_empty())
        .map(|list| list.iter().copied().collect());

    let mut project_activity_cache: HashMap<NodeId, BaseProjectActivity> = HashMap::new();
    let max_valid_ts = now_ms.saturating_add(MAX_FUTURE_CLOCK_SKEW_MS);

    for cand in candidates {
        if let Some(ref allowed) = ecosystem_filter {
            if !allowed.contains(&cand.raw.ecosystem) {
                report.skipped_ecosystem_count = report.skipped_ecosystem_count.saturating_add(1);
                continue;
            }
        }

        let Some(artifact_node) = tree.get(cand.node_id) else {
            continue;
        };
        if artifact_node.allocated_bytes < config.min_bytes {
            report.skipped_below_min_bytes_count =
                report.skipped_below_min_bytes_count.saturating_add(1);
            continue;
        }

        let base_activity = project_activity_cache
            .entry(cand.project_root_id)
            .or_insert_with(|| {
                compute_project_activity(
                    tree,
                    cand.project_root_id,
                    &artifact_node_set,
                    blacklist,
                    max_valid_ts,
                )
            });

        let subtree_scan = scan_artifact_subtree(tree, cand.node_id);

        let activity = finalize_project_activity(
            base_activity,
            subtree_scan.hardlinks.missing_identity_file_count,
            walk_errors,
            config.usn_coverage_insufficient,
            now_ms,
        );

        match activity.days_since_activity {
            Some(days) if days < config.min_dormant_days => {
                report.skipped_active_count = report.skipped_active_count.saturating_add(1);
                continue;
            }
            None if !config.include_unknown_activity => {
                report.skipped_unknown_activity_count =
                    report.skipped_unknown_activity_count.saturating_add(1);
                continue;
            }
            _ => {}
        }

        let default_selected = cand.raw.rule_default_selected
            && activity.confidence == ArtifactConfidence::High
            && activity.degrade_reasons.is_empty()
            && activity
                .days_since_activity
                .is_some_and(|days| days >= config.min_dormant_days);

        let mut warnings = Vec::new();
        if let Some(w) = cand.raw.rule_warning {
            warnings.push(w.to_string());
        }
        if subtree_scan.hardlinks.has_shared_hardlinks {
            warnings.push(SHARED_HARDLINK_WARNING.to_string());
        }
        for reason in &activity.degrade_reasons {
            warnings.push(reason.description().to_string());
        }

        let project_name = tree
            .get(cand.project_root_id)
            .map(|n| n.name.clone())
            .unwrap_or_default();

        report.total_allocated_bytes = report
            .total_allocated_bytes
            .saturating_add(artifact_node.allocated_bytes);
        if default_selected {
            report.default_selected_allocated_bytes = report
                .default_selected_allocated_bytes
                .saturating_add(artifact_node.allocated_bytes);
        }
        report.folded_nested_total = report
            .folded_nested_total
            .saturating_add(subtree_scan.folded_nested_count);

        report.artifacts.push(ArtifactRoot {
            node_id: cand.node_id,
            project_root_id: cand.project_root_id,
            artifact_path: cand.artifact_path,
            project_root_path: cand.project_root_path,
            artifact_name: artifact_node.name.clone(),
            project_name,
            ecosystem: cand.raw.ecosystem,
            allocated_bytes: artifact_node.allocated_bytes,
            logical_bytes: artifact_node.logical_bytes,
            file_count: artifact_node.file_count,
            dir_count: artifact_node.dir_count,
            detection_confidence: cand.raw.detection_confidence,
            activity,
            default_selected,
            hardlinks: subtree_scan.hardlinks,
            evidence: ArtifactEvidence {
                matched_markers: cand.raw.matched_markers,
                has_lockfile: cand.raw.has_lockfile,
                folded_nested_count: subtree_scan.folded_nested_count,
                folded_nested_ecosystems: subtree_scan
                    .folded_nested_ecosystems
                    .into_iter()
                    .collect(),
            },
            warnings,
        });
    }

    report.artifacts.sort_by(|a, b| {
        b.allocated_bytes
            .cmp(&a.allocated_bytes)
            .then_with(|| {
                match (
                    a.activity.days_since_activity,
                    b.activity.days_since_activity,
                ) {
                    (Some(da), Some(db)) => db.cmp(&da),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                }
            })
            .then_with(|| {
                a.artifact_path
                    .to_ascii_lowercase()
                    .cmp(&b.artifact_path.to_ascii_lowercase())
            })
    });

    report
}

fn collect_outermost_candidates(
    tree: &DirectoryTree,
    blacklist: &ProtectedBlacklist,
) -> Vec<OutermostCandidate> {
    let mut candidates = Vec::new();
    let root_id = tree.root_id();
    let Some(root_node) = tree.get(root_id) else {
        return candidates;
    };
    if !root_node.is_dir {
        return candidates;
    }

    let mut stack: Vec<(NodeId, String)> = vec![(root_id, root_node.name.clone())];
    while let Some((dir_id, dir_path)) = stack.pop() {
        let mut child_dirs: Vec<(NodeId, String)> = Vec::new();
        for child_id in tree.children(dir_id) {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if !child.is_dir || is_skippable_dir(child) {
                continue;
            }

            let child_path = join_child_path(&dir_path, &child.name);
            if blacklist.is_protected_subtree_pruned(&child_path)
                || is_diskpulse_quarantine_path(&child_path)
            {
                continue;
            }
            if is_app_install_or_runtime_container(&child_path, &child.name) {
                continue;
            }

            if is_candidate_artifact_dir_name(&child.name) {
                if let Some(raw) = match_artifact_root(tree, child_id, dir_id, &child.name) {
                    if blacklist.check_delete_forbidden(&child_path).is_none()
                        && !is_non_workspace_appdata_artifact(tree, dir_id, &dir_path)
                    {
                        candidates.push(OutermostCandidate {
                            node_id: child_id,
                            project_root_id: dir_id,
                            artifact_path: child_path,
                            project_root_path: dir_path.clone(),
                            raw,
                        });
                        // Stop descending into matched artifact root so nested artifacts (same or
                        // cross-ecosystem) are folded cleanly in `scan_artifact_subtree`.
                        continue;
                    }
                }
            }

            child_dirs.push((child_id, child_path));
        }

        // Preserve deterministic pre-order regardless of stack reversal.
        for item in child_dirs.into_iter().rev() {
            stack.push(item);
        }
    }

    candidates
}

/// Excludes installed application directories, packaged Electron/Squirrel payloads, IDE extension
/// stores, embedded runtime caches, and binary bundles so installed software dependencies (e.g.
/// `AppData\Local\Programs\...\resources\app\node_modules`, `.cache\codex-runtimes\...\node_modules`,
/// `.workbuddy-ai\binaries\...\node_modules`) are never misclassified as dormant developer projects.
fn is_app_install_or_runtime_container(dir_path: &str, dir_name: &str) -> bool {
    let lower_name = dir_name.to_ascii_lowercase();
    if matches!(
        lower_name.as_str(),
        "extensions" | "binaries" | "squirreltemp" | "runtimes" | "codex-runtimes"
    ) || lower_name.ends_with("-runtimes")
        || lower_name.ends_with("_runtimes")
        || lower_name.ends_with("-runtime")
        || lower_name.ends_with("_runtime")
    {
        return true;
    }

    let norm = dir_path.replace('/', "\\").to_ascii_lowercase();
    let trimmed = norm.trim_end_matches('\\');

    // Exclude system-wide program installation and shared data roots on any drive.
    if trimmed.len() >= 3
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
        && trimmed.as_bytes()[2] == b'\\'
    {
        let after_drive = &trimmed[3..];
        if after_drive == "program files"
            || after_drive.starts_with("program files\\")
            || after_drive == "program files (x86)"
            || after_drive.starts_with("program files (x86)\\")
            || after_drive == "programdata"
            || after_drive.starts_with("programdata\\")
        {
            return true;
        }
    }

    // Exclude per-user installed apps (`AppData\Local\Programs`), Scoop installed packages
    // (`\scoop\apps`), packaged Electron apps (`resources\app`, `resources\app.asar.unpacked`),
    // and user dot-cache stores (`\.cache`).
    trimmed.contains(r"\appdata\local\programs")
        || trimmed.ends_with(r"\scoop\apps")
        || trimmed.contains(r"\scoop\apps\")
        || trimmed.ends_with(r"\resources\app")
        || trimmed.contains(r"\resources\app\")
        || trimmed.ends_with(r"\resources\app.asar.unpacked")
        || trimmed.contains(r"\resources\app.asar.unpacked\")
        || trimmed.ends_with(r"\.cache")
        || trimmed.contains(r"\.cache\")
}

/// For directories residing inside `AppData\Local` or `AppData\Roaming` (excluding `AppData\Local\Temp`),
/// require a `.git` workspace anchor on the project root (or its immediate parent) so internal app
/// caches/bundles that happen to contain a `package.json` + `node_modules` are never flagged as
/// dormant developer workspaces.
fn is_non_workspace_appdata_artifact(
    tree: &DirectoryTree,
    project_root_id: NodeId,
    project_root_path: &str,
) -> bool {
    let norm = project_root_path.replace('/', "\\").to_ascii_lowercase();
    let under_appdata = norm.contains(r"\appdata\local\")
        || norm.contains(r"\appdata\roaming\")
        || norm.contains(r"\appdata\locallow\");
    if !under_appdata {
        return false;
    }
    // Keep `AppData\Local\Temp` eligible (also used by sandbox/integration tests).
    if norm.contains(r"\appdata\local\temp\") || norm.ends_with(r"\appdata\local\temp") {
        return false;
    }
    !dir_or_parent_has_git(tree, project_root_id)
}

fn dir_or_parent_has_git(tree: &DirectoryTree, dir_id: NodeId) -> bool {
    let has_git_child = |id: NodeId| {
        tree.children(id).any(|cid| {
            tree.get(cid)
                .is_some_and(|n| !n.is_meta && n.name.eq_ignore_ascii_case(".git"))
        })
    };
    if has_git_child(dir_id) {
        return true;
    }
    if let Some(parent_id) = tree.get(dir_id).and_then(|n| n.parent) {
        if has_git_child(parent_id) {
            return true;
        }
    }
    false
}

#[inline]
fn is_skippable_dir(node: &TreeNode) -> bool {
    node.is_meta
        || node.is_cloud_placeholder
        || node.is_name_surrogate_reparse()
        // Fail-closed: if a directory is marked as a reparse point but its tag is unknown,
        // never traverse or classify it (aligned with `core-mft/src/walker.rs:167`).
        || (node.is_reparse_point && node.reparse_tag.is_none())
}

#[inline]
fn is_skippable_file_for_activity(node: &TreeNode) -> bool {
    node.is_meta
        || node.is_cloud_placeholder
        || node.is_name_surrogate_reparse()
        || (node.is_reparse_point && node.reparse_tag.is_none())
}

#[inline]
fn is_candidate_artifact_dir_name(name: &str) -> bool {
    match name.len() {
        3 => name.eq_ignore_ascii_case("bin") || name.eq_ignore_ascii_case("obj"),
        4 => name.eq_ignore_ascii_case("venv"),
        5 => name.eq_ignore_ascii_case("build") || name.eq_ignore_ascii_case(".venv"),
        6 => name.eq_ignore_ascii_case("target"),
        12 => name.eq_ignore_ascii_case("node_modules"),
        _ => false,
    }
}

fn match_artifact_root(
    tree: &DirectoryTree,
    artifact_id: NodeId,
    project_root_id: NodeId,
    artifact_name: &str,
) -> Option<RawArtifactMatch> {
    if artifact_name.eq_ignore_ascii_case("target") {
        let mut has_cargo_toml = false;
        for sib_id in tree.children(project_root_id) {
            let Some(sib) = tree.get(sib_id) else {
                continue;
            };
            if !sib.is_dir && !sib.is_meta && sib.name.eq_ignore_ascii_case("Cargo.toml") {
                has_cargo_toml = true;
                break;
            }
        }
        if !has_cargo_toml {
            return None;
        }
        let mut inner_marker: Option<&'static str> = None;
        for child_id in tree.children(artifact_id) {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if child.is_meta {
                continue;
            }
            if !child.is_dir && child.name.eq_ignore_ascii_case(".rustc_info.json") {
                inner_marker = Some("target/.rustc_info.json");
                break;
            }
            if child.is_dir && child.name.eq_ignore_ascii_case("debug") {
                inner_marker = Some("target/debug");
                break;
            }
            if child.is_dir && child.name.eq_ignore_ascii_case("release") {
                inner_marker = Some("target/release");
                break;
            }
            if !child.is_dir && child.name.eq_ignore_ascii_case("CACHEDIR.TAG") {
                inner_marker = Some("target/CACHEDIR.TAG");
                break;
            }
        }
        let inner = inner_marker?;
        return Some(RawArtifactMatch {
            ecosystem: ProjectEcosystem::Cargo,
            detection_confidence: ArtifactConfidence::High,
            rule_default_selected: true,
            matched_markers: vec!["Cargo.toml".to_string(), inner.to_string()],
            has_lockfile: None,
            rule_warning: None,
        });
    }

    if artifact_name.eq_ignore_ascii_case("node_modules") {
        let mut has_package_json = false;
        let mut lockfile_name: Option<&'static str> = None;
        for sib_id in tree.children(project_root_id) {
            let Some(sib) = tree.get(sib_id) else {
                continue;
            };
            if sib.is_dir || sib.is_meta {
                continue;
            }
            if sib.name.eq_ignore_ascii_case("package.json") {
                has_package_json = true;
            } else if lockfile_name.is_none() {
                if sib.name.eq_ignore_ascii_case("package-lock.json") {
                    lockfile_name = Some("package-lock.json");
                } else if sib.name.eq_ignore_ascii_case("pnpm-lock.yaml") {
                    lockfile_name = Some("pnpm-lock.yaml");
                } else if sib.name.eq_ignore_ascii_case("yarn.lock") {
                    lockfile_name = Some("yarn.lock");
                }
            }
        }
        if !has_package_json {
            return None;
        }
        let mut markers = vec!["package.json".to_string()];
        if let Some(lock) = lockfile_name {
            markers.push(lock.to_string());
            return Some(RawArtifactMatch {
                ecosystem: ProjectEcosystem::Node,
                detection_confidence: ArtifactConfidence::High,
                rule_default_selected: true,
                matched_markers: markers,
                has_lockfile: Some(true),
                rule_warning: None,
            });
        }
        return Some(RawArtifactMatch {
            ecosystem: ProjectEcosystem::Node,
            detection_confidence: ArtifactConfidence::Medium,
            rule_default_selected: false,
            matched_markers: markers,
            has_lockfile: Some(false),
            rule_warning: Some(
                "未检测到锁文件（package-lock.json / pnpm-lock.yaml / yarn.lock），可能含本地修改或重装版本漂移，请人工确认后勾选。",
            ),
        });
    }

    if artifact_name.eq_ignore_ascii_case("bin") || artifact_name.eq_ignore_ascii_case("obj") {
        // Strictly require a `.csproj` / `.fsproj` / `.vbproj` project file — `.sln` alone is
        // explicitly insufficient (`Spec 08 §4.1`).
        let mut proj_file: Option<String> = None;
        for sib_id in tree.children(project_root_id) {
            let Some(sib) = tree.get(sib_id) else {
                continue;
            };
            if sib.is_dir || sib.is_meta {
                continue;
            }
            if is_dotnet_project_file(&sib.name) {
                proj_file = Some(sib.name.clone());
                break;
            }
        }
        let proj = proj_file?;
        return Some(RawArtifactMatch {
            ecosystem: ProjectEcosystem::Dotnet,
            detection_confidence: ArtifactConfidence::High,
            rule_default_selected: true,
            matched_markers: vec![proj],
            has_lockfile: None,
            rule_warning: None,
        });
    }

    if artifact_name.eq_ignore_ascii_case("build") {
        let mut gradle_file: Option<&'static str> = None;
        for sib_id in tree.children(project_root_id) {
            let Some(sib) = tree.get(sib_id) else {
                continue;
            };
            if sib.is_dir || sib.is_meta {
                continue;
            }
            if sib.name.eq_ignore_ascii_case("build.gradle") {
                gradle_file = Some("build.gradle");
                break;
            }
            if sib.name.eq_ignore_ascii_case("build.gradle.kts") {
                gradle_file = Some("build.gradle.kts");
                break;
            }
        }
        let gf = gradle_file?;
        let mut output_subdir: Option<&'static str> = None;
        for child_id in tree.children(artifact_id) {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if !child.is_dir || child.is_meta {
                continue;
            }
            for expected in ["classes", "libs", "tmp", "intermediates", "generated"] {
                if child.name.eq_ignore_ascii_case(expected) {
                    output_subdir = Some(expected);
                    break;
                }
            }
            if output_subdir.is_some() {
                break;
            }
        }
        let sub = output_subdir?;
        return Some(RawArtifactMatch {
            ecosystem: ProjectEcosystem::Gradle,
            detection_confidence: ArtifactConfidence::Medium,
            rule_default_selected: false,
            matched_markers: vec![gf.to_string(), format!("build/{sub}")],
            has_lockfile: None,
            rule_warning: Some("Gradle build 目录可能含自定义发布资产，请核对后手动勾选。"),
        });
    }

    if artifact_name.eq_ignore_ascii_case(".venv") || artifact_name.eq_ignore_ascii_case("venv") {
        let mut has_pyvenv_cfg = false;
        for child_id in tree.children(artifact_id) {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if !child.is_dir && !child.is_meta && child.name.eq_ignore_ascii_case("pyvenv.cfg") {
                has_pyvenv_cfg = true;
                break;
            }
        }
        if !has_pyvenv_cfg {
            return None;
        }
        let mut manifest: Option<&'static str> = None;
        for sib_id in tree.children(project_root_id) {
            let Some(sib) = tree.get(sib_id) else {
                continue;
            };
            if sib.is_dir || sib.is_meta {
                continue;
            }
            for expected in ["pyproject.toml", "requirements.txt", "setup.py", "Pipfile"] {
                if sib.name.eq_ignore_ascii_case(expected) {
                    manifest = Some(expected);
                    break;
                }
            }
            if manifest.is_some() {
                break;
            }
        }
        let mf = manifest?;
        return Some(RawArtifactMatch {
            ecosystem: ProjectEcosystem::Python,
            detection_confidence: ArtifactConfidence::Medium,
            rule_default_selected: false,
            matched_markers: vec![mf.to_string(), format!("{artifact_name}/pyvenv.cfg")],
            has_lockfile: None,
            rule_warning: Some("Python 虚拟环境需单独勾选，清理前请确认可按项目清单重建。"),
        });
    }

    None
}

#[inline]
fn is_dotnet_project_file(name: &str) -> bool {
    // `.csproj`, `.fsproj`, `.vbproj` are all 7 ASCII bytes; require a non-empty stem.
    if name.len() <= 7 {
        return false;
    }
    let Some(suffix) = name.get(name.len() - 7..) else {
        return false;
    };
    suffix.eq_ignore_ascii_case(".csproj")
        || suffix.eq_ignore_ascii_case(".fsproj")
        || suffix.eq_ignore_ascii_case(".vbproj")
}

fn scan_artifact_subtree(tree: &DirectoryTree, artifact_id: NodeId) -> ArtifactSubtreeScan {
    let mut scan = ArtifactSubtreeScan::default();
    let mut stack: Vec<NodeId> = vec![artifact_id];

    while let Some(dir_id) = stack.pop() {
        for child_id in tree.children(dir_id) {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if child.is_dir {
                if is_skippable_dir(child) {
                    continue;
                }
                if is_candidate_artifact_dir_name(&child.name) {
                    if let Some(nested) = match_artifact_root(tree, child_id, dir_id, &child.name) {
                        scan.folded_nested_count = scan.folded_nested_count.saturating_add(1);
                        scan.folded_nested_ecosystems.insert(nested.ecosystem);
                    }
                }
                stack.push(child_id);
            } else {
                if is_skippable_file_for_activity(child) {
                    continue;
                }
                if child.frn.is_none() {
                    scan.hardlinks.missing_identity_file_count =
                        scan.hardlinks.missing_identity_file_count.saturating_add(1);
                }
                if child.hard_link_count > 1 || child.is_hardlink_duplicate {
                    scan.hardlinks.has_shared_hardlinks = true;
                    scan.hardlinks.shared_hardlink_file_count =
                        scan.hardlinks.shared_hardlink_file_count.saturating_add(1);
                    if child.is_hardlink_duplicate {
                        scan.hardlinks.deduped_duplicate_count =
                            scan.hardlinks.deduped_duplicate_count.saturating_add(1);
                    } else {
                        scan.hardlinks.primary_shared_allocated_bytes = scan
                            .hardlinks
                            .primary_shared_allocated_bytes
                            .saturating_add(child.own_allocated_bytes);
                    }
                }
            }
        }
    }

    scan
}

fn compute_project_activity(
    tree: &DirectoryTree,
    project_root_id: NodeId,
    artifact_node_set: &HashSet<NodeId>,
    blacklist: &ProtectedBlacklist,
    max_valid_ts: i64,
) -> BaseProjectActivity {
    let mut acc = BaseProjectActivity {
        latest_file_mtime_ms: None,
        latest_dir_mtime_ms: None,
        valid_file_count: 0,
        missing_mtime_file_count: 0,
        future_mtime_file_count: 0,
        missing_identity_file_count: 0,
    };

    let Some(root_node) = tree.get(project_root_id) else {
        return acc;
    };
    record_dir_timestamp(&mut acc, root_node.modified_time_ms, max_valid_ts);

    let root_path = tree.full_path(project_root_id);
    // Stack item: `(dir_id, dir_path, is_direct_git_dir)`.
    let mut stack: Vec<(NodeId, String, bool)> = vec![(project_root_id, root_path, false)];

    while let Some((dir_id, dir_path, is_git_dir)) = stack.pop() {
        for child_id in tree.children(dir_id) {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if child.is_dir {
                if is_skippable_dir(child) {
                    continue;
                }
                if artifact_node_set.contains(&child_id) {
                    continue;
                }
                if is_git_dir && child.name.eq_ignore_ascii_case("objects") {
                    continue;
                }
                let child_path = join_child_path(&dir_path, &child.name);
                if blacklist.is_protected_subtree_pruned(&child_path) {
                    continue;
                }
                record_dir_timestamp(&mut acc, child.modified_time_ms, max_valid_ts);
                let child_is_git = !is_git_dir && child.name.eq_ignore_ascii_case(".git");
                stack.push((child_id, child_path, child_is_git));
            } else {
                if is_skippable_file_for_activity(child) {
                    continue;
                }
                if child.frn.is_none() {
                    acc.missing_identity_file_count =
                        acc.missing_identity_file_count.saturating_add(1);
                }
                let ts = child.modified_time_ms;
                if ts <= 0 {
                    acc.missing_mtime_file_count = acc.missing_mtime_file_count.saturating_add(1);
                } else if ts > max_valid_ts {
                    acc.future_mtime_file_count = acc.future_mtime_file_count.saturating_add(1);
                } else {
                    acc.valid_file_count = acc.valid_file_count.saturating_add(1);
                    acc.latest_file_mtime_ms = Some(match acc.latest_file_mtime_ms {
                        Some(prev) => prev.max(ts),
                        None => ts,
                    });
                }
            }
        }
    }

    acc
}

#[inline]
fn record_dir_timestamp(acc: &mut BaseProjectActivity, ts: i64, max_valid_ts: i64) {
    if ts > 0 && ts <= max_valid_ts {
        acc.latest_dir_mtime_ms = Some(match acc.latest_dir_mtime_ms {
            Some(prev) => prev.max(ts),
            None => ts,
        });
    }
}

fn finalize_project_activity(
    base: &BaseProjectActivity,
    artifact_missing_identity_files: u64,
    walk_errors: u64,
    usn_coverage_insufficient: bool,
    now_ms: i64,
) -> ProjectActivity {
    let mut reasons = BTreeSet::new();

    if base.missing_mtime_file_count > 0 {
        reasons.insert(ActivityDegradeReason::MissingFileMtime);
    }
    if base.future_mtime_file_count > 0 {
        reasons.insert(ActivityDegradeReason::FutureTimestampAnomaly);
    }
    if base.missing_identity_file_count > 0 || artifact_missing_identity_files > 0 {
        reasons.insert(ActivityDegradeReason::MissingFileIdentity);
    }
    if walk_errors > 0 {
        reasons.insert(ActivityDegradeReason::PartialScanInaccessible);
    }
    if usn_coverage_insufficient {
        reasons.insert(ActivityDegradeReason::UsnCoverageInsufficient);
    }

    let (last_activity_ms, time_source) = if let Some(file_ts) = base.latest_file_mtime_ms {
        (Some(file_ts), ActivityTimeSource::RegularFiles)
    } else if let Some(dir_ts) = base.latest_dir_mtime_ms {
        reasons.insert(ActivityDegradeReason::DirectoryTimeFallbackOnly);
        (Some(dir_ts), ActivityTimeSource::DirectoryFallback)
    } else {
        reasons.insert(ActivityDegradeReason::UnavailableActivityTime);
        (None, ActivityTimeSource::Unavailable)
    };

    let days_since_activity = last_activity_ms.map(|ts| {
        let elapsed = now_ms.saturating_sub(ts).max(0);
        u32::try_from(elapsed / MS_PER_DAY).unwrap_or(u32::MAX)
    });

    let confidence = if reasons.is_empty() {
        ArtifactConfidence::High
    } else {
        ArtifactConfidence::Low
    };

    ProjectActivity {
        last_activity_ms,
        days_since_activity,
        time_source,
        latest_file_mtime_ms: base.latest_file_mtime_ms,
        latest_dir_mtime_ms: base.latest_dir_mtime_ms,
        valid_file_count: base.valid_file_count,
        missing_mtime_file_count: base.missing_mtime_file_count,
        future_mtime_file_count: base.future_mtime_file_count,
        missing_identity_file_count: base.missing_identity_file_count,
        confidence,
        degrade_reasons: reasons.into_iter().collect(),
    }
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
fn current_unix_ms() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(dur) => i64::try_from(dur.as_millis()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}
