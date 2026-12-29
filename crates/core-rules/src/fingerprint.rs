use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use core_mft::{DirectoryTree, NodeId, TreeNode};
use core_protocol::normalize_path_for_hash;
use serde::{Deserialize, Serialize};

use crate::blacklist::ProtectedBlacklist;
use crate::schema::{RiskLevel, RuleAction, RuleCategory, RuleExplain};

/// Default minimum total size for AI model weight directories (1 MiB).
pub const DEFAULT_AI_WEIGHTS_MIN_BYTES: u64 = 1024 * 1024;
/// Default strict lower bound (%) for AI model weight ratio (`> 70%`).
pub const DEFAULT_AI_WEIGHTS_MIN_RATIO_PCT: u8 = 70;
/// Default minimum total size for Logs & Crash Dumps fingerprint (50 MiB).
pub const DEFAULT_LOGS_MIN_BYTES: u64 = 50 * 1024 * 1024;
/// Default strict lower bound (%) for Logs & Crash Dumps ratio (`> 85%`).
pub const DEFAULT_LOGS_MIN_RATIO_PCT: u8 = 85;
/// Default minimum distinct Chromium/Electron sibling cache markers.
pub const DEFAULT_CHROMIUM_MIN_MARKERS: usize = 2;
/// Minimum age (30 days) before an incomplete download placeholder is flagged as high-confidence stale.
pub const DEFAULT_STALE_DOWNLOAD_MIN_AGE_DAYS: i64 = 30;
/// Minimum size (10 MiB) for a stale incomplete download placeholder file.
pub const DEFAULT_STALE_DOWNLOAD_MIN_BYTES: u64 = 10 * 1024 * 1024;
/// Minimum direct image frame count for video frame sequence intermediate directories.
pub const DEFAULT_VIDEO_SEQUENCE_MIN_FILES: u64 = 500;
/// Minimum total bytes (100 MiB) for video frame sequence directories.
pub const DEFAULT_VIDEO_SEQUENCE_MIN_BYTES: u64 = 100 * 1024 * 1024;
/// Minimum size (200 MiB) for oversized `.pdb` debug symbol files.
pub const DEFAULT_OVERSIZED_PDB_MIN_BYTES: u64 = 200 * 1024 * 1024;

/// Generic structural fingerprint categories (V1 core 3 + non-system data-drive extensions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FingerprintKind {
    /// Chromium / Electron sibling cache cluster (`Cache_Data`, `Code Cache`, `GPUCache`, `DawnCache`)
    /// strictly avoiding `User/settings.json` and credential databases -> 🟢 `Safe`.
    ChromiumElectronCache,
    /// Directory dominated by `.gguf` / `.safetensors` / `.ckpt` / `.onnx` / `.pth` (`> 70%`)
    /// or Ollama `blobs/sha256-*` model store -> 🟠 `Migrate` (never marked as `Safe`).
    AiModelWeights,
    /// Directory dominated by `.log` / `.dmp` / `.tmp` (`> 85%`) and exceeding volume threshold
    /// -> 🟢 `Safe`.
    LogsAndCrashDumps,
    /// Stale incomplete download placeholder (`*.baiduyun.p.downloading`, `*.crdownload`,
    /// `*.part`, `*.aria2`) untouched for > 30 days -> 🟢 `Safe`.
    StaleIncompleteDownloads,
    /// Video rendering / export intermediate image frame sequence (`>= 500` frames, `> 85%`
    /// image bytes, `>= 100 MiB`) -> 🟠 `Migrate` (confirm export finished before cleanup).
    VideoFrameSequence,
    /// Custom/Scoop/non-system-drive developer & tool caches (`.gocache*`, `.system-test`,
    /// `*.worktrees`, Scoop `vscode\data\user-data\CachedExtensionVSIXs`, `nodejs*\cache`,
    /// multi-version `ms-playwright`, Unity project `Library` / `Library\PackageCache`,
    /// oversized `.pdb` symbols).
    WorkspaceTempAndCaches,
}

/// Configurable thresholds for the 3 generic structural fingerprints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FingerprintConfig {
    /// Minimum number of distinct Chromium/Electron cache markers required to trigger.
    pub chromium_min_sibling_markers: usize,
    /// Strict percentage lower bound (`matched_bytes / total_bytes > pct%`) for AI weights.
    pub ai_weights_min_ratio_pct: u8,
    /// Minimum directory bytes required before AI model weights fingerprint fires.
    pub ai_weights_min_bytes: u64,
    /// Strict percentage lower bound (`matched_bytes / total_bytes > pct%`) for logs/dumps.
    pub logs_min_ratio_pct: u8,
    /// Minimum directory bytes required before logs/crash dumps fingerprint fires.
    pub logs_min_bytes: u64,
}

impl Default for FingerprintConfig {
    fn default() -> Self {
        Self {
            chromium_min_sibling_markers: DEFAULT_CHROMIUM_MIN_MARKERS,
            ai_weights_min_ratio_pct: DEFAULT_AI_WEIGHTS_MIN_RATIO_PCT,
            ai_weights_min_bytes: DEFAULT_AI_WEIGHTS_MIN_BYTES,
            logs_min_ratio_pct: DEFAULT_LOGS_MIN_RATIO_PCT,
            logs_min_bytes: DEFAULT_LOGS_MIN_BYTES,
        }
    }
}

/// Transparent diagnostic evidence explaining why a structural fingerprint matched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FingerprintEvidence {
    /// Chromium marker directory names observed (e.g. `["Cache_Data", "Code Cache", "GPUCache"]`).
    pub matched_markers: Vec<String>,
    /// Matched byte ratio expressed in basis points (`0..=10_000`, e.g. `8750` == `87.50%`).
    pub matched_ratio_bps: u16,
    /// Effective bytes contributed by matching files in the directory subtree.
    pub matched_bytes: u64,
    /// Total effective bytes in the directory subtree.
    pub total_bytes: u64,
    /// Number of primary files contributing to the fingerprint match.
    pub matched_file_count: u64,
}

/// Result of matching one of the 3 generic structural fingerprints on a directory node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FingerprintMatch {
    pub kind: FingerprintKind,
    pub category: RuleCategory,
    pub risk_level: RiskLevel,
    pub name: String,
    pub explain: RuleExplain,
    pub actions: Vec<RuleAction>,
    pub evidence: FingerprintEvidence,
}

/// Bottom-up rollup computed in O(N) over a [`DirectoryTree`] flat arena.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SubtreeRollup {
    pub total_bytes: u64,
    pub ai_weight_bytes: u64,
    pub ai_weight_files: u64,
    pub log_dump_bytes: u64,
    pub log_dump_files: u64,
    pub has_sensitive_marker: bool,
    pub has_user_or_project_data: bool,
    pub has_yaml_claimed: bool,
}

/// Computes O(N) bottom-up subtree rollups for every node in `tree`.
///
/// If `exclude_subtree_mask` is provided and `exclude_subtree_mask[id]` is `true`, that node's
/// subtree is already claimed by a curated YAML rule: its REAL `total_bytes`, sensitive markers,
/// and `has_yaml_claimed` flag are still bubbled up to ancestors (preventing false ratio inflation
/// on parent directories such as `.ollama`), while its `ai_weight_bytes` / `log_dump_bytes` are
/// NOT attributed to ancestors.
pub(crate) fn compute_tree_rollups(
    tree: &DirectoryTree,
    exclude_subtree_mask: Option<&[bool]>,
) -> Vec<SubtreeRollup> {
    let len = tree.len();
    let mut rollups = vec![SubtreeRollup::default(); len];
    if len == 0 {
        return rollups;
    }

    // Build explicit pre-order sequence iteratively so reverse iteration is guaranteed post-order
    // regardless of arena insertion order.
    let order: Vec<NodeId> = tree.iter_preorder().map(|(id, _)| id).collect();

    for &id in order.iter().rev() {
        let Some(node) = tree.get(id) else {
            continue;
        };

        let is_claimed = exclude_subtree_mask.is_some_and(|mask| mask[id.index()]);

        let mut acc = rollups[id.index()];
        if is_claimed {
            acc.has_yaml_claimed = true;
        }
        if node.is_dir {
            if is_sensitive_dir_name(&node.name) || has_user_settings_json(tree, id) {
                acc.has_sensitive_marker = true;
            }
            if is_user_or_project_dir_name(&node.name) {
                acc.has_user_or_project_data = true;
            }
        } else {
            if is_sensitive_file_name(&node.name) {
                acc.has_sensitive_marker = true;
            }
            if is_user_or_project_file_name(&node.name) {
                acc.has_user_or_project_data = true;
            }
            let bytes = effective_file_bytes(node);
            if bytes > 0 {
                acc.total_bytes = acc.total_bytes.saturating_add(bytes);
                if !is_claimed {
                    if is_ai_weight_extension(&node.name) {
                        acc.ai_weight_bytes = acc.ai_weight_bytes.saturating_add(bytes);
                        acc.ai_weight_files = acc.ai_weight_files.saturating_add(1);
                    } else if is_log_or_dump_extension(&node.name) {
                        acc.log_dump_bytes = acc.log_dump_bytes.saturating_add(bytes);
                        acc.log_dump_files = acc.log_dump_files.saturating_add(1);
                    }
                }
            }
        }

        rollups[id.index()] = acc;

        if let Some(parent_id) = node.parent {
            let p = &mut rollups[parent_id.index()];
            // Always preserve real total_bytes and protective markers in ancestor rollups so
            // YAML-claimed subtrees (e.g. `.ollama\models`) can never be zeroed out to inflate
            // a sibling log file's ratio in the parent directory.
            p.total_bytes = p.total_bytes.saturating_add(acc.total_bytes);
            p.has_sensitive_marker |= acc.has_sensitive_marker;
            p.has_user_or_project_data |= acc.has_user_or_project_data;
            p.has_yaml_claimed |= acc.has_yaml_claimed;
            if !is_claimed {
                p.ai_weight_bytes = p.ai_weight_bytes.saturating_add(acc.ai_weight_bytes);
                p.ai_weight_files = p.ai_weight_files.saturating_add(acc.ai_weight_files);
                p.log_dump_bytes = p.log_dump_bytes.saturating_add(acc.log_dump_bytes);
                p.log_dump_files = p.log_dump_files.saturating_add(acc.log_dump_files);
            }
        }
    }

    rollups
}

/// Evaluates the 3 generic structural fingerprints for a single directory node.
pub fn detect_fingerprint_for_node(
    tree: &DirectoryTree,
    node_id: NodeId,
    blacklist: &ProtectedBlacklist,
    config: &FingerprintConfig,
) -> Option<FingerprintMatch> {
    let node = tree.get(node_id)?;
    if !node.is_dir || node.parent.is_none() || node.is_name_surrogate_reparse() {
        return None;
    }

    let full_path = tree.full_path(node_id);
    if blacklist.is_fingerprint_excluded(&full_path) {
        return None;
    }

    let rollup = compute_single_subtree_rollup(tree, node_id);
    evaluate_node_with_rollup(tree, node_id, rollup, None, config)
}

/// Evaluates the 3 generic structural fingerprints across the entire [`DirectoryTree`] in O(N).
///
/// Suppresses redundant nested fingerprint matches under an already-matched directory of the
/// same or covering fingerprint so callers get a clean, non-double-counted result set.
pub fn detect_fingerprints_in_tree(
    tree: &DirectoryTree,
    blacklist: &ProtectedBlacklist,
    config: &FingerprintConfig,
) -> HashMap<NodeId, FingerprintMatch> {
    let rollups = compute_tree_rollups(tree, None);
    let mut matches = HashMap::new();
    if tree.is_empty() {
        return matches;
    }

    // Iterative top-down traversal: when a directory matches a fingerprint, skip descending
    // into its subtree to avoid double-reporting inner subdirectories.
    let mut stack = vec![tree.root_id()];
    while let Some(id) = stack.pop() {
        let Some(node) = tree.get(id) else {
            continue;
        };
        if !node.is_dir || node.is_name_surrogate_reparse() {
            continue;
        }

        if node.parent.is_some() {
            let full_path = tree.full_path(id);
            if blacklist.is_fingerprint_excluded(&full_path) {
                // Still traverse structural roots (like `C:\Users`, `%LOCALAPPDATA%`) so their
                // child app folders are inspected, but skip protected OS/cloud/WSL subtrees.
                if blacklist.is_protected_subtree_pruned(&full_path) {
                    continue;
                }
            } else if let Some(fp) =
                evaluate_node_with_rollup(tree, id, rollups[id.index()], Some(&rollups), config)
            {
                matches.insert(id, fp);
                continue;
            }
        }

        for child_id in tree.children(id) {
            if tree.get(child_id).is_some_and(|c| c.is_dir) {
                stack.push(child_id);
            }
        }
    }

    matches
}

pub(crate) fn evaluate_node_with_rollup(
    tree: &DirectoryTree,
    node_id: NodeId,
    rollup: SubtreeRollup,
    all_rollups: Option<&[SubtreeRollup]>,
    config: &FingerprintConfig,
) -> Option<FingerprintMatch> {
    // 1. Chromium / Electron cache structural fingerprint (strictly avoids settings & credentials
    //    and never swallows an ancestor of a YAML-claimed subtree).
    if !rollup.has_yaml_claimed {
        if let Some(chromium) = detect_chromium_electron_cache(tree, node_id, rollup, config) {
            return Some(chromium);
        }
    }

    // 1b. Unity project-level `Library` and `Library\PackageCache` structural caches -> 🟠 Migrate
    //     (evaluated BEFORE `detect_ai_model_weights` so Unity ML-Agents/Sentis projects with cached
    //     `.onnx` models in `Library` are never misclassified as Junction-movable `AIModels`, and
    //     before Chromium's generic `has_sensitive_marker` guard because real Unity UPM packages
    //     legitimately contain `Extensions/` or `settings.json`).
    if !rollup.has_yaml_claimed && rollup.total_bytes > 0 {
        if let Some(node) = tree.get(node_id) {
            if node.name.eq_ignore_ascii_case("library")
                || node.name.eq_ignore_ascii_case("packagecache")
            {
                if let Some(unity_hit) =
                    detect_unity_project_library_cache(tree, node_id, node, rollup)
                {
                    return Some(unity_hit);
                }
            }
        }
    }

    // 2. Local AI model weights fingerprint (> 70% or Ollama blobs/sha256-* -> 🟠 Migrate, NEVER Safe).
    if let Some(ai_weights) = detect_ai_model_weights(tree, node_id, rollup, config) {
        return Some(ai_weights);
    }

    // 3. Non-system / Scoop / developer workspace caches & worktrees (cross-drive structural hits).
    if !rollup.has_yaml_claimed {
        if let Some(ws) = detect_workspace_or_custom_cache_dir(tree, node_id, rollup) {
            return Some(ws);
        }
    }

    // 4. Video rendering / export intermediate frame sequence (`>= 500` frames -> 🟠 Migrate).
    if !rollup.has_yaml_claimed {
        if let Some(seq) = detect_video_frame_sequence(tree, node_id, rollup) {
            return Some(seq);
        }
    }

    // 5. Logs & crash dumps fingerprint (> 85% + volume threshold -> 🟢 Safe, deepest-tight match
    //    and strictly guarded against user/project/YAML-claimed subtrees).
    if let Some(logs) = detect_logs_and_dumps(tree, node_id, rollup, all_rollups, config) {
        return Some(logs);
    }

    None
}

/// Zero-allocation fast prefilter for [`detect_file_fingerprint`] used on the hot Pass 3 loop
/// across million-file volumes so 99.9%+ non-candidate files skip `file_path` heap allocation and
/// `ProtectedBlacklist::is_fingerprint_excluded` canonicalization.
#[inline]
pub(crate) fn is_file_fingerprint_candidate(node: &TreeNode) -> bool {
    if node.is_dir || node.is_meta || node.is_hardlink_duplicate || node.is_cloud_placeholder {
        return false;
    }
    let bytes = effective_file_bytes(node);
    if bytes == 0 {
        return false;
    }
    let name = node.name.as_str();
    if ends_with_ascii_ci(name, ".zip") {
        return true;
    }
    if ends_with_ascii_ci(name, ".pdb") {
        return bytes >= DEFAULT_OVERSIZED_PDB_MIN_BYTES;
    }
    if bytes >= DEFAULT_STALE_DOWNLOAD_MIN_BYTES
        && node.modified_time_ms > 0
        && (ends_with_ascii_ci(name, ".baiduyun.p.downloading")
            || ends_with_ascii_ci(name, ".crdownload")
            || ends_with_ascii_ci(name, ".part")
            || ends_with_ascii_ci(name, ".aria2"))
    {
        return true;
    }
    false
}

#[inline]
fn ends_with_ascii_ci(haystack: &str, suffix_ascii_lower: &str) -> bool {
    let hb = haystack.as_bytes();
    let sb = suffix_ascii_lower.as_bytes();
    hb.len() >= sb.len() && hb[hb.len() - sb.len()..].eq_ignore_ascii_case(sb)
}

/// Evaluates file-level structural fingerprints for high-value non-system-drive targets:
/// 1. Stale incomplete download placeholders (`*.baiduyun.p.downloading`, `*.crdownload`,
///    `*.part`, `*.aria2`) untouched for `>= 30` days and `>= 10 MiB` -> 🟢 `Safe`.
/// 2. Oversized `.pdb` debug symbol files (`>= 200 MiB`, e.g. `mongod.pdb`) -> 🟠 `Migrate`.
/// 3. JetBrains downloaded plugin zip archives (`JetBrains\*\plugins\*.zip`) -> 🟢 `Safe`.
pub(crate) fn detect_file_fingerprint(
    node: &TreeNode,
    full_path: &str,
    now_unix_ms: Option<i64>,
) -> Option<FingerprintMatch> {
    if node.is_dir || node.is_meta || node.is_hardlink_duplicate || node.is_cloud_placeholder {
        return None;
    }
    let bytes = effective_file_bytes(node);
    if bytes == 0 {
        return None;
    }
    let lower_name = node.name.to_ascii_lowercase();

    // 1. Stale incomplete download placeholder (> 30 days & >= 10 MiB).
    let stale_download_ext = if lower_name.ends_with(".baiduyun.p.downloading") {
        Some(".baiduyun.p.downloading")
    } else if lower_name.ends_with(".crdownload") {
        Some(".crdownload")
    } else if lower_name.ends_with(".part") {
        Some(".part")
    } else if lower_name.ends_with(".aria2") {
        Some(".aria2")
    } else {
        None
    };
    if let Some(marker) = stale_download_ext {
        if bytes >= DEFAULT_STALE_DOWNLOAD_MIN_BYTES && node.modified_time_ms > 0 {
            let now_ms = now_unix_ms.unwrap_or_else(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0)
            });
            let age_days = now_ms.saturating_sub(node.modified_time_ms) / 86_400_000;
            if age_days >= DEFAULT_STALE_DOWNLOAD_MIN_AGE_DAYS {
                return Some(FingerprintMatch {
                    kind: FingerprintKind::StaleIncompleteDownloads,
                    category: RuleCategory::Office,
                    risk_level: RiskLevel::Safe,
                    name: "陈旧未完成下载占位文件（结构指纹）".to_string(),
                    explain: RuleExplain {
                        summary: format!(
                            "检测到已超过 {age_days} 天未更新的未完成下载临时占位文件（{marker}），大概率为中断/废弃下载残留。"
                        ),
                        impact: "移入隔离区清理不会影响已完成文件；若仍需断点续传请勿清理。".to_string(),
                    },
                    actions: vec![RuleAction::Quarantine {
                        label: "移入隔离区清理陈旧未完成下载".to_string(),
                        children_only: false,
                    }],
                    evidence: FingerprintEvidence {
                        matched_markers: vec![marker.to_string(), format!("age_days:{age_days}")],
                        matched_ratio_bps: 10_000,
                        matched_bytes: bytes,
                        total_bytes: bytes,
                        matched_file_count: 1,
                    },
                });
            }
        }
    }

    // 2. Oversized `.pdb` debug symbol file (>= 200 MiB, e.g. `mongod.pdb`).
    if lower_name.ends_with(".pdb") && bytes >= DEFAULT_OVERSIZED_PDB_MIN_BYTES {
        return Some(FingerprintMatch {
            kind: FingerprintKind::WorkspaceTempAndCaches,
            category: RuleCategory::Dev,
            risk_level: RiskLevel::Migrate,
            name: "超大调试符号文件（.pdb 结构指纹）".to_string(),
            explain: RuleExplain {
                summary: "检测到体积超过 200 MiB 的大型调试符号文件（.pdb），通常随数据库或原生工具分发用于崩溃堆栈符号化。".to_string(),
                impact: "非程序正常运行必需文件，但若需本地 C++ 源码级调试请保留；建议核对所属软件后再决定是否隔离清理。".to_string(),
            },
            actions: vec![RuleAction::NativeMove {
                label: "核对无需崩溃调试后按需隔离清理".to_string(),
                guide: Some("确认不需要针对该二进制进行源码级调试或转储分析后，可通过隔离区移除以回收空间。".to_string()),
                template_id: None,
            }],
            evidence: FingerprintEvidence {
                matched_markers: vec![".pdb".to_string()],
                matched_ratio_bps: 10_000,
                matched_bytes: bytes,
                total_bytes: bytes,
                matched_file_count: 1,
            },
        });
    }

    // 3. JetBrains downloaded plugin zip archives directly inside `*\JetBrains\*\plugins\*.zip`
    //    (strictly matching direct children of `plugins\`, NEVER nested runtime zips inside
    //    `plugins\<PluginName>\...\*.zip`).
    if lower_name.ends_with(".zip") {
        let norm = normalize_path_for_hash(full_path);
        let is_direct_jetbrains_plugin_zip = norm.rsplit_once('\\').is_some_and(|(parent, _)| {
            parent.ends_with(r"\plugins") && parent.contains(r"\jetbrains\")
        });
        if is_direct_jetbrains_plugin_zip {
            return Some(FingerprintMatch {
                kind: FingerprintKind::WorkspaceTempAndCaches,
                category: RuleCategory::Dev,
                risk_level: RiskLevel::Safe,
                name: "JetBrains 插件下载安装包缓存（结构指纹）".to_string(),
                explain: RuleExplain {
                    summary:
                        "JetBrains IDE 插件安装/更新后残留在 plugins 目录下的 .zip 压缩包缓存。"
                            .to_string(),
                    impact: "已解压安装的插件不依赖该 .zip 包，清理安全。".to_string(),
                },
                actions: vec![RuleAction::Quarantine {
                    label: "移入隔离区清理插件下载包".to_string(),
                    children_only: false,
                }],
                evidence: FingerprintEvidence {
                    matched_markers: vec!["jetbrains_plugin_zip".to_string()],
                    matched_ratio_bps: 10_000,
                    matched_bytes: bytes,
                    total_bytes: bytes,
                    matched_file_count: 1,
                },
            });
        }
    }

    None
}

fn detect_chromium_electron_cache(
    tree: &DirectoryTree,
    node_id: NodeId,
    rollup: SubtreeRollup,
    config: &FingerprintConfig,
) -> Option<FingerprintMatch> {
    // Hard safety guard: NEVER mark any directory containing `User/settings.json` or credential DBs.
    if rollup.has_sensitive_marker {
        return None;
    }

    let node = tree.get(node_id)?;
    let min_markers = config.chromium_min_sibling_markers.max(2);

    // Case A: Node itself is a Chromium cache directory (e.g. `GPUCache`, `Code Cache`, `DawnCache`,
    // `Cache_Data`, or `Cache` containing `Cache_Data`) with sibling cache markers.
    if let Some(_self_marker) = classify_chromium_cache_dir(tree, node_id, node) {
        let sibling_parent = if node.name.eq_ignore_ascii_case("cache_data") {
            // Standard Chromium places `Cache_Data` inside `Cache`; check `Cache`'s siblings too.
            match node.parent {
                Some(p)
                    if tree
                        .get(p)
                        .is_some_and(|pn| pn.name.eq_ignore_ascii_case("cache")) =>
                {
                    tree.get(p).and_then(|pn| pn.parent).or(node.parent)
                }
                other => other,
            }
        } else {
            node.parent
        };

        if let Some(parent_id) = sibling_parent {
            let markers = collect_chromium_markers_in_dir(tree, parent_id);
            if markers.len() >= min_markers && has_core_chromium_marker(&markers) {
                return Some(build_chromium_match(
                    markers,
                    rollup.total_bytes,
                    node.file_count,
                ));
            }
        }
    }

    // Case B: Node is a pure cache container directory whose direct children are ALL recognized
    // Chromium cache directories (forming a marker cluster) AND whose entire subtree is free of
    // `User/settings.json` and credential DBs. This ensures an Electron app root containing custom
    // app files/databases alongside `GPUCache` / `Code Cache` is never bulk-marked as `Safe` —
    // only the individual cache subdirectories match via Case A.
    let child_markers = collect_chromium_markers_in_dir(tree, node_id);
    if child_markers.len() >= min_markers
        && has_core_chromium_marker(&child_markers)
        && all_children_are_chromium_cache_dirs(tree, node_id)
    {
        return Some(build_chromium_match(
            child_markers,
            rollup.total_bytes,
            node.file_count,
        ));
    }

    None
}

fn all_children_are_chromium_cache_dirs(tree: &DirectoryTree, parent_id: NodeId) -> bool {
    let mut saw_any = false;
    for child_id in tree.children(parent_id) {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        saw_any = true;
        if classify_chromium_cache_dir(tree, child_id, child).is_none() {
            return false;
        }
    }
    saw_any
}

fn build_chromium_match(
    markers: Vec<String>,
    total_bytes: u64,
    file_count: u64,
) -> FingerprintMatch {
    let marker_list = markers.join(" / ");
    FingerprintMatch {
        kind: FingerprintKind::ChromiumElectronCache,
        category: RuleCategory::Browser,
        risk_level: RiskLevel::Safe,
        name: "Chromium / Electron 应用缓存（结构指纹）".to_string(),
        explain: RuleExplain {
            summary: format!(
                "检测到标准 Chromium/Electron 缓存目录组合（{marker_list}），且已核验目录内不含 User/settings.json 与凭据数据库。"
            ),
            impact: "移入隔离区清理后仅在下次打开应用时重新生成渲染与脚本缓存，不影响登录状态与配置。".to_string(),
        },
        actions: vec![RuleAction::Quarantine {
            label: "移入隔离区安全清理缓存".to_string(),
            children_only: false,
        }],
        evidence: FingerprintEvidence {
            matched_markers: markers,
            matched_ratio_bps: 10_000,
            matched_bytes: total_bytes,
            total_bytes,
            matched_file_count: file_count,
        },
    }
}

fn detect_ai_model_weights(
    tree: &DirectoryTree,
    node_id: NodeId,
    rollup: SubtreeRollup,
    config: &FingerprintConfig,
) -> Option<FingerprintMatch> {
    // Never misclassify an entire Unity project root (containing `Assets/` + `ProjectSettings/`)
    // as an `AIModels` weight directory just because `Library/` caches `.onnx` ML-Agents/Sentis
    // artifacts; let top-down traversal descend into `Library/` instead.
    if is_unity_project_root(tree, node_id) {
        return None;
    }

    // Special case: Ollama content-addressed model store (`*\blobs` with sibling `manifests`
    // directory containing large `sha256-*` blob files, e.g. `D:\AIModels\OllamaModels\blobs`).
    if let Some(node) = tree.get(node_id) {
        if node.name.eq_ignore_ascii_case("blobs")
            && rollup.total_bytes >= config.ai_weights_min_bytes
        {
            let has_manifests_sibling = node.parent.is_some_and(|pid| {
                tree.children(pid).any(|cid| {
                    tree.get(cid)
                        .is_some_and(|c| c.is_dir && c.name.eq_ignore_ascii_case("manifests"))
                })
            });
            if has_manifests_sibling {
                let mut sha_bytes = 0u64;
                let mut sha_files = 0u64;
                for cid in tree.children(node_id) {
                    if let Some(c) = tree.get(cid) {
                        if !c.is_dir && c.name.to_ascii_lowercase().starts_with("sha256-") {
                            let b = effective_file_bytes(c);
                            if b > 0 {
                                sha_bytes = sha_bytes.saturating_add(b);
                                sha_files = sha_files.saturating_add(1);
                            }
                        }
                    }
                }
                if sha_files > 0 && sha_bytes * 100 > rollup.total_bytes * 70 {
                    let ratio_bps = compute_ratio_bps(sha_bytes, rollup.total_bytes);
                    return Some(FingerprintMatch {
                        kind: FingerprintKind::AiModelWeights,
                        category: RuleCategory::Ai,
                        risk_level: RiskLevel::Migrate,
                        name: "Ollama 本地模型权重库（blobs 结构指纹）".to_string(),
                        explain: RuleExplain {
                            summary: format!(
                                "检测到 Ollama 内容寻址模型权重存储目录（含 {} 个 sha256-* 模型分片），属于高价值本地 AI 资产。",
                                sha_files
                            ),
                            impact: "禁止直接手动删除内部 blobs 文件；请使用 `ollama rm <model>` 卸载不需要的模型，或配置 OLLAMA_MODELS 迁移目录。".to_string(),
                        },
                        actions: vec![
                            RuleAction::NativeMove {
                                label: "使用 ollama list / ollama rm 管理模型或配置 OLLAMA_MODELS".to_string(),
                                guide: Some("运行 `ollama list` 查看已安装模型并通过 `ollama rm <name>` 安全删除闲置模型；或配置 OLLAMA_MODELS 环境变量迁移目录。".to_string()),
                                template_id: None,
                            },
                            RuleAction::Migrate {
                                label: "事务性无损搬家至其他盘".to_string(),
                                default_subdir: Some(r"AIModels\Ollama".to_string()),
                            },
                        ],
                        evidence: FingerprintEvidence {
                            matched_markers: vec!["ollama_blobs".to_string(), "sha256-*".to_string()],
                            matched_ratio_bps: ratio_bps,
                            matched_bytes: sha_bytes,
                            total_bytes: rollup.total_bytes,
                            matched_file_count: sha_files,
                        },
                    });
                }
            }
        }
    }

    if rollup.ai_weight_files == 0 || rollup.total_bytes < config.ai_weights_min_bytes {
        return None;
    }
    if rollup.total_bytes == 0 {
        return None;
    }

    let lhs = u128::from(rollup.ai_weight_bytes) * 100;
    let rhs = u128::from(rollup.total_bytes) * u128::from(config.ai_weights_min_ratio_pct);
    if lhs <= rhs {
        return None;
    }

    let ratio_bps = compute_ratio_bps(rollup.ai_weight_bytes, rollup.total_bytes);
    let ratio_pct = f64::from(ratio_bps) / 100.0;

    Some(FingerprintMatch {
        kind: FingerprintKind::AiModelWeights,
        category: RuleCategory::Ai,
        // Hard invariant from Spec 02 §1.3: MUST be Migrate (🟠), NEVER Safe (🟢).
        risk_level: RiskLevel::Migrate,
        name: "本地 AI 模型权重目录（结构指纹）".to_string(),
        explain: RuleExplain {
            summary: format!(
                "目录内 AI 模型权重文件（.gguf / .safetensors / .ckpt / .onnx / .pth）占总体积 {ratio_pct:.1}%，属于高价值本地模型资产。"
            ),
            impact: "禁止直接当作缓存清空；建议优先在对应 AI 工具中修改存储路径，或通过无损搬家/环境变量引流至其他数据盘。".to_string(),
        },
        actions: vec![
            RuleAction::Migrate {
                label: "事务性无损搬家至其他盘（推荐）".to_string(),
                default_subdir: Some(r"AIModels".to_string()),
            },
            RuleAction::NativeMove {
                label: "在对应 AI 运行时设置中修改模型目录".to_string(),
                guide: Some(
                    "如为 Ollama / LM Studio / ComfyUI / Hugging Face 模型，建议优先配置环境变量或应用内模型目录后再迁移。".to_string(),
                ),
                template_id: None,
            },
        ],
        evidence: FingerprintEvidence {
            matched_markers: vec![
                ".gguf".to_string(),
                ".safetensors".to_string(),
                ".ckpt".to_string(),
                ".onnx".to_string(),
                ".pth".to_string(),
            ],
            matched_ratio_bps: ratio_bps,
            matched_bytes: rollup.ai_weight_bytes,
            total_bytes: rollup.total_bytes,
            matched_file_count: rollup.ai_weight_files,
        },
    })
}

fn detect_workspace_or_custom_cache_dir(
    tree: &DirectoryTree,
    node_id: NodeId,
    rollup: SubtreeRollup,
) -> Option<FingerprintMatch> {
    if rollup.total_bytes == 0 {
        return None;
    }
    let node = tree.get(node_id)?;
    let name = node.name.as_str();

    // Zero-allocation name prefilter before resolving full paths on the hot tree pass.
    let is_vsix = name.eq_ignore_ascii_case("cachedextensionvsixs");
    let is_cache = name.eq_ignore_ascii_case("cache");
    let is_go_or_test = name.eq_ignore_ascii_case(".gocache")
        || (name.len() >= 9 && name.as_bytes()[..9].eq_ignore_ascii_case(b".gocache-"))
        || name.eq_ignore_ascii_case(".system-test");
    let is_worktrees =
        name.eq_ignore_ascii_case(".worktrees") || ends_with_ascii_ci(name, ".worktrees");
    let is_playwright = name.eq_ignore_ascii_case("ms-playwright");

    if !(is_vsix || is_cache || is_go_or_test || is_worktrees || is_playwright) {
        return None;
    }

    // 1. Custom / Scoop VS Code `CachedExtensionVSIXs` anywhere on disk (Safe -> hard sensitive guard).
    if is_vsix && !rollup.has_sensitive_marker {
        let full_path = tree.full_path(node_id);
        let norm = normalize_path_for_hash(&full_path);
        if norm.contains(r"\user-data\") {
            return Some(FingerprintMatch {
                kind: FingerprintKind::WorkspaceTempAndCaches,
                category: RuleCategory::Ai,
                risk_level: RiskLevel::Safe,
                name: "VS Code 便携/Scoop 扩展安装包缓存（CachedExtensionVSIXs）".to_string(),
                explain: RuleExplain {
                    summary:
                        "VS Code（含 Scoop/便携版）下载和升级扩展后保留的历史 VSIX 安装包缓存。"
                            .to_string(),
                    impact: "清理不影响已安装扩展与用户配置，下次升级扩展时按需重下。".to_string(),
                },
                actions: vec![RuleAction::Quarantine {
                    label: "移入隔离区清理 VSIX 缓存".to_string(),
                    children_only: false,
                }],
                evidence: FingerprintEvidence {
                    matched_markers: vec!["CachedExtensionVSIXs".to_string()],
                    matched_ratio_bps: 10_000,
                    matched_bytes: rollup.total_bytes,
                    total_bytes: rollup.total_bytes,
                    matched_file_count: node.file_count,
                },
            });
        }
    }

    // 2. Scoop persisted Node.js npm cache (`*\scoop\persist\nodejs*\cache`) (Safe -> hard sensitive guard).
    if is_cache && !rollup.has_sensitive_marker {
        let full_path = tree.full_path(node_id);
        let norm = normalize_path_for_hash(&full_path);
        if norm.contains(r"\scoop\persist\nodejs\") || norm.contains(r"\scoop\persist\nodejs-lts\")
        {
            return Some(FingerprintMatch {
                kind: FingerprintKind::WorkspaceTempAndCaches,
                category: RuleCategory::Dev,
                risk_level: RiskLevel::Safe,
                name: "Scoop Node.js 全局 npm 缓存目录（结构指纹）".to_string(),
                explain: RuleExplain {
                    summary:
                        "通过 Scoop 安装的 Node.js 持久化在 persist 目录下的 npm 下载与构建缓存。"
                            .to_string(),
                    impact:
                        "清理不影响已安装的全局命令与项目 node_modules，下次安装时按需重新拉取。"
                            .to_string(),
                },
                actions: vec![
                    RuleAction::Command {
                        label: "执行 npm cache clean --force".to_string(),
                        template_id: "npm_cache_clean".to_string(),
                        params: Default::default(),
                    },
                    RuleAction::Quarantine {
                        label: "移入隔离区清理".to_string(),
                        children_only: false,
                    },
                ],
                evidence: FingerprintEvidence {
                    matched_markers: vec!["scoop_nodejs_cache".to_string()],
                    matched_ratio_bps: 10_000,
                    matched_bytes: rollup.total_bytes,
                    total_bytes: rollup.total_bytes,
                    matched_file_count: node.file_count,
                },
            });
        }
    }

    // 3. Repository-local custom Go build cache / test staging (Safe -> hard sensitive + project guard).
    if is_go_or_test && !rollup.has_sensitive_marker && !rollup.has_user_or_project_data {
        let parent_is_workspace = node.parent.is_some_and(|pid| {
            tree.children(pid).any(|cid| {
                tree.get(cid).is_some_and(|c| {
                    matches!(
                        c.name.to_ascii_lowercase().as_str(),
                        ".git" | "go.mod" | "cargo.toml" | "package.json" | "pyproject.toml"
                    )
                })
            })
        });
        if parent_is_workspace {
            return Some(FingerprintMatch {
                kind: FingerprintKind::WorkspaceTempAndCaches,
                category: RuleCategory::Dev,
                risk_level: RiskLevel::Safe,
                name: "工作区临时构建/测试缓存目录（结构指纹）".to_string(),
                explain: RuleExplain {
                    summary: format!(
                        "检测到代码仓库内的自定义构建或系统测试缓存目录（{}），属于可重建临时产物。",
                        node.name
                    ),
                    impact: "移入隔离区清理不影响源码与 Git 历史，下次构建/测试时自动重建。".to_string(),
                },
                actions: vec![RuleAction::Quarantine {
                    label: "移入隔离区清理临时构建缓存".to_string(),
                    children_only: false,
                }],
                evidence: FingerprintEvidence {
                    matched_markers: vec![node.name.clone()],
                    matched_ratio_bps: 10_000,
                    matched_bytes: rollup.total_bytes,
                    total_bytes: rollup.total_bytes,
                    matched_file_count: node.file_count,
                },
            });
        }
    }

    // 4. Git worktrees container (`*.worktrees` / `.worktrees`) -> 🟠 Migrate (review via `git worktree list`).
    if is_worktrees {
        return Some(FingerprintMatch {
            kind: FingerprintKind::WorkspaceTempAndCaches,
            category: RuleCategory::Dev,
            risk_level: RiskLevel::Migrate,
            name: "Git Worktree 并行工作树容器（结构指纹）".to_string(),
            explain: RuleExplain {
                summary: "检测到 Git Worktree 并行开发工作树目录，常残留已合入分支的构建产物与依赖副本。".to_string(),
                impact: "可能包含未提交改动，严禁直接当作缓存清空；请先运行 `git worktree list` 确认无未提交改动后再用 `git worktree remove` 清理。".to_string(),
            },
            actions: vec![RuleAction::NativeMove {
                label: "通过 git worktree list / remove 安全清理过期工作树".to_string(),
                guide: Some("在主仓库执行 `git worktree list` 核对活跃分支，确认无未提交更改后使用 `git worktree remove <path>` 清理。".to_string()),
                template_id: None,
            }],
            evidence: FingerprintEvidence {
                matched_markers: vec![".worktrees".to_string()],
                matched_ratio_bps: 10_000,
                matched_bytes: rollup.total_bytes,
                total_bytes: rollup.total_bytes,
                matched_file_count: node.file_count,
            },
        });
    }

    // 5. Multi-version Playwright browser cache (`ms-playwright` with >= 2 revisions of the same engine).
    if is_playwright {
        let mut engine_versions: HashMap<&str, usize> = HashMap::new();
        for cid in tree.children(node_id) {
            if let Some(c) = tree.get(cid) {
                if c.is_dir {
                    let cn = c.name.to_ascii_lowercase();
                    for prefix in [
                        "chromium-",
                        "chromium_headless_shell-",
                        "firefox-",
                        "webkit-",
                        "ffmpeg-",
                    ] {
                        if cn.starts_with(prefix) {
                            *engine_versions.entry(prefix).or_default() += 1;
                        }
                    }
                }
            }
        }
        let multi: Vec<String> = engine_versions
            .into_iter()
            .filter(|&(_, count)| count >= 2)
            .map(|(p, count)| format!("{}x{}", p.trim_end_matches('-'), count))
            .collect();
        if !multi.is_empty() {
            return Some(FingerprintMatch {
                kind: FingerprintKind::WorkspaceTempAndCaches,
                category: RuleCategory::Dev,
                risk_level: RiskLevel::Migrate,
                name: "Playwright 多版本浏览器内核并存（结构指纹）".to_string(),
                explain: RuleExplain {
                    summary: format!(
                        "检测到 ms-playwright 目录内存在同引擎多版本号并存（{}），旧版本内核通常已不再被当前 Playwright 使用。",
                        multi.join(", ")
                    ),
                    impact: "请保留最新版本号目录，按需移除已淘汰的旧版本号子目录以回收数百 MB 至数 GB 空间。".to_string(),
                },
                actions: vec![RuleAction::NativeMove {
                    label: "保留最新版本号子目录并清理旧版内核".to_string(),
                    guide: Some("核对各引擎目录的版本号与修改时间，仅保留最新版并隔离移除旧版本子目录。".to_string()),
                    template_id: None,
                }],
                evidence: FingerprintEvidence {
                    matched_markers: multi,
                    matched_ratio_bps: 10_000,
                    matched_bytes: rollup.total_bytes,
                    total_bytes: rollup.total_bytes,
                    matched_file_count: node.file_count,
                },
            });
        }
    }

    None
}

/// Recognizes Unity project-level `Library` and `Library\PackageCache` local import/UPM cache
/// directories strictly anchored to a verified Unity project root (`Assets\` + `ProjectSettings\`
/// with concrete Unity project markers or `Packages\manifest.json`).
///
/// Safety invariants:
/// - Always classified as `RiskLevel::Migrate` with `RuleAction::NativeMove` (manual review),
///   NEVER `RiskLevel::Safe`, so active Unity projects are never silently wiped by one-click cache
///   cleanup or autopilot schedules.
/// - Never matches non-Unity `Library` directories (Steam Library, DaVinci Resolve Project Library,
///   personal `Documents\Library`, installed apps under `Program Files` / `ProgramData`), never
///   matches Unity source/config folders (`Assets`, `ProjectSettings`, `Packages`, `UserSettings`),
///   and rejects any `Library` subtree containing VCS repos or high-sensitivity secrets/wallets.
fn detect_unity_project_library_cache(
    tree: &DirectoryTree,
    node_id: NodeId,
    node: &TreeNode,
    rollup: SubtreeRollup,
) -> Option<FingerprintMatch> {
    let full_path = tree.full_path(node_id);
    let norm = normalize_path_for_hash(&full_path);
    if is_installed_app_system_path(&norm) {
        return None;
    }

    if node.name.eq_ignore_ascii_case("library") {
        let project_root_id = node.parent?;
        if !is_unity_project_root(tree, project_root_id)
            || has_enclosing_unity_assets_ancestor(tree, project_root_id)
        {
            return None;
        }
        let lib_markers = collect_unity_library_markers(tree, node_id);
        if lib_markers.is_empty() {
            return None;
        }
        if contains_high_sensitivity_secret_or_vcs(tree, node_id) {
            return None;
        }

        let mut matched_markers = vec!["Assets".to_string(), "ProjectSettings".to_string()];
        matched_markers.extend(lib_markers.iter().map(|m| (*m).to_string()));
        let marker_summary = lib_markers.join(" / ");

        return Some(FingerprintMatch {
            kind: FingerprintKind::WorkspaceTempAndCaches,
            category: RuleCategory::Dev,
            risk_level: RiskLevel::Migrate,
            name: "Unity 工程本地构建与导入缓存（Library 结构指纹）".to_string(),
            explain: RuleExplain {
                summary: format!(
                    "检测到 Unity 工程根目录（含 Assets 与 ProjectSettings）下的本地自动生成缓存目录 Library（命中 {}），汇总资产导入缓存、着色器缓存、编译程序集与 UPM PackageCache，大型工程常占 5–50+ GB。",
                    marker_summary
                ),
                impact: "严禁触碰同级 Assets/、ProjectSettings/、Packages/ 与 UserSettings/ 源码配置；清空活跃工程的 Library 后重新打开 Unity 将触发耗时较长的全量资源重导，请先关闭 Unity Editor 并确认工程休眠/归档后再通过隔离区回收或迁移整个工程目录。".to_string(),
            },
            actions: vec![RuleAction::NativeMove {
                label: "关闭 Unity Editor 并确认工程休眠后隔离清理 Library 或迁移工程".to_string(),
                guide: Some(
                    "确认 Unity Editor 已完全关闭且当前工程无需立即编辑后，可将 Library 目录移入诚实隔离区以释放空间（下次打开工程时 Unity 会自动重建），或将整个 Unity 工程迁移至数据盘。"
                        .to_string(),
                ),
                template_id: None,
            }],
            evidence: FingerprintEvidence {
                matched_markers,
                matched_ratio_bps: 10_000,
                matched_bytes: rollup.total_bytes,
                total_bytes: rollup.total_bytes,
                matched_file_count: node.file_count,
            },
        });
    }

    if node.name.eq_ignore_ascii_case("packagecache") {
        let library_id = node.parent?;
        let library_node = tree.get(library_id)?;
        if !library_node.is_dir
            || library_node.is_meta
            || library_node.is_name_surrogate_reparse()
            || !library_node.name.eq_ignore_ascii_case("library")
        {
            return None;
        }
        let project_root_id = library_node.parent?;
        if !is_unity_project_root(tree, project_root_id)
            || has_enclosing_unity_assets_ancestor(tree, project_root_id)
        {
            return None;
        }
        if contains_high_sensitivity_secret_or_vcs(tree, node_id) {
            return None;
        }

        return Some(FingerprintMatch {
            kind: FingerprintKind::WorkspaceTempAndCaches,
            category: RuleCategory::Dev,
            risk_level: RiskLevel::Migrate,
            name: "Unity 工程 UPM 本地包缓存（Library\\PackageCache 结构指纹）".to_string(),
            explain: RuleExplain {
                summary: "检测到 Unity 工程 Library\\PackageCache 目录，保存 Unity Package Manager 按 Packages\\manifest.json 解析展开的本地包副本，属于可按清单重建的工程级依赖缓存。".to_string(),
                impact: "严禁触碰同级 Assets/、ProjectSettings/、Packages/ 与 UserSettings/；请先关闭 Unity Editor 后再按需隔离清理，下次打开工程时 UPM 将依据 manifest.json / packages-lock.json 自动恢复。".to_string(),
            },
            actions: vec![RuleAction::NativeMove {
                label: "关闭 Unity Editor 后按需隔离清理 Library\\PackageCache".to_string(),
                guide: Some(
                    "确认 Unity Editor 已关闭且 Packages/manifest.json 与 packages-lock.json 完好后，可将该缓存目录移入诚实隔离区；重新打开工程时将自动重新拉取或从全局 UPM 缓存恢复。"
                        .to_string(),
                ),
                template_id: None,
            }],
            evidence: FingerprintEvidence {
                matched_markers: vec![
                    "Assets".to_string(),
                    "ProjectSettings".to_string(),
                    "Library/PackageCache".to_string(),
                ],
                matched_ratio_bps: 10_000,
                matched_bytes: rollup.total_bytes,
                total_bytes: rollup.total_bytes,
                matched_file_count: node.file_count,
            },
        });
    }

    None
}

fn is_installed_app_system_path(norm: &str) -> bool {
    let trimmed = norm.trim_end_matches('\\');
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
    trimmed.contains(r"\appdata\local\programs\") || trimmed.ends_with(r"\appdata\local\programs")
}

fn is_unity_project_root(tree: &DirectoryTree, project_root_id: NodeId) -> bool {
    let Some(root) = tree.get(project_root_id) else {
        return false;
    };
    if !root.is_dir || root.is_meta || root.is_name_surrogate_reparse() {
        return false;
    }

    let mut has_assets_dir = false;
    let mut project_settings_dir: Option<NodeId> = None;
    let mut packages_dir: Option<NodeId> = None;

    for cid in tree.children(project_root_id) {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        if !child.is_dir || child.is_meta || child.is_name_surrogate_reparse() {
            continue;
        }
        if child.name.eq_ignore_ascii_case("assets") {
            has_assets_dir = true;
        } else if child.name.eq_ignore_ascii_case("projectsettings") {
            project_settings_dir = Some(cid);
        } else if child.name.eq_ignore_ascii_case("packages") {
            packages_dir = Some(cid);
        }
    }

    if !has_assets_dir {
        return false;
    }
    let Some(ps_id) = project_settings_dir else {
        return false;
    };

    let has_ps_marker = tree.children(ps_id).any(|cid| {
        tree.get(cid).is_some_and(|f| {
            !f.is_dir
                && !f.is_meta
                && (f.name.eq_ignore_ascii_case("ProjectVersion.txt")
                    || f.name.eq_ignore_ascii_case("ProjectSettings.asset")
                    || f.name.eq_ignore_ascii_case("EditorBuildSettings.asset")
                    || f.name.eq_ignore_ascii_case("TagManager.asset")
                    || f.name.eq_ignore_ascii_case("GraphicsSettings.asset")
                    || f.name.eq_ignore_ascii_case("InputManager.asset"))
        })
    });
    if has_ps_marker {
        return true;
    }

    packages_dir.is_some_and(|pkg_id| {
        tree.children(pkg_id).any(|cid| {
            tree.get(cid).is_some_and(|f| {
                !f.is_dir && !f.is_meta && f.name.eq_ignore_ascii_case("manifest.json")
            })
        })
    })
}

/// Returns `true` if `project_root_id` sits inside an enclosing Unity project's `Assets/`
/// directory (e.g. a sample/template project vendored under `MyGame\Assets\Samples\...`), which
/// is tracked user source code and must NEVER be classified as a rebuildable `Library` cache.
fn has_enclosing_unity_assets_ancestor(tree: &DirectoryTree, project_root_id: NodeId) -> bool {
    let mut cur = tree.get(project_root_id).and_then(|n| n.parent);
    let mut steps = 0usize;
    while let Some(anc_id) = cur {
        if anc_id == tree.root_id() || steps >= tree.len() {
            break;
        }
        steps += 1;
        let Some(anc) = tree.get(anc_id) else {
            break;
        };
        if anc.is_dir
            && anc.name.eq_ignore_ascii_case("assets")
            && anc.parent.is_some_and(|p| is_unity_project_root(tree, p))
        {
            return true;
        }
        cur = anc.parent;
    }
    false
}

fn collect_unity_library_markers(tree: &DirectoryTree, library_id: NodeId) -> Vec<&'static str> {
    let mut markers = Vec::new();
    for cid in tree.children(library_id) {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        if child.is_meta {
            continue;
        }
        let marker = if child.is_dir {
            if child.is_name_surrogate_reparse() {
                None
            } else if child.name.eq_ignore_ascii_case("PackageCache") {
                Some("Library/PackageCache")
            } else if child.name.eq_ignore_ascii_case("Artifacts") {
                Some("Library/Artifacts")
            } else if child.name.eq_ignore_ascii_case("ScriptAssemblies") {
                Some("Library/ScriptAssemblies")
            } else if child.name.eq_ignore_ascii_case("Bee") {
                Some("Library/Bee")
            } else if child.name.eq_ignore_ascii_case("ShaderCache") {
                Some("Library/ShaderCache")
            } else if child.name.eq_ignore_ascii_case("StateCache") {
                Some("Library/StateCache")
            } else if child.name.eq_ignore_ascii_case("Il2cppBuildCache") {
                Some("Library/Il2cppBuildCache")
            } else if child.name.eq_ignore_ascii_case("BurstCache") {
                Some("Library/BurstCache")
            } else if child.name.eq_ignore_ascii_case("AtlasCache") {
                Some("Library/AtlasCache")
            } else if child.name.eq_ignore_ascii_case("PlayerDataCache") {
                Some("Library/PlayerDataCache")
            } else if child.name.eq_ignore_ascii_case("metadata") {
                Some("Library/metadata")
            } else {
                None
            }
        } else if child.name.eq_ignore_ascii_case("ArtifactDB") {
            Some("Library/ArtifactDB")
        } else if child.name.eq_ignore_ascii_case("SourceAssetDB") {
            Some("Library/SourceAssetDB")
        } else if child.name.eq_ignore_ascii_case("ShaderCache.db") {
            Some("Library/ShaderCache.db")
        } else if child.name.eq_ignore_ascii_case("assetDatabase3") {
            Some("Library/assetDatabase3")
        } else if child.name.eq_ignore_ascii_case("EditorInstance.json") {
            Some("Library/EditorInstance.json")
        } else if child
            .name
            .eq_ignore_ascii_case("CurrentLayout-default.dwlt")
        {
            Some("Library/CurrentLayout-default.dwlt")
        } else {
            None
        };
        if let Some(m) = marker {
            if !markers.contains(&m) {
                markers.push(m);
            }
        }
    }
    markers.sort_unstable();
    markers
}

/// Checks whether a candidate cache directory contains VCS metadata (`.git`/`.svn`/`.hg`),
/// cloud/SSH/GPG credential folders, private keys, `.env` files, password vaults, crypto wallets,
/// or browser credential databases.
fn contains_high_sensitivity_secret_or_vcs(tree: &DirectoryTree, root_id: NodeId) -> bool {
    const SECRET_OR_VCS_DIRS: &[&str] = &[
        ".git", ".svn", ".hg", ".ssh", ".gnupg", ".aws", ".kube", ".azure",
    ];
    const SECRET_FILES: &[&str] = &[
        ".env",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "known_hosts",
        "authorized_keys",
        "credentials",
        "wallet.dat",
        "keystore",
        "login data",
        "login data for account",
        "cookies",
        "key4.db",
        "logins.json",
    ];

    let mut stack = vec![root_id];
    while let Some(id) = stack.pop() {
        let Some(node) = tree.get(id) else {
            continue;
        };
        if id != root_id {
            if node.is_dir {
                if SECRET_OR_VCS_DIRS
                    .iter()
                    .any(|&d| node.name.eq_ignore_ascii_case(d))
                {
                    return true;
                }
            } else {
                let n = node.name.as_str();
                if (n.len() >= 5 && n.as_bytes()[..5].eq_ignore_ascii_case(b".env."))
                    || SECRET_FILES.iter().any(|&f| n.eq_ignore_ascii_case(f))
                {
                    return true;
                }
                if let Some((_, ext)) = n.rsplit_once('.') {
                    if ext.eq_ignore_ascii_case("pem")
                        || ext.eq_ignore_ascii_case("key")
                        || ext.eq_ignore_ascii_case("ppk")
                        || ext.eq_ignore_ascii_case("p12")
                        || ext.eq_ignore_ascii_case("pfx")
                        || ext.eq_ignore_ascii_case("jks")
                        || ext.eq_ignore_ascii_case("kdbx")
                        || ext.eq_ignore_ascii_case("gpg")
                    {
                        return true;
                    }
                }
            }
        }
        if node.is_dir && (!node.is_name_surrogate_reparse() || id == root_id) {
            for cid in tree.children(id) {
                stack.push(cid);
            }
        }
    }
    false
}

fn detect_video_frame_sequence(
    tree: &DirectoryTree,
    node_id: NodeId,
    rollup: SubtreeRollup,
) -> Option<FingerprintMatch> {
    if rollup.has_sensitive_marker
        || rollup.has_user_or_project_data
        || rollup.total_bytes < DEFAULT_VIDEO_SEQUENCE_MIN_BYTES
    {
        return None;
    }
    let mut direct_frame_files = 0u64;
    let mut direct_frame_bytes = 0u64;
    let mut ext_counts: HashMap<&'static str, u64> = HashMap::new();
    for cid in tree.children(node_id) {
        let Some(c) = tree.get(cid) else {
            continue;
        };
        if c.is_dir || c.is_meta {
            continue;
        }
        if let Some(ext_tag) = classify_video_frame_extension(&c.name) {
            direct_frame_files = direct_frame_files.saturating_add(1);
            direct_frame_bytes = direct_frame_bytes.saturating_add(effective_file_bytes(c));
            *ext_counts.entry(ext_tag).or_default() += 1;
        }
    }
    if direct_frame_files < DEFAULT_VIDEO_SEQUENCE_MIN_FILES
        || direct_frame_bytes < DEFAULT_VIDEO_SEQUENCE_MIN_BYTES
    {
        return None;
    }
    if u128::from(direct_frame_bytes) * 100 <= u128::from(rollup.total_bytes) * 85 {
        return None;
    }
    let ratio_bps = compute_ratio_bps(direct_frame_bytes, rollup.total_bytes);
    let dominant_ext = ext_counts
        .into_iter()
        .max_by_key(|&(_, cnt)| cnt)
        .map(|(ext, _)| ext)
        .unwrap_or(".png");

    Some(FingerprintMatch {
        kind: FingerprintKind::VideoFrameSequence,
        category: RuleCategory::Entertainment,
        risk_level: RiskLevel::Migrate,
        name: "视频工程海量序列帧目录（结构指纹）".to_string(),
        explain: RuleExplain {
            summary: format!(
                "单目录内聚集了 {} 张序列帧图像（主力 {}，占比 {:.1}%），典型于 Blender/AE/AI 视频生成的渲染帧中间产物。",
                direct_frame_files,
                dominant_ext,
                f64::from(ratio_bps) / 100.0
            ),
            impact: "若视频成片尚未合成或仍需重渲染请勿删除；确认成片已导出后可归档或移入隔离区大幅回收空间。".to_string(),
        },
        actions: vec![RuleAction::NativeMove {
            label: "确认视频成片已导出后归档或清理序列帧".to_string(),
            guide: Some("核对目标视频成片（.mp4/.mov）已完整导出且不再需要逐帧重合成，再移入隔离区或归档。".to_string()),
            template_id: None,
        }],
        evidence: FingerprintEvidence {
            matched_markers: vec![
                dominant_ext.to_string(),
                format!("frame_count:{direct_frame_files}"),
            ],
            matched_ratio_bps: ratio_bps,
            matched_bytes: direct_frame_bytes,
            total_bytes: rollup.total_bytes,
            matched_file_count: direct_frame_files,
        },
    })
}

fn classify_video_frame_extension(name: &str) -> Option<&'static str> {
    let (_, ext) = name.rsplit_once('.')?;
    match ext.to_ascii_lowercase().as_str() {
        "png" => Some(".png"),
        "exr" => Some(".exr"),
        "tga" => Some(".tga"),
        "tif" | "tiff" => Some(".tiff"),
        "jpg" | "jpeg" => Some(".jpg"),
        _ => None,
    }
}

fn rollup_passes_logs_thresholds(rollup: SubtreeRollup, config: &FingerprintConfig) -> bool {
    if rollup.has_sensitive_marker || rollup.has_user_or_project_data || rollup.has_yaml_claimed {
        return false;
    }
    if rollup.log_dump_files == 0 || rollup.total_bytes < config.logs_min_bytes {
        return false;
    }
    if rollup.total_bytes == 0 {
        return false;
    }
    let lhs = u128::from(rollup.log_dump_bytes) * 100;
    let rhs = u128::from(rollup.total_bytes) * u128::from(config.logs_min_ratio_pct);
    lhs > rhs
}

fn detect_logs_and_dumps(
    tree: &DirectoryTree,
    node_id: NodeId,
    rollup: SubtreeRollup,
    all_rollups: Option<&[SubtreeRollup]>,
    config: &FingerprintConfig,
) -> Option<FingerprintMatch> {
    if !rollup_passes_logs_thresholds(rollup, config) {
        return None;
    }

    // Deepest-tight match guard (REV-R1-013): if a child subdirectory already qualifies for
    // `LogsAndCrashDumps`, never swallow an outer parent directory that either contains sibling
    // non-log files/dirs OR merely wraps that single log-bearing child directory.
    let mut qualifying_child_count = 0usize;
    let mut log_bearing_child_dirs = 0usize;
    let mut non_log_child_dirs = 0usize;
    let mut direct_log_files = 0usize;
    let mut direct_non_log_files = 0usize;

    for child_id in tree.children(node_id) {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        if child.is_dir {
            let child_rollup = match all_rollups {
                Some(rs) => rs[child_id.index()],
                None => compute_single_subtree_rollup(tree, child_id),
            };
            if child_rollup.log_dump_files > 0 {
                log_bearing_child_dirs += 1;
                if rollup_passes_logs_thresholds(child_rollup, config) {
                    qualifying_child_count += 1;
                }
            } else {
                non_log_child_dirs += 1;
            }
        } else if is_log_or_dump_extension(&child.name) {
            direct_log_files += 1;
        } else {
            direct_non_log_files += 1;
        }
    }

    if qualifying_child_count > 0 {
        let has_non_log_siblings = rollup.total_bytes > rollup.log_dump_bytes
            || non_log_child_dirs > 0
            || direct_non_log_files > 0;
        let is_pure_wrapper = direct_log_files == 0 && log_bearing_child_dirs == 1;
        if has_non_log_siblings || is_pure_wrapper {
            return None;
        }
    }

    let ratio_bps = compute_ratio_bps(rollup.log_dump_bytes, rollup.total_bytes);
    let ratio_pct = f64::from(ratio_bps) / 100.0;

    Some(FingerprintMatch {
        kind: FingerprintKind::LogsAndCrashDumps,
        category: RuleCategory::System,
        risk_level: RiskLevel::Safe,
        name: "日志与崩溃转储目录（结构指纹）".to_string(),
        explain: RuleExplain {
            summary: format!(
                "目录内日志与转储文件（.log / .dmp / .tmp）占总体积 {ratio_pct:.1}%，且超过清理体积阈值。"
            ),
            impact: "移入隔离区清理通常不影响程序正常运行，仅丢失历史排障日志与旧崩溃现场。".to_string(),
        },
        actions: vec![RuleAction::Quarantine {
            label: "移入隔离区清理日志与转储".to_string(),
            children_only: false,
        }],
        evidence: FingerprintEvidence {
            matched_markers: vec![".log".to_string(), ".dmp".to_string(), ".tmp".to_string()],
            matched_ratio_bps: ratio_bps,
            matched_bytes: rollup.log_dump_bytes,
            total_bytes: rollup.total_bytes,
            matched_file_count: rollup.log_dump_files,
        },
    })
}

fn compute_single_subtree_rollup(tree: &DirectoryTree, root_id: NodeId) -> SubtreeRollup {
    let mut acc = SubtreeRollup::default();
    let mut stack = vec![root_id];

    while let Some(id) = stack.pop() {
        let Some(node) = tree.get(id) else {
            continue;
        };
        if node.is_dir {
            if is_sensitive_dir_name(&node.name) || has_user_settings_json(tree, id) {
                acc.has_sensitive_marker = true;
            }
            if is_user_or_project_dir_name(&node.name) {
                acc.has_user_or_project_data = true;
            }
            if !node.is_name_surrogate_reparse() || id == root_id {
                for child_id in tree.children(id) {
                    stack.push(child_id);
                }
            }
        } else {
            if is_sensitive_file_name(&node.name) {
                acc.has_sensitive_marker = true;
            }
            if is_user_or_project_file_name(&node.name) {
                acc.has_user_or_project_data = true;
            }
            let bytes = effective_file_bytes(node);
            if bytes > 0 {
                acc.total_bytes = acc.total_bytes.saturating_add(bytes);
                if is_ai_weight_extension(&node.name) {
                    acc.ai_weight_bytes = acc.ai_weight_bytes.saturating_add(bytes);
                    acc.ai_weight_files = acc.ai_weight_files.saturating_add(1);
                } else if is_log_or_dump_extension(&node.name) {
                    acc.log_dump_bytes = acc.log_dump_bytes.saturating_add(bytes);
                    acc.log_dump_files = acc.log_dump_files.saturating_add(1);
                }
            }
        }
    }

    acc
}

fn collect_chromium_markers_in_dir(tree: &DirectoryTree, parent_id: NodeId) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut seen: HashSet<&'static str> = HashSet::new();

    for child_id in tree.children(parent_id) {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        if !child.is_dir {
            continue;
        }
        if let Some(canonical) = classify_chromium_cache_dir(tree, child_id, child) {
            if seen.insert(canonical) {
                found.push(canonical.to_string());
            }
        }
    }

    found.sort();
    found
}

fn classify_chromium_cache_dir(
    tree: &DirectoryTree,
    dir_id: NodeId,
    node: &TreeNode,
) -> Option<&'static str> {
    if !node.is_dir {
        return None;
    }
    let lower = node.name.to_ascii_lowercase();
    match lower.as_str() {
        "cache_data" => Some("Cache_Data"),
        "code cache" => Some("Code Cache"),
        "gpucache" => Some("GPUCache"),
        "dawncache" => Some("DawnCache"),
        "dawngraphitecache" => Some("DawnGraphiteCache"),
        "dawnwebgpucache" => Some("DawnWebGPUCache"),
        "grshadercache" => Some("GrShaderCache"),
        "shadercache" => Some("ShaderCache"),
        "cache" => {
            // Recognize Chromium's nested `Cache\Cache_Data` layout as `Cache_Data`.
            let has_cache_data = tree.children(dir_id).any(|cid| {
                tree.get(cid)
                    .is_some_and(|c| c.is_dir && c.name.eq_ignore_ascii_case("cache_data"))
            });
            if has_cache_data {
                Some("Cache_Data")
            } else {
                None
            }
        }
        _ => None,
    }
}

fn has_core_chromium_marker(markers: &[String]) -> bool {
    markers.iter().any(|m| {
        matches!(
            m.as_str(),
            "Cache_Data" | "Code Cache" | "GPUCache" | "DawnCache"
        )
    })
}

fn has_user_settings_json(tree: &DirectoryTree, dir_id: NodeId) -> bool {
    let Some(dir) = tree.get(dir_id) else {
        return false;
    };
    if !dir.name.eq_ignore_ascii_case("user") {
        return false;
    }
    tree.children(dir_id).any(|cid| {
        tree.get(cid)
            .is_some_and(|c| !c.is_dir && c.name.eq_ignore_ascii_case("settings.json"))
    })
}

fn is_sensitive_dir_name(name: &str) -> bool {
    const SENSITIVE_DIRS: &[&str] = &[
        "local storage",
        "session storage",
        "indexeddb",
        "globalstorage",
        "workspacestorage",
        "sync data",
        "extension state",
        "extensions",
        ".ssh",
        ".gnupg",
        ".aws",
        ".kube",
        ".azure",
    ];
    SENSITIVE_DIRS
        .iter()
        .any(|&cand| name.eq_ignore_ascii_case(cand))
}

/// Shared hard-sensitivity detector for crypto wallets, private keys, keystores, `.env` secrets,
/// and password vaults — sets `has_sensitive_marker` so EVERY `Safe` fingerprint (including
/// Chromium/Electron caches, workspace caches, and log dumps) refuses to classify the subtree.
fn is_hard_secret_or_wallet_file_name(name: &str) -> bool {
    const HARD_SECRET_FILES: &[&str] = &[
        ".env",
        "wallet.dat",
        "keystore",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "known_hosts",
        "authorized_keys",
        "credentials",
    ];
    if name.len() >= 5 && name.as_bytes()[..5].eq_ignore_ascii_case(b".env.") {
        return true;
    }
    if (4..=15).contains(&name.len())
        && HARD_SECRET_FILES
            .iter()
            .any(|&cand| name.eq_ignore_ascii_case(cand))
    {
        return true;
    }
    if let Some((_, ext)) = name.rsplit_once('.') {
        if (3..=4).contains(&ext.len())
            && ext.is_ascii()
            && (ext.eq_ignore_ascii_case("pem")
                || ext.eq_ignore_ascii_case("key")
                || ext.eq_ignore_ascii_case("ppk")
                || ext.eq_ignore_ascii_case("p12")
                || ext.eq_ignore_ascii_case("pfx")
                || ext.eq_ignore_ascii_case("jks")
                || ext.eq_ignore_ascii_case("kdbx")
                || ext.eq_ignore_ascii_case("gpg"))
        {
            return true;
        }
    }
    false
}

fn is_sensitive_file_name(name: &str) -> bool {
    if is_hard_secret_or_wallet_file_name(name) {
        return true;
    }
    // Fast length reject for browser/editor credential DBs: shortest entry is 7 bytes
    // ("cookies" / "history" / "key4.db"), longest is 22 bytes ("login data for account").
    if !(7..=22).contains(&name.len()) {
        return false;
    }
    const SENSITIVE_FILES: &[&str] = &[
        "settings.json",
        "login data",
        "login data-journal",
        "login data for account",
        "cookies",
        "cookies-journal",
        "local state",
        "web data",
        "web data-journal",
        "preferences",
        "secure preferences",
        "state.vscdb",
        "state.vscdb.backup",
        "storage.json",
        "bookmarks",
        "history",
        "key4.db",
        "logins.json",
    ];
    SENSITIVE_FILES
        .iter()
        .any(|&cand| name.eq_ignore_ascii_case(cand))
}

/// Additional directory names representing VCS repositories, secrets, or user workspaces that
/// must NEVER be swept as 🟢 `LogsAndCrashDumps`.
fn is_user_or_project_dir_name(name: &str) -> bool {
    const PROJECT_DIRS: &[&str] = &[
        ".git",
        ".svn",
        ".hg",
        ".ssh",
        ".gnupg",
        ".aws",
        ".kube",
        ".azure",
        "src",
        "documents",
        "desktop",
        "pictures",
        "videos",
        "music",
    ];
    PROJECT_DIRS
        .iter()
        .any(|&cand| name.eq_ignore_ascii_case(cand))
}

/// Additional file names / extensions representing credentials, keys, databases, documents,
/// source code, or executables that must NEVER be swept as 🟢 `LogsAndCrashDumps`.
pub(crate) fn is_user_or_project_file_name(name: &str) -> bool {
    const EXACT_NAMES: &[&str] = &[
        ".env",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "known_hosts",
        "authorized_keys",
        "credentials",
        "wallet.dat",
        "keystore",
        "cargo.toml",
        "package.json",
        "pyproject.toml",
        "go.mod",
    ];
    if name.len() >= 5 && name.as_bytes()[..5].eq_ignore_ascii_case(b".env.") {
        return true;
    }
    if (4..=15).contains(&name.len())
        && EXACT_NAMES
            .iter()
            .any(|&cand| name.eq_ignore_ascii_case(cand))
    {
        return true;
    }

    let Some((_, ext)) = name.rsplit_once('.') else {
        return false;
    };
    // Stack-allocated ASCII lowercase extension buffer (longest protected ext is 7 chars: "sqlite3").
    if ext.is_empty() || ext.len() > 7 || !ext.is_ascii() {
        return false;
    }
    let mut ext_buf = [0u8; 7];
    for (dst, &src) in ext_buf.iter_mut().zip(ext.as_bytes().iter()) {
        *dst = src.to_ascii_lowercase();
    }
    let ext_lower = std::str::from_utf8(&ext_buf[..ext.len()]).unwrap_or("");
    matches!(
        ext_lower,
        // Keys, certificates, password vaults
        "pem" | "key" | "ppk" | "p12" | "pfx" | "jks" | "kdbx" | "crt" | "cer" | "gpg" | "asc"
        // Databases & structured app stores
        | "db" | "sqlite" | "sqlite3" | "mdb" | "accdb" | "sql" | "ldb" | "vscdb"
        // Office & personal documents
        | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "pdf" | "rtf" | "odt" | "ods" | "csv" | "md"
        // Source code & build scripts
        | "rs" | "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "py" | "go" | "java" | "kt" | "cs"
        | "c" | "cc" | "cpp" | "h" | "hpp" | "rb" | "php" | "swift" | "sh" | "ps1" | "bat" | "cmd"
        // Configs & manifests
        | "toml" | "yaml" | "yml" | "ini" | "cfg" | "conf" | "env"
        // Executables & libraries
        | "exe" | "dll" | "msi" | "sys" | "so" | "dylib"
        // Game saves & personal media/archives
        | "sav" | "save" | "psd" | "ai" | "fig" | "blend" | "mp4" | "mov" | "mkv" | "raw" | "cr2" | "nef"
    )
}

#[inline]
fn effective_file_bytes(node: &TreeNode) -> u64 {
    if node.is_hardlink_duplicate || node.is_cloud_placeholder {
        return 0;
    }
    if node.allocated_bytes > 0 {
        node.allocated_bytes
    } else {
        node.logical_bytes
    }
}

fn is_ai_weight_extension(name: &str) -> bool {
    let Some((_, ext)) = name.rsplit_once('.') else {
        return false;
    };
    ext.eq_ignore_ascii_case("gguf")
        || ext.eq_ignore_ascii_case("safetensors")
        || ext.eq_ignore_ascii_case("ckpt")
        || ext.eq_ignore_ascii_case("onnx")
        || ext.eq_ignore_ascii_case("pth")
        || ext.eq_ignore_ascii_case("pt")
}

fn is_log_or_dump_extension(name: &str) -> bool {
    let Some((_, ext)) = name.rsplit_once('.') else {
        return false;
    };
    ext.eq_ignore_ascii_case("log")
        || ext.eq_ignore_ascii_case("dmp")
        || ext.eq_ignore_ascii_case("tmp")
}

#[inline]
fn compute_ratio_bps(matched: u64, total: u64) -> u16 {
    if total == 0 {
        return 0;
    }
    let bps = (u128::from(matched) * 10_000) / u128::from(total);
    u16::try_from(bps.min(10_000)).unwrap_or(10_000)
}
