use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};

use core_mft::{DirectoryTree, NodeId, TreeNode};
use core_protocol::{
    compute_path_hash, normalize_path_for_hash, normalize_volume, DiffNode,
    DEFAULT_DIFF_NOISE_THRESHOLD_BYTES, ROOT_PARENT_HASH,
};
use core_rules::{
    CompiledRuleEngine, NodeClassification, ProfileConfig, RiskLevel, RuleCategory,
    TreeClassification,
};
use core_snapshot::{DiffOptions, DiffSortMode, PruneOptions};

use crate::dto::{
    decode_path_hash, encode_path_hash, is_path_ignored, match_origin_kind, BreadcrumbItemDto,
    CommandError, DirectoryProfileDto, ExplorerChildrenResponse, ExplorerMode, ExplorerRiskFilter,
    ExplorerRowDto, LargeFileExtensionGroup, LargeFileItemDto, LargeFileSortBy, LargeFilesResponse,
    RiskStateDto, SearchNodesResponse, SoftwareAttributionDto, SubtreeGovernanceSummaryDto,
    TreemapResponse, TreemapTileDto, DEFAULT_LARGE_FILES_LIMIT, DEFAULT_LARGE_FILE_MIN_BYTES,
    MAX_LARGE_FILES_LIMIT, MAX_SEARCH_WINDOW,
};
use crate::state::{
    join_win_path, select_active_base_snapshot, CachedVolumeScan, DesktopState, RISK_MASK_COMMAND,
    RISK_MASK_FORBIDDEN, RISK_MASK_MIGRATE, RISK_MASK_SAFE,
};

const DEFAULT_CHILDREN_LIMIT: usize = 200;
const MAX_CHILDREN_LIMIT: usize = 1_000;
const DEFAULT_TREEMAP_MAX_TILES: usize = 24;
const MIN_TREEMAP_MAX_TILES: usize = 4;
const MAX_TREEMAP_MAX_TILES: usize = 64;
const DEFAULT_SEARCH_LIMIT: usize = 100;
const MAX_SEARCH_LIMIT: usize = 500;

/// Cache key uniquely identifying a computed Diff tree so nested lazy expansion, Treemap drill-down,
/// and search within the same Diff session stay O(1) without recomputing linear merges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DiffCacheKey {
    pub volume: String,
    pub base_snapshot_id: String,
    pub target_snapshot_id: Option<String>,
    pub live_scanned_at: Option<i64>,
    pub noise_threshold_bytes: u64,
    pub snapshot_revision: u64,
}

/// Pre-indexed nested Diff tree built with `DiffOptions { preserve_ancestor_dirs: true, .. }`.
#[derive(Debug, Clone)]
pub(crate) struct CachedDiffTree {
    pub key: DiffCacheKey,
    pub root_hash: u64,
    pub nodes_by_hash: HashMap<u64, DiffNode>,
    pub children_by_parent: HashMap<u64, Vec<u64>>,
    pub positive_ancestor_hashes: HashSet<u64>,
}

impl CachedDiffTree {
    fn from_nodes(key: DiffCacheKey, canonical_volume: &str, nodes: Vec<DiffNode>) -> Self {
        let default_root_hash = compute_path_hash(canonical_volume);
        let mut root_hash = default_root_hash;
        let mut nodes_by_hash: HashMap<u64, DiffNode> = HashMap::with_capacity(nodes.len());
        let mut children_by_parent: HashMap<u64, Vec<u64>> = HashMap::new();

        for node in nodes {
            if node.parent_hash == ROOT_PARENT_HASH {
                root_hash = node.path_hash;
            } else {
                children_by_parent
                    .entry(node.parent_hash)
                    .or_default()
                    .push(node.path_hash);
            }
            nodes_by_hash.insert(node.path_hash, node);
        }

        for child_list in children_by_parent.values_mut() {
            child_list.sort_unstable_by(|a_hash, b_hash| {
                let a = nodes_by_hash.get(a_hash);
                let b = nodes_by_hash.get(b_hash);
                match (a, b) {
                    (Some(an), Some(bn)) => bn
                        .delta_bytes
                        .cmp(&an.delta_bytes)
                        .then_with(|| {
                            bn.delta_bytes
                                .unsigned_abs()
                                .cmp(&an.delta_bytes.unsigned_abs())
                        })
                        .then_with(|| bn.after_bytes.cmp(&an.after_bytes))
                        .then_with(|| an.name.to_lowercase().cmp(&bn.name.to_lowercase())),
                    _ => Ordering::Equal,
                }
            });
        }

        // Mark all nodes with positive growth and their ancestors for O(1) "changed" filtering.
        let mut positive_ancestor_hashes: HashSet<u64> = HashSet::new();
        for node in nodes_by_hash.values() {
            if node.delta_bytes > 0 {
                let mut cur = node.path_hash;
                let mut guard = 0usize;
                while cur != ROOT_PARENT_HASH && guard < 256 && positive_ancestor_hashes.insert(cur)
                {
                    guard += 1;
                    cur = nodes_by_hash
                        .get(&cur)
                        .map(|n| n.parent_hash)
                        .unwrap_or(ROOT_PARENT_HASH);
                }
            }
        }

        Self {
            key,
            root_hash,
            nodes_by_hash,
            children_by_parent,
            positive_ancestor_hashes,
        }
    }
}

/// Request arguments for `get_explorer_children`.
#[derive(Debug, Clone)]
pub struct ExplorerChildrenRequest {
    pub volume: String,
    pub mode: ExplorerMode,
    pub parent_path_hash: Option<String>,
    pub base_snapshot_id: Option<String>,
    pub target_snapshot_id: Option<String>,
    pub risk_filter: Option<ExplorerRiskFilter>,
    pub query: Option<String>,
    pub noise_threshold_bytes: Option<u64>,
    pub offset: Option<usize>,
    pub limit: Option<usize>,
}

/// Request arguments for `get_treemap_tiles`.
#[derive(Debug, Clone)]
pub struct TreemapTilesRequest {
    pub volume: String,
    pub mode: ExplorerMode,
    pub root_path_hash: Option<String>,
    pub base_snapshot_id: Option<String>,
    pub target_snapshot_id: Option<String>,
    pub max_tiles: Option<usize>,
    pub risk_filter: Option<ExplorerRiskFilter>,
    pub noise_threshold_bytes: Option<u64>,
}

/// Request arguments for `search_explorer_nodes`.
#[derive(Debug, Clone)]
pub struct SearchExplorerNodesRequest {
    pub volume: String,
    pub mode: ExplorerMode,
    pub query: String,
    pub risk_filter: Option<ExplorerRiskFilter>,
    pub base_snapshot_id: Option<String>,
    pub target_snapshot_id: Option<String>,
    pub offset: Option<usize>,
    pub limit: Option<usize>,
}

/// Request arguments for `get_large_files` (Spec 05 §7.1 & Spec 06 §3.3).
#[derive(Debug, Clone, Default)]
pub struct LargeFilesRequest {
    pub volume: String,
    pub min_bytes: Option<u64>,
    pub extension_group: Option<LargeFileExtensionGroup>,
    pub extensions: Option<Vec<String>>,
    pub query: Option<String>,
    pub limit: Option<usize>,
    pub sort_by: Option<LargeFileSortBy>,
}

#[derive(Debug, Clone)]
struct ResolvedRiskInfo {
    risk_state: RiskStateDto,
    is_container: bool,
    identity: Option<String>,
    category: Option<RuleCategory>,
    explain_summary: Option<String>,
    explain_impact: Option<String>,
    action_labels: Vec<String>,
    origin_kind: Option<String>,
}

impl DesktopState {
    /// Returns paginated direct children for either Stock mode (in-memory `DirectoryTree` via O(1)
    /// `dir_hash_index`) or Snapshot Diff mode (nested `preserve_ancestor_dirs: true` diff tree).
    pub fn get_explorer_children(
        &self,
        req: &ExplorerChildrenRequest,
    ) -> Result<ExplorerChildrenResponse, CommandError> {
        let canonical = normalize_volume(&req.volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;
        let parent_hash_opt = parse_optional_hash(req.parent_path_hash.as_deref())?;
        let risk_filter = req.risk_filter.unwrap_or(ExplorerRiskFilter::All);
        let query_lower = req
            .query
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(str::to_lowercase);
        let offset = req.offset.unwrap_or(0);
        let limit = req
            .limit
            .unwrap_or(DEFAULT_CHILDREN_LIMIT)
            .clamp(1, MAX_CHILDREN_LIMIT);

        match req.mode {
            ExplorerMode::Stock => self.get_stock_children(
                &canonical,
                parent_hash_opt,
                req.base_snapshot_id.as_deref(),
                risk_filter,
                query_lower.as_deref(),
                offset,
                limit,
            ),
            ExplorerMode::Diff => self.get_diff_children(
                &canonical,
                parent_hash_opt,
                req.base_snapshot_id.as_deref(),
                req.target_snapshot_id.as_deref(),
                risk_filter,
                query_lower.as_deref(),
                req.noise_threshold_bytes
                    .unwrap_or(DEFAULT_DIFF_NOISE_THRESHOLD_BYTES),
                offset,
                limit,
            ),
        }
    }

    /// Returns Top-N Squarified Treemap tiles under `root_path_hash` with automatic tail aggregation
    /// into a single `其他 (N 项)` bucket (Spec 03 §5.2).
    pub fn get_treemap_tiles(
        &self,
        req: &TreemapTilesRequest,
    ) -> Result<TreemapResponse, CommandError> {
        let canonical = normalize_volume(&req.volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;
        let root_hash_opt = parse_optional_hash(req.root_path_hash.as_deref())?;
        let risk_filter = req.risk_filter.unwrap_or(ExplorerRiskFilter::All);
        let max_tiles = req
            .max_tiles
            .unwrap_or(DEFAULT_TREEMAP_MAX_TILES)
            .clamp(MIN_TREEMAP_MAX_TILES, MAX_TREEMAP_MAX_TILES);

        let noise_threshold = req
            .noise_threshold_bytes
            .unwrap_or(DEFAULT_DIFF_NOISE_THRESHOLD_BYTES);

        // Fetch up to TREEMAP_MAX_COLLECT_CHILDREN in a SINGLE pass instead of looping
        // 1,000-item pages (which previously re-iterated and re-sorted all children on every page,
        // causing O(N^2 / 1000) degradation on large directories).
        const TREEMAP_MAX_COLLECT_CHILDREN: usize = 50_000;
        let children_resp = match req.mode {
            ExplorerMode::Stock => self.get_stock_children(
                &canonical,
                root_hash_opt,
                req.base_snapshot_id.as_deref(),
                risk_filter,
                None,
                0,
                TREEMAP_MAX_COLLECT_CHILDREN,
            )?,
            ExplorerMode::Diff => self.get_diff_children(
                &canonical,
                root_hash_opt,
                req.base_snapshot_id.as_deref(),
                req.target_snapshot_id.as_deref(),
                risk_filter,
                None,
                noise_threshold,
                0,
                TREEMAP_MAX_COLLECT_CHILDREN,
            )?,
        };

        let mut candidates: Vec<(u64, ExplorerRowDto)> = match req.mode {
            ExplorerMode::Stock => children_resp
                .items
                .into_iter()
                .filter_map(|row| (row.allocated_bytes > 0).then_some((row.allocated_bytes, row)))
                .collect(),
            ExplorerMode::Diff => {
                let positive: Vec<(u64, ExplorerRowDto)> = children_resp
                    .items
                    .iter()
                    .filter_map(|row| {
                        let d = row.delta_bytes.unwrap_or(0);
                        (d > 0).then_some((d as u64, row.clone()))
                    })
                    .collect();
                if !positive.is_empty() {
                    positive
                } else {
                    children_resp
                        .items
                        .into_iter()
                        .filter_map(|row| {
                            let abs_d = row.delta_bytes.unwrap_or(0).unsigned_abs();
                            (abs_d > 0).then_some((abs_d, row))
                        })
                        .collect()
                }
            }
        };

        candidates.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.name.to_lowercase().cmp(&b.1.name.to_lowercase()))
        });

        let total_metric_bytes: u64 = candidates
            .iter()
            .fold(0u64, |acc, (metric, _)| acc.saturating_add(*metric));

        let mut tiles: Vec<TreemapTileDto> = Vec::new();
        if candidates.len() <= max_tiles {
            for (metric_bytes, row) in candidates {
                tiles.push(row_to_treemap_tile(metric_bytes, row));
            }
        } else {
            let direct_count = max_tiles.saturating_sub(1);
            let mut tail_metric: u64 = 0;
            let mut tail_alloc: u64 = 0;
            let mut tail_delta: i64 = 0;
            let mut has_delta = false;
            let tail_count = candidates.len() - direct_count;

            for (idx, (metric_bytes, row)) in candidates.into_iter().enumerate() {
                if idx < direct_count {
                    tiles.push(row_to_treemap_tile(metric_bytes, row));
                } else {
                    tail_metric = tail_metric.saturating_add(metric_bytes);
                    tail_alloc = tail_alloc.saturating_add(row.allocated_bytes);
                    if let Some(d) = row.delta_bytes {
                        has_delta = true;
                        tail_delta = tail_delta.saturating_add(d);
                    }
                }
            }

            if tail_metric > 0 && tail_count > 0 {
                tiles.push(TreemapTileDto {
                    path_hash: None,
                    name: format!("其他 ({tail_count} 项)"),
                    full_path: children_resp.parent_path.clone(),
                    is_dir: false,
                    is_other_bucket: true,
                    other_count: tail_count,
                    metric_bytes: tail_metric,
                    allocated_bytes: tail_alloc,
                    delta_bytes: has_delta.then_some(tail_delta),
                    diff_kind: None,
                    risk_state: RiskStateDto::Unknown,
                    identity: Some(format!("尾部归并 {tail_count} 个较小项目")),
                    is_container: false,
                    subtree_summary: None,
                });
            }
        }

        Ok(TreemapResponse {
            volume: canonical,
            mode: req.mode,
            root_path_hash: children_resp.parent_path_hash,
            root_path: children_resp.parent_path,
            breadcrumbs: children_resp.breadcrumbs,
            total_metric_bytes,
            base_snapshot_id: children_resp.base_snapshot_id,
            target_snapshot_id: children_resp.target_snapshot_id,
            tiles,
        })
    }

    /// Searches across the active volume in Stock or Diff mode by case-insensitive substring match
    /// on path/name/identity combined with optional 5-state risk filtering and bounded pagination
    /// (`offset` / `limit` / `has_more` / `capped_at`, Spec 03 §5.2 & Spec 06 §3.2).
    pub fn search_explorer_nodes(
        &self,
        req: &SearchExplorerNodesRequest,
    ) -> Result<SearchNodesResponse, CommandError> {
        let canonical = normalize_volume(&req.volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;
        let trimmed_query = req.query.trim();
        let query_lower = trimmed_query.to_lowercase();
        let risk_filter = req.risk_filter.unwrap_or(ExplorerRiskFilter::All);
        let offset = req.offset.unwrap_or(0);
        let limit = req
            .limit
            .unwrap_or(DEFAULT_SEARCH_LIMIT)
            .clamp(1, MAX_SEARCH_LIMIT);

        match req.mode {
            ExplorerMode::Stock => self.search_stock_nodes(
                &canonical,
                trimmed_query,
                &query_lower,
                risk_filter,
                req.base_snapshot_id.as_deref(),
                offset,
                limit,
            ),
            ExplorerMode::Diff => self.search_diff_nodes(
                &canonical,
                trimmed_query,
                &query_lower,
                risk_filter,
                req.base_snapshot_id.as_deref(),
                req.target_snapshot_id.as_deref(),
                offset,
                limit,
            ),
        }
    }

    /// Computes a Layer 2 local structural profile (`DirectoryProfileDto`) for a directory node
    /// strictly from in-memory metadata + optional offline Authenticode verification (`file_contents_read == false`).
    pub fn get_node_profile(
        &self,
        volume: &str,
        path_hash_hex: &str,
        probe_authenticode: bool,
    ) -> Result<DirectoryProfileDto, CommandError> {
        let canonical = normalize_volume(volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;
        let path_hash = decode_path_hash(path_hash_hex)
            .map_err(|err| CommandError::new("invalid_request", err))?;

        let cache = self
            .cached_scans()
            .read()
            .map_err(|_| CommandError::new("internal_error", "cached_scans lock poisoned"))?;
        let Some(cached) = cache.get(&canonical) else {
            return Err(CommandError::new(
                "not_scanned",
                format!("卷 {canonical} 尚未在当前会话扫描，请先执行扫描后再查看本地目录画像"),
            ));
        };

        let Some(&node_id) = cached.dir_hash_index.get(&path_hash) else {
            return Err(CommandError::new(
                "node_not_found",
                format!("未在 {canonical} 目录索引中找到目标目录（仅目录支持结构画像）"),
            ));
        };

        let engine = self
            .rule_engine()
            .read()
            .map_err(|_| CommandError::new("internal_error", "rule_engine lock poisoned"))?;

        let cfg = ProfileConfig {
            probe_authenticode,
            ..ProfileConfig::default()
        };
        let profile = engine
            .profile_node(&cached.tree, node_id, &cfg)
            .ok_or_else(|| {
                CommandError::new("invalid_request", "目标节点不是有效目录，无法生成目录画像")
            })?;

        debug_assert!(!profile.file_contents_read);
        Ok(DirectoryProfileDto::from_profile(path_hash, profile))
    }

    /// Scans all leaf files in the cached in-memory `DirectoryTree` in a single linear pass using
    /// a bounded min-heap (`BinaryHeap`) to return the Top N largest files matching threshold,
    /// extension group / custom extensions, and optional query filters (Spec 05 §7.1).
    ///
    /// Strictly excludes directories, NTFS metadata (`is_meta`), cloud placeholders
    /// (`is_cloud_placeholder`), and secondary hard-link duplicates (`is_hardlink_duplicate`).
    pub fn get_large_files(
        &self,
        req: &LargeFilesRequest,
    ) -> Result<LargeFilesResponse, CommandError> {
        let canonical = normalize_volume(&req.volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;
        let min_bytes = req.min_bytes.unwrap_or(DEFAULT_LARGE_FILE_MIN_BYTES);
        let limit = req
            .limit
            .unwrap_or(DEFAULT_LARGE_FILES_LIMIT)
            .clamp(1, MAX_LARGE_FILES_LIMIT);
        let sort_by = req.sort_by.unwrap_or_default();
        let extension_group = req.extension_group.unwrap_or_default();
        let custom_extensions: Vec<String> = req
            .extensions
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .filter_map(|raw| normalize_custom_extension(raw))
            .collect();
        let query_lower = req
            .query
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(str::to_lowercase);

        // Snapshot persisted ignored paths BEFORE acquiring `cached_scans` / `rule_engine`.
        let ignored_paths = self.ignored_paths_snapshot();

        let cache = self
            .cached_scans()
            .read()
            .map_err(|_| CommandError::new("internal_error", "cached_scans lock poisoned"))?;
        let Some(cached) = cache.get(&canonical) else {
            return Err(CommandError::new(
                "not_scanned",
                format!("卷 {canonical} 尚未在当前会话扫描，请先执行扫描后再查看全盘大文件 Top N"),
            ));
        };

        let engine = self
            .rule_engine()
            .read()
            .map_err(|_| CommandError::new("internal_error", "rule_engine lock poisoned"))?;

        let vhdx_holes: HashMap<String, u64> = cached
            .summary
            .system_highlights
            .iter()
            .filter_map(|hl| {
                hl.compactable_hole_bytes
                    .map(|hole| (normalize_path_for_hash(&hl.path), hole))
            })
            .collect();

        let mut heap: BinaryHeap<LargeFileCandidate> = BinaryHeap::with_capacity(limit + 1);
        let mut total_matched_count: usize = 0;
        let mut total_matched_bytes: u64 = 0;

        for (idx, node) in cached.tree.nodes().iter().enumerate() {
            if node.parent.is_none()
                || node.is_dir
                || node.is_meta
                || node.is_cloud_placeholder
                || node.is_hardlink_duplicate
                || node.allocated_bytes < min_bytes
            {
                continue;
            }

            let ext_raw = extract_extension_slice(&node.name);
            if !extension_matches_filter(ext_raw, extension_group, &custom_extensions) {
                continue;
            }

            let node_id = NodeId(idx as u32);

            let mut full_path_opt: Option<String> = None;
            let mut full_path_lower_opt: Option<String> = None;

            if let Some(ref q) = query_lower {
                let name_matches = node.name.to_lowercase().contains(q);
                if !name_matches {
                    let full_path = display_node_path(&cached.tree, node_id);
                    let lower = full_path.to_lowercase();
                    let path_matches = lower.contains(q);
                    let meta_matches = if path_matches {
                        true
                    } else {
                        let attr_match = resolve_inherited_software_attribution(cached, node_id)
                            .is_some_and(|a| {
                                a.display_name.to_lowercase().contains(q)
                                    || a.publisher
                                        .as_deref()
                                        .is_some_and(|p| p.to_lowercase().contains(q))
                            });
                        if attr_match {
                            true
                        } else {
                            let ext_lower =
                                ext_raw.map(str::to_ascii_lowercase).unwrap_or_default();
                            let (_, id_opt) = resolve_large_file_risk(
                                cached, node_id, &full_path, &ext_lower, node, &engine,
                            );
                            id_opt.is_some_and(|id| id.to_lowercase().contains(q))
                        }
                    };
                    if !meta_matches {
                        continue;
                    }
                    full_path_opt = Some(full_path);
                    full_path_lower_opt = Some(lower);
                }
            }

            total_matched_count = total_matched_count.saturating_add(1);
            total_matched_bytes = total_matched_bytes.saturating_add(node.allocated_bytes);

            if heap.len() == limit {
                if let Some(worst) = heap.peek() {
                    let quick_reject = match sort_by {
                        LargeFileSortBy::SizeDesc => node.allocated_bytes < worst.allocated_bytes,
                        LargeFileSortBy::MtimeDesc => {
                            node.modified_time_ms < worst.modified_time_ms
                                || (node.modified_time_ms == worst.modified_time_ms
                                    && node.allocated_bytes < worst.allocated_bytes)
                        }
                        LargeFileSortBy::MtimeAsc => {
                            let cur_missing = node.modified_time_ms <= 0;
                            let worst_missing = worst.modified_time_ms <= 0;
                            (cur_missing && !worst_missing)
                                || (!cur_missing
                                    && !worst_missing
                                    && (node.modified_time_ms > worst.modified_time_ms
                                        || (node.modified_time_ms == worst.modified_time_ms
                                            && node.allocated_bytes < worst.allocated_bytes)))
                                || (cur_missing
                                    && worst_missing
                                    && node.allocated_bytes < worst.allocated_bytes)
                        }
                        LargeFileSortBy::NameAsc => false,
                    };
                    if quick_reject {
                        continue;
                    }
                }
            }

            let name_lower = node.name.to_lowercase();
            if heap.len() == limit && sort_by == LargeFileSortBy::NameAsc {
                if let Some(worst) = heap.peek() {
                    match name_lower.as_str().cmp(worst.name_lower.as_str()) {
                        Ordering::Greater => continue,
                        Ordering::Equal if node.allocated_bytes < worst.allocated_bytes => continue,
                        _ => {}
                    }
                }
            }

            let full_path =
                full_path_opt.unwrap_or_else(|| display_node_path(&cached.tree, node_id));
            let full_path_lower = full_path_lower_opt.unwrap_or_else(|| full_path.to_lowercase());
            let candidate = LargeFileCandidate {
                sort_by,
                allocated_bytes: node.allocated_bytes,
                modified_time_ms: node.modified_time_ms,
                name_lower,
                full_path_lower,
                node_id,
                full_path,
            };

            if heap.len() == limit {
                if let Some(worst) = heap.peek() {
                    if compare_large_file_best_first(&candidate, worst) != Ordering::Less {
                        continue;
                    }
                }
                heap.pop();
            }
            heap.push(candidate);
        }

        let mut winners = heap.into_vec();
        winners.sort_by(compare_large_file_best_first);

        let mut items: Vec<LargeFileItemDto> = Vec::with_capacity(winners.len());
        for cand in winners {
            let Some(node) = cached.tree.get(cand.node_id) else {
                continue;
            };
            let ext_lower = extract_extension_slice(&node.name)
                .map(str::to_ascii_lowercase)
                .unwrap_or_default();
            let parent_path = node
                .parent
                .map(|pid| display_node_path(&cached.tree, pid))
                .unwrap_or_else(|| format!("{canonical}\\"));
            let (risk_state, identity) = resolve_large_file_risk(
                cached,
                cand.node_id,
                &cand.full_path,
                &ext_lower,
                node,
                &engine,
            );
            let attributed_software = resolve_inherited_software_attribution(cached, cand.node_id)
                .map(SoftwareAttributionDto::from);
            let norm_path = normalize_path_for_hash(&cand.full_path);
            let compactable_hole_bytes = vhdx_holes.get(&norm_path).copied();
            let is_ignored = is_path_ignored(&cand.full_path, &ignored_paths);
            let path_hash = encode_path_hash(compute_path_hash(&cand.full_path));

            items.push(LargeFileItemDto {
                path_hash,
                name: node.name.clone(),
                full_path: cand.full_path,
                parent_path,
                extension: ext_lower,
                allocated_bytes: node.allocated_bytes,
                logical_bytes: node.logical_bytes,
                modified_time_ms: node.modified_time_ms,
                risk_state,
                identity,
                attributed_software,
                is_ignored,
                is_compressed_or_sparse: node.is_compressed_or_sparse,
                compactable_hole_bytes,
            });
        }

        Ok(LargeFilesResponse {
            volume: canonical,
            min_bytes,
            total_matched_count,
            total_matched_bytes,
            items,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn get_stock_children(
        &self,
        canonical: &str,
        parent_hash_opt: Option<u64>,
        base_snapshot_id: Option<&str>,
        risk_filter: ExplorerRiskFilter,
        query_lower: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<ExplorerChildrenResponse, CommandError> {
        let cache = self
            .cached_scans()
            .read()
            .map_err(|_| CommandError::new("internal_error", "cached_scans lock poisoned"))?;
        let Some(cached) = cache.get(canonical) else {
            return Err(CommandError::new(
                "not_scanned",
                format!("卷 {canonical} 尚未扫描，请先执行 MFT 秒扫或普通权限降级扫描"),
            ));
        };

        // Optional delta overlay in Stock mode when a baseline snapshot is explicitly provided
        // (or when filtering by "changed"). Acquire & release `snapshot_store` inside
        // `load_or_build_diff_tree` BEFORE acquiring `rule_engine` so the two locks never overlap.
        let optional_diff =
            if base_snapshot_id.is_some() || risk_filter == ExplorerRiskFilter::Changed {
                self.load_or_build_diff_tree(
                    canonical,
                    base_snapshot_id,
                    None,
                    Some(cached),
                    DEFAULT_DIFF_NOISE_THRESHOLD_BYTES,
                )
                .ok()
            } else {
                None
            };

        let engine = self
            .rule_engine()
            .read()
            .map_err(|_| CommandError::new("internal_error", "rule_engine lock poisoned"))?;

        let parent_id = resolve_stock_parent_node_id(cached, parent_hash_opt)?;
        let parent_node = cached
            .tree
            .get(parent_id)
            .ok_or_else(|| CommandError::new("node_not_found", "父目录节点不存在"))?;

        let parent_full_path = display_node_path(&cached.tree, parent_id);
        let parent_hash = compute_path_hash(&parent_full_path);
        let breadcrumbs = build_stock_breadcrumbs(&cached.tree, parent_id);
        let ignored_paths = self.ignored_paths_snapshot();

        let mut rows: Vec<ExplorerRowDto> = Vec::new();
        for child_id in cached.tree.children(parent_id) {
            let Some(child) = cached.tree.get(child_id) else {
                continue;
            };
            let child_full_path =
                join_win_path(parent_full_path.trim_end_matches('\\'), &child.name);
            let child_hash = compute_path_hash(&child_full_path);
            let risk_info = resolve_stock_risk(cached, child_id, &child_full_path, child, &engine);

            let (before_bytes, delta_bytes, diff_kind) = optional_diff
                .as_ref()
                .and_then(|dt| dt.nodes_by_hash.get(&child_hash))
                .map(|dn| (Some(dn.before_bytes), Some(dn.delta_bytes), Some(dn.kind)))
                .unwrap_or((None, None, None));

            if !stock_child_passes_filter(
                cached,
                child_id,
                child,
                &risk_info,
                delta_bytes,
                optional_diff.as_ref(),
                child_hash,
                risk_filter,
            ) {
                continue;
            }

            let attributed_software = cached
                .attributions_by_node
                .get(&child_id)
                .map(SoftwareAttributionDto::from);

            if let Some(q) = query_lower {
                let attr_matches = attributed_software.as_ref().is_some_and(|a| {
                    a.display_name.to_lowercase().contains(q)
                        || a.publisher
                            .as_deref()
                            .is_some_and(|p| p.to_lowercase().contains(q))
                });
                if !attr_matches
                    && !matches_query(
                        &child.name,
                        &child_full_path,
                        risk_info.identity.as_deref(),
                        q,
                    )
                {
                    continue;
                }
            }

            let subtree_summary = if child.is_dir {
                cached
                    .subtree_summaries
                    .get(&child_id)
                    .filter(|s| !s.is_empty())
                    .cloned()
            } else {
                None
            };

            let is_ignored = is_path_ignored(&child_full_path, &ignored_paths);
            rows.push(ExplorerRowDto {
                path_hash: encode_path_hash(child_hash),
                parent_hash: encode_path_hash(parent_hash),
                name: child.name.clone(),
                full_path: child_full_path,
                is_dir: child.is_dir,
                has_children: child.is_dir && child.first_child.is_some(),
                allocated_bytes: child.allocated_bytes,
                logical_bytes: child.logical_bytes,
                file_count: child.file_count,
                dir_count: child.dir_count,
                before_bytes,
                delta_bytes,
                diff_kind,
                risk_state: risk_info.risk_state,
                identity: risk_info.identity,
                category: risk_info.category,
                explain_summary: risk_info.explain_summary,
                explain_impact: risk_info.explain_impact,
                action_labels: risk_info.action_labels,
                origin_kind: risk_info.origin_kind,
                attributed_software,
                is_container: risk_info.is_container,
                subtree_summary,
                is_reparse_point: child.is_reparse_point,
                is_cloud_placeholder: child.is_cloud_placeholder,
                is_meta: child.is_meta,
                is_ignored,
            });
        }

        rows.sort_by(|a, b| {
            b.allocated_bytes
                .cmp(&a.allocated_bytes)
                .then_with(|| b.is_dir.cmp(&a.is_dir))
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });

        let total_children = rows.len();
        let page: Vec<ExplorerRowDto> = rows.into_iter().skip(offset).take(limit).collect();

        Ok(ExplorerChildrenResponse {
            volume: canonical.to_string(),
            mode: ExplorerMode::Stock,
            parent_path_hash: encode_path_hash(parent_hash),
            parent_path: parent_full_path,
            breadcrumbs,
            total_children,
            parent_metric_bytes: parent_node.allocated_bytes,
            base_snapshot_id: optional_diff
                .as_ref()
                .map(|d| d.key.base_snapshot_id.clone()),
            target_snapshot_id: None,
            items: page,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn get_diff_children(
        &self,
        canonical: &str,
        parent_hash_opt: Option<u64>,
        base_snapshot_id: Option<&str>,
        target_snapshot_id: Option<&str>,
        risk_filter: ExplorerRiskFilter,
        query_lower: Option<&str>,
        noise_threshold_bytes: u64,
        offset: usize,
        limit: usize,
    ) -> Result<ExplorerChildrenResponse, CommandError> {
        let cache = self
            .cached_scans()
            .read()
            .map_err(|_| CommandError::new("internal_error", "cached_scans lock poisoned"))?;
        let cached = cache.get(canonical);

        let diff_tree = self.load_or_build_diff_tree(
            canonical,
            base_snapshot_id,
            target_snapshot_id,
            cached,
            noise_threshold_bytes,
        )?;

        let engine = self
            .rule_engine()
            .read()
            .map_err(|_| CommandError::new("internal_error", "rule_engine lock poisoned"))?;

        let parent_hash = match parent_hash_opt {
            None | Some(ROOT_PARENT_HASH) => diff_tree.root_hash,
            Some(h) => h,
        };

        let root_display_path = format!("{canonical}\\");
        let (parent_path, parent_metric_bytes, breadcrumbs) =
            if let Some(parent_node) = diff_tree.nodes_by_hash.get(&parent_hash) {
                let path = normalize_display_path(
                    parent_node
                        .full_path
                        .as_deref()
                        .unwrap_or(&parent_node.name),
                    canonical,
                );
                let crumbs = build_diff_breadcrumbs(&diff_tree, parent_hash, canonical);
                let metric = if parent_node.delta_bytes > 0 {
                    parent_node.delta_bytes as u64
                } else {
                    parent_node
                        .delta_bytes
                        .unsigned_abs()
                        .max(parent_node.after_bytes)
                };
                (path, metric, crumbs)
            } else if parent_hash == diff_tree.root_hash {
                (
                    root_display_path.clone(),
                    0,
                    vec![BreadcrumbItemDto {
                        path_hash: encode_path_hash(diff_tree.root_hash),
                        name: root_display_path,
                        full_path: format!("{canonical}\\"),
                    }],
                )
            } else {
                return Err(CommandError::new(
                    "node_not_found",
                    "未在当前快照对比 Diff 树中找到指定父目录",
                ));
            };

        let child_hashes = diff_tree
            .children_by_parent
            .get(&parent_hash)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let ignored_paths = self.ignored_paths_snapshot();

        let mut rows: Vec<ExplorerRowDto> = Vec::new();
        for &child_hash in child_hashes {
            let Some(diff_node) = diff_tree.nodes_by_hash.get(&child_hash) else {
                continue;
            };
            let full_path = normalize_display_path(
                diff_node.full_path.as_deref().unwrap_or(&diff_node.name),
                canonical,
            );
            let risk_info = resolve_diff_risk(diff_node, &full_path, cached, &engine);
            let has_children = diff_node.is_dir
                && diff_tree
                    .children_by_parent
                    .get(&child_hash)
                    .is_some_and(|list| !list.is_empty());

            if !diff_node_passes_filter(
                diff_node,
                &risk_info,
                &diff_tree,
                cached,
                &engine,
                risk_filter,
                has_children,
            ) {
                continue;
            }

            let live_node_id = cached.and_then(|c| c.dir_hash_index.get(&child_hash).copied());
            let live_meta = live_node_id.and_then(|nid| cached.and_then(|c| c.tree.get(nid)));
            let attributed_software = live_node_id
                .and_then(|nid| cached.and_then(|c| c.attributions_by_node.get(&nid)))
                .map(SoftwareAttributionDto::from);

            if let Some(q) = query_lower {
                let attr_matches = attributed_software.as_ref().is_some_and(|a| {
                    a.display_name.to_lowercase().contains(q)
                        || a.publisher
                            .as_deref()
                            .is_some_and(|p| p.to_lowercase().contains(q))
                });
                if !attr_matches
                    && !matches_query(
                        &diff_node.name,
                        &full_path,
                        risk_info.identity.as_deref(),
                        q,
                    )
                {
                    continue;
                }
            }

            let subtree_summary = live_node_id.and_then(|nid| {
                cached
                    .and_then(|c| c.subtree_summaries.get(&nid))
                    .filter(|s| !s.is_empty())
                    .cloned()
            });

            let is_ignored = is_path_ignored(&full_path, &ignored_paths);
            rows.push(ExplorerRowDto {
                path_hash: encode_path_hash(child_hash),
                parent_hash: encode_path_hash(parent_hash),
                name: diff_node.name.clone(),
                full_path,
                is_dir: diff_node.is_dir,
                has_children,
                allocated_bytes: diff_node.after_bytes,
                logical_bytes: live_meta.map_or(diff_node.after_bytes, |n| n.logical_bytes),
                file_count: diff_node.after_file_count,
                dir_count: live_meta.map_or(0, |n| n.dir_count),
                before_bytes: Some(diff_node.before_bytes),
                delta_bytes: Some(diff_node.delta_bytes),
                diff_kind: Some(diff_node.kind),
                risk_state: risk_info.risk_state,
                identity: risk_info.identity,
                category: risk_info.category,
                explain_summary: risk_info.explain_summary,
                explain_impact: risk_info.explain_impact,
                action_labels: risk_info.action_labels,
                origin_kind: risk_info.origin_kind,
                attributed_software,
                is_container: risk_info.is_container,
                subtree_summary,
                is_reparse_point: live_meta.is_some_and(|n| n.is_reparse_point),
                is_cloud_placeholder: live_meta.is_some_and(|n| n.is_cloud_placeholder),
                is_meta: live_meta.is_some_and(|n| n.is_meta),
                is_ignored,
            });
        }

        let total_children = rows.len();
        let page: Vec<ExplorerRowDto> = rows.into_iter().skip(offset).take(limit).collect();

        Ok(ExplorerChildrenResponse {
            volume: canonical.to_string(),
            mode: ExplorerMode::Diff,
            parent_path_hash: encode_path_hash(parent_hash),
            parent_path,
            breadcrumbs,
            total_children,
            parent_metric_bytes,
            base_snapshot_id: Some(diff_tree.key.base_snapshot_id),
            target_snapshot_id: diff_tree.key.target_snapshot_id,
            items: page,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn search_stock_nodes(
        &self,
        canonical: &str,
        raw_query: &str,
        query_lower: &str,
        risk_filter: ExplorerRiskFilter,
        base_snapshot_id: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<SearchNodesResponse, CommandError> {
        let cache = self
            .cached_scans()
            .read()
            .map_err(|_| CommandError::new("internal_error", "cached_scans lock poisoned"))?;
        let Some(cached) = cache.get(canonical) else {
            return Err(CommandError::new(
                "not_scanned",
                format!("卷 {canonical} 尚未扫描，请先执行扫描后再检索路径"),
            ));
        };

        if offset >= MAX_SEARCH_WINDOW {
            return Ok(SearchNodesResponse {
                volume: canonical.to_string(),
                mode: ExplorerMode::Stock,
                query: raw_query.to_string(),
                total_matched: 0,
                offset,
                limit,
                has_more: false,
                capped_at: Some(MAX_SEARCH_WINDOW),
                items: Vec::new(),
            });
        }
        let window_cap = offset.saturating_add(limit).min(MAX_SEARCH_WINDOW);

        // Acquire & release `snapshot_store` inside `load_or_build_diff_tree` BEFORE acquiring
        // `rule_engine` so the two locks never overlap.
        let optional_diff =
            if base_snapshot_id.is_some() || risk_filter == ExplorerRiskFilter::Changed {
                self.load_or_build_diff_tree(
                    canonical,
                    base_snapshot_id,
                    None,
                    Some(cached),
                    DEFAULT_DIFF_NOISE_THRESHOLD_BYTES,
                )
                .ok()
            } else {
                None
            };

        let engine = self
            .rule_engine()
            .read()
            .map_err(|_| CommandError::new("internal_error", "rule_engine lock poisoned"))?;

        if cached.tree.is_empty() {
            return Ok(SearchNodesResponse {
                volume: canonical.to_string(),
                mode: ExplorerMode::Stock,
                query: raw_query.to_string(),
                total_matched: 0,
                offset,
                limit,
                has_more: false,
                capped_at: None,
                items: Vec::new(),
            });
        }

        let root_id = cached.tree.root_id();
        let Some(root_node) = cached.tree.get(root_id) else {
            return Ok(SearchNodesResponse {
                volume: canonical.to_string(),
                mode: ExplorerMode::Stock,
                query: raw_query.to_string(),
                total_matched: 0,
                offset,
                limit,
                has_more: false,
                capped_at: None,
                items: Vec::new(),
            });
        };

        let query_empty = query_lower.is_empty();

        // Fast path for rule-classified actionable risk tabs (`Safe` / `Command` / `Migrate`):
        // every matching node lives in `cached.classification.items`, so scanning it directly is
        let ignored_paths = self.ignored_paths_snapshot();
        // O(|classified|) instead of walking 1M+ tree nodes, AND lets us skip redundant nested
        // descendants that already share the same risk level with an ancestor.
        if let Some(target_level) = match risk_filter {
            ExplorerRiskFilter::Safe => Some(RiskLevel::Safe),
            ExplorerRiskFilter::Command => Some(RiskLevel::Command),
            ExplorerRiskFilter::Migrate => Some(RiskLevel::Migrate),
            _ => None,
        } {
            let mut matched: Vec<(String, ExplorerRowDto)> = Vec::new();
            if let Some(cls) = cached.classification.as_ref() {
                for hit in &cls.items {
                    if hit.risk_level != target_level {
                        continue;
                    }
                    if has_same_risk_strict_ancestor(
                        &cached.tree,
                        hit.node_id,
                        target_level,
                        &cached.class_by_node,
                        cls,
                    ) {
                        continue;
                    }
                    let Some(child) = cached.tree.get(hit.node_id) else {
                        continue;
                    };
                    let full_path = display_node_path(&cached.tree, hit.node_id);
                    let attributed_software = cached
                        .attributions_by_node
                        .get(&hit.node_id)
                        .map(SoftwareAttributionDto::from);

                    if !query_empty {
                        let attr_matches = attributed_software.as_ref().is_some_and(|a| {
                            a.display_name.to_lowercase().contains(query_lower)
                                || a.publisher
                                    .as_deref()
                                    .is_some_and(|p| p.to_lowercase().contains(query_lower))
                        });
                        if !attr_matches
                            && !matches_query(&child.name, &full_path, Some(&hit.name), query_lower)
                        {
                            continue;
                        }
                    }

                    let child_hash = compute_path_hash(&full_path);
                    let parent_hash = child
                        .parent
                        .map(|pid| compute_path_hash(&display_node_path(&cached.tree, pid)))
                        .unwrap_or(ROOT_PARENT_HASH);
                    let risk_info = from_node_classification(hit);
                    let (before_bytes, delta_bytes, diff_kind) = optional_diff
                        .as_ref()
                        .and_then(|dt| dt.nodes_by_hash.get(&child_hash))
                        .map(|dn| (Some(dn.before_bytes), Some(dn.delta_bytes), Some(dn.kind)))
                        .unwrap_or((None, None, None));

                    let subtree_summary = if child.is_dir {
                        cached
                            .subtree_summaries
                            .get(&hit.node_id)
                            .filter(|s| !s.is_empty())
                            .cloned()
                    } else {
                        None
                    };

                    let full_path_lower = full_path.to_lowercase();
                    let is_ignored = is_path_ignored(&full_path, &ignored_paths);
                    matched.push((
                        full_path_lower,
                        ExplorerRowDto {
                            path_hash: encode_path_hash(child_hash),
                            parent_hash: encode_path_hash(parent_hash),
                            name: child.name.clone(),
                            full_path,
                            is_dir: child.is_dir,
                            has_children: child.is_dir && child.first_child.is_some(),
                            allocated_bytes: child.allocated_bytes,
                            logical_bytes: child.logical_bytes,
                            file_count: child.file_count,
                            dir_count: child.dir_count,
                            before_bytes,
                            delta_bytes,
                            diff_kind,
                            risk_state: risk_info.risk_state,
                            identity: risk_info.identity,
                            category: risk_info.category,
                            explain_summary: risk_info.explain_summary,
                            explain_impact: risk_info.explain_impact,
                            action_labels: risk_info.action_labels,
                            origin_kind: risk_info.origin_kind,
                            attributed_software,
                            is_container: risk_info.is_container,
                            subtree_summary,
                            is_reparse_point: child.is_reparse_point,
                            is_cloud_placeholder: child.is_cloud_placeholder,
                            is_meta: child.is_meta,
                            is_ignored,
                        },
                    ));
                }
            }

            matched.sort_by(|(a_lower, a), (b_lower, b)| {
                b.allocated_bytes
                    .cmp(&a.allocated_bytes)
                    .then_with(|| b.is_dir.cmp(&a.is_dir))
                    .then_with(|| a_lower.cmp(b_lower))
            });

            let total_matched = matched.len();
            let effective_cap = total_matched.min(MAX_SEARCH_WINDOW);
            let end = window_cap.min(effective_cap);
            let start = offset.min(end);
            let items: Vec<ExplorerRowDto> = matched
                .into_iter()
                .skip(start)
                .take(end.saturating_sub(start))
                .map(|(_, row)| row)
                .collect();
            let has_more = end < effective_cap;
            let capped_at = (total_matched > MAX_SEARCH_WINDOW).then_some(MAX_SEARCH_WINDOW);

            return Ok(SearchNodesResponse {
                volume: canonical.to_string(),
                mode: ExplorerMode::Stock,
                query: raw_query.to_string(),
                total_matched,
                offset,
                limit,
                has_more,
                capped_at,
                items,
            });
        }

        let query_can_match_blacklist_identity =
            !query_empty && "受保护系统目录".contains(query_lower);
        let query_can_match_meta_identity =
            !query_empty && "ntfs 文件系统元文件".contains(query_lower);
        let need_risk_for_filter = !matches!(
            risk_filter,
            ExplorerRiskFilter::All | ExplorerRiskFilter::Changed
        );
        let need_diff_lookup =
            optional_diff.is_some() && risk_filter == ExplorerRiskFilter::Changed;

        let root_path_lower = root_node.name.to_lowercase();
        let root_matches_query = query_empty || root_path_lower.contains(query_lower);

        let mut heap: BinaryHeap<StockSearchCandidate> = BinaryHeap::with_capacity(window_cap);
        let mut total_matched: usize = 0;

        let mut stack: Vec<(NodeId, String, String, bool, u64)> = vec![(
            root_id,
            root_node.name.clone(),
            root_path_lower,
            root_matches_query,
            compute_path_hash(&root_node.name),
        )];
        let mut child_path_buf = String::with_capacity(256);
        let mut child_path_lower_buf = String::with_capacity(256);

        while let Some((dir_id, dir_path, dir_path_lower, dir_matches_query, dir_hash)) =
            stack.pop()
        {
            let dir_trimmed = dir_path.trim_end_matches('\\');
            let dir_lower_trimmed = dir_path_lower.trim_end_matches('\\');

            for child_id in cached.tree.children(dir_id) {
                let Some(child) = cached.tree.get(child_id) else {
                    continue;
                };

                child_path_buf.clear();
                child_path_buf.push_str(dir_trimmed);
                child_path_buf.push('\\');
                child_path_buf.push_str(&child.name);

                let mut lower_computed = false;
                let path_matches_query = if dir_matches_query {
                    true
                } else {
                    build_lower_child_path(
                        &mut child_path_lower_buf,
                        dir_lower_trimmed,
                        &child.name,
                    );
                    lower_computed = true;
                    child_path_lower_buf.contains(query_lower)
                };

                if child.is_dir {
                    if !lower_computed {
                        build_lower_child_path(
                            &mut child_path_lower_buf,
                            dir_lower_trimmed,
                            &child.name,
                        );
                        lower_computed = true;
                    }
                    let child_hash = compute_path_hash(&child_path_buf);
                    stack.push((
                        child_id,
                        child_path_buf.clone(),
                        child_path_lower_buf.clone(),
                        path_matches_query,
                        child_hash,
                    ));
                }

                // Resolve lightweight risk/identity without allocating ExplorerRowDto or Strings.
                let cls_hit = cached.classification.as_ref().and_then(|cls| {
                    cached
                        .class_by_node
                        .get(&child_id)
                        .and_then(|&idx| cls.items.get(idx))
                });

                let (risk_state_opt, is_container_hit, identity_matches_query) = if let Some(hit) =
                    cls_hit
                {
                    let id_match = !path_matches_query
                        && !query_empty
                        && hit.name.to_lowercase().contains(query_lower);
                    (Some(RiskStateDto::from(hit.risk_level)), false, id_match)
                } else if need_risk_for_filter
                    || (!path_matches_query
                        && (query_can_match_blacklist_identity || query_can_match_meta_identity))
                {
                    if let Some(container_kind) = engine
                        .blacklist()
                        .classify_structural_container(&child_path_buf)
                    {
                        let id_match = !path_matches_query
                            && !query_empty
                            && container_kind
                                .identity()
                                .to_lowercase()
                                .contains(query_lower);
                        (Some(RiskStateDto::Unknown), true, id_match)
                    } else if engine
                        .blacklist()
                        .check_delete_forbidden(&child_path_buf)
                        .is_some()
                    {
                        (
                            Some(RiskStateDto::Forbidden),
                            false,
                            !path_matches_query && query_can_match_blacklist_identity,
                        )
                    } else if child.is_meta {
                        (
                            Some(RiskStateDto::Forbidden),
                            false,
                            !path_matches_query && query_can_match_meta_identity,
                        )
                    } else {
                        (Some(RiskStateDto::Unknown), false, false)
                    }
                } else {
                    (None, false, false)
                };

                let attr_matches_query = !path_matches_query
                    && !identity_matches_query
                    && !query_empty
                    && child.is_dir
                    && cached.attributions_by_node.get(&child_id).is_some_and(|a| {
                        a.display_name.to_lowercase().contains(query_lower)
                            || a.publisher
                                .as_deref()
                                .is_some_and(|p| p.to_lowercase().contains(query_lower))
                    });

                if !path_matches_query && !identity_matches_query && !attr_matches_query {
                    continue;
                }

                let delta_bytes = if need_diff_lookup {
                    let child_hash = compute_path_hash(&child_path_buf);
                    optional_diff
                        .as_ref()
                        .and_then(|dt| dt.nodes_by_hash.get(&child_hash))
                        .map(|dn| dn.delta_bytes)
                } else {
                    None
                };

                if let Some(risk_state) = risk_state_opt {
                    if !exact_risk_matches(risk_state, is_container_hit, delta_bytes, risk_filter) {
                        continue;
                    }
                } else if risk_filter == ExplorerRiskFilter::Changed
                    && !delta_bytes.is_some_and(|d| d > 0)
                {
                    continue;
                }

                total_matched += 1;

                if window_cap == 0 {
                    continue;
                }

                // O(1) fast reject against worst element in bounded Top-K heap before allocating.
                if heap.len() == window_cap {
                    if let Some(worst) = heap.peek() {
                        match (child.allocated_bytes, child.is_dir)
                            .cmp(&(worst.allocated_bytes, worst.is_dir))
                        {
                            Ordering::Less => continue,
                            Ordering::Equal => {
                                if !lower_computed {
                                    build_lower_child_path(
                                        &mut child_path_lower_buf,
                                        dir_lower_trimmed,
                                        &child.name,
                                    );
                                    lower_computed = true;
                                }
                                if child_path_lower_buf.as_str() >= worst.full_path_lower.as_str() {
                                    continue;
                                }
                            }
                            Ordering::Greater => {}
                        }
                    }
                }

                if !lower_computed {
                    build_lower_child_path(
                        &mut child_path_lower_buf,
                        dir_lower_trimmed,
                        &child.name,
                    );
                }
                if heap.len() == window_cap {
                    heap.pop();
                }
                heap.push(StockSearchCandidate {
                    allocated_bytes: child.allocated_bytes,
                    is_dir: child.is_dir,
                    full_path_lower: child_path_lower_buf.clone(),
                    node_id: child_id,
                    parent_hash: dir_hash,
                    full_path: child_path_buf.clone(),
                });
            }
        }

        let mut winners = heap.into_vec();
        winners.sort_by(|a, b| {
            b.allocated_bytes
                .cmp(&a.allocated_bytes)
                .then_with(|| b.is_dir.cmp(&a.is_dir))
                .then_with(|| a.full_path_lower.cmp(&b.full_path_lower))
        });

        let effective_cap = total_matched.min(MAX_SEARCH_WINDOW);
        let end = winners.len().min(effective_cap);
        let start = offset.min(end);
        let page_winners = winners
            .into_iter()
            .skip(start)
            .take(end.saturating_sub(start));
        let mut items: Vec<ExplorerRowDto> = Vec::with_capacity(end.saturating_sub(start));
        for cand in page_winners {
            let Some(child) = cached.tree.get(cand.node_id) else {
                continue;
            };
            let child_hash = compute_path_hash(&cand.full_path);
            let risk_info =
                resolve_stock_risk(cached, cand.node_id, &cand.full_path, child, &engine);
            let (before_bytes, delta_bytes, diff_kind) = optional_diff
                .as_ref()
                .and_then(|dt| dt.nodes_by_hash.get(&child_hash))
                .map(|dn| (Some(dn.before_bytes), Some(dn.delta_bytes), Some(dn.kind)))
                .unwrap_or((None, None, None));

            let subtree_summary = if child.is_dir {
                cached
                    .subtree_summaries
                    .get(&cand.node_id)
                    .filter(|s| !s.is_empty())
                    .cloned()
            } else {
                None
            };

            let attributed_software = cached
                .attributions_by_node
                .get(&cand.node_id)
                .map(SoftwareAttributionDto::from);

            let is_ignored = is_path_ignored(&cand.full_path, &ignored_paths);
            items.push(ExplorerRowDto {
                path_hash: encode_path_hash(child_hash),
                parent_hash: encode_path_hash(cand.parent_hash),
                name: child.name.clone(),
                full_path: cand.full_path,
                is_dir: child.is_dir,
                has_children: child.is_dir && child.first_child.is_some(),
                allocated_bytes: child.allocated_bytes,
                logical_bytes: child.logical_bytes,
                file_count: child.file_count,
                dir_count: child.dir_count,
                before_bytes,
                delta_bytes,
                diff_kind,
                risk_state: risk_info.risk_state,
                identity: risk_info.identity,
                category: risk_info.category,
                explain_summary: risk_info.explain_summary,
                explain_impact: risk_info.explain_impact,
                action_labels: risk_info.action_labels,
                origin_kind: risk_info.origin_kind,
                attributed_software,
                is_container: risk_info.is_container,
                subtree_summary,
                is_reparse_point: child.is_reparse_point,
                is_cloud_placeholder: child.is_cloud_placeholder,
                is_meta: child.is_meta,
                is_ignored,
            });
        }

        let has_more = end < effective_cap;
        let capped_at = (total_matched > MAX_SEARCH_WINDOW).then_some(MAX_SEARCH_WINDOW);

        Ok(SearchNodesResponse {
            volume: canonical.to_string(),
            mode: ExplorerMode::Stock,
            query: raw_query.to_string(),
            total_matched,
            offset,
            limit,
            has_more,
            capped_at,
            items,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn search_diff_nodes(
        &self,
        canonical: &str,
        raw_query: &str,
        query_lower: &str,
        risk_filter: ExplorerRiskFilter,
        base_snapshot_id: Option<&str>,
        target_snapshot_id: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<SearchNodesResponse, CommandError> {
        let cache = self
            .cached_scans()
            .read()
            .map_err(|_| CommandError::new("internal_error", "cached_scans lock poisoned"))?;
        let cached = cache.get(canonical);

        let diff_tree = self.load_or_build_diff_tree(
            canonical,
            base_snapshot_id,
            target_snapshot_id,
            cached,
            DEFAULT_DIFF_NOISE_THRESHOLD_BYTES,
        )?;

        if offset >= MAX_SEARCH_WINDOW {
            return Ok(SearchNodesResponse {
                volume: canonical.to_string(),
                mode: ExplorerMode::Diff,
                query: raw_query.to_string(),
                total_matched: 0,
                offset,
                limit,
                has_more: false,
                capped_at: Some(MAX_SEARCH_WINDOW),
                items: Vec::new(),
            });
        }
        let window_cap = offset.saturating_add(limit).min(MAX_SEARCH_WINDOW);

        let engine = self
            .rule_engine()
            .read()
            .map_err(|_| CommandError::new("internal_error", "rule_engine lock poisoned"))?;

        let ignored_paths = self.ignored_paths_snapshot();
        let mut heap: BinaryHeap<DiffSearchCandidate> = BinaryHeap::with_capacity(window_cap);
        let mut total_matched: usize = 0;

        for diff_node in diff_tree.nodes_by_hash.values() {
            if diff_node.parent_hash == ROOT_PARENT_HASH {
                continue;
            }
            let full_path = normalize_display_path(
                diff_node.full_path.as_deref().unwrap_or(&diff_node.name),
                canonical,
            );
            let risk_info = resolve_diff_risk(diff_node, &full_path, cached, &engine);

            let live_node_id =
                cached.and_then(|c| c.dir_hash_index.get(&diff_node.path_hash).copied());
            let attributed_software = live_node_id
                .and_then(|nid| cached.and_then(|c| c.attributions_by_node.get(&nid)))
                .map(SoftwareAttributionDto::from);

            if !query_lower.is_empty() {
                let attr_matches = attributed_software.as_ref().is_some_and(|a| {
                    a.display_name.to_lowercase().contains(query_lower)
                        || a.publisher
                            .as_deref()
                            .is_some_and(|p| p.to_lowercase().contains(query_lower))
                });
                if !attr_matches
                    && !matches_query(
                        &diff_node.name,
                        &full_path,
                        risk_info.identity.as_deref(),
                        query_lower,
                    )
                {
                    continue;
                }
            }

            if !exact_risk_matches(
                risk_info.risk_state,
                risk_info.is_container,
                Some(diff_node.delta_bytes),
                risk_filter,
            ) {
                continue;
            }

            total_matched += 1;

            if window_cap == 0 {
                continue;
            }

            let full_path_lower = full_path.to_lowercase();
            let candidate = DiffSearchCandidate {
                delta_bytes: diff_node.delta_bytes,
                allocated_bytes: diff_node.after_bytes,
                full_path_lower,
                path_hash: diff_node.path_hash,
                full_path,
            };

            if heap.len() == window_cap {
                if let Some(worst) = heap.peek() {
                    if compare_diff_search_best_first(&candidate, worst) != Ordering::Less {
                        continue;
                    }
                }
                heap.pop();
            }
            heap.push(candidate);
        }

        let mut winners = heap.into_vec();
        winners.sort_by(compare_diff_search_best_first);

        let effective_cap = total_matched.min(MAX_SEARCH_WINDOW);
        let end = winners.len().min(effective_cap);
        let start = offset.min(end);
        let mut items: Vec<ExplorerRowDto> = Vec::with_capacity(end.saturating_sub(start));
        for cand in winners
            .into_iter()
            .skip(start)
            .take(end.saturating_sub(start))
        {
            let Some(diff_node) = diff_tree.nodes_by_hash.get(&cand.path_hash) else {
                continue;
            };
            let risk_info = resolve_diff_risk(diff_node, &cand.full_path, cached, &engine);
            let live_node_id =
                cached.and_then(|c| c.dir_hash_index.get(&diff_node.path_hash).copied());
            let live_meta = live_node_id.and_then(|nid| cached.and_then(|c| c.tree.get(nid)));
            let attributed_software = live_node_id
                .and_then(|nid| cached.and_then(|c| c.attributions_by_node.get(&nid)))
                .map(SoftwareAttributionDto::from);
            let has_children = diff_node.is_dir
                && diff_tree
                    .children_by_parent
                    .get(&diff_node.path_hash)
                    .is_some_and(|list| !list.is_empty());
            let subtree_summary = live_node_id.and_then(|nid| {
                cached
                    .and_then(|c| c.subtree_summaries.get(&nid))
                    .filter(|s| !s.is_empty())
                    .cloned()
            });
            let is_ignored = is_path_ignored(&cand.full_path, &ignored_paths);
            items.push(ExplorerRowDto {
                path_hash: encode_path_hash(diff_node.path_hash),
                parent_hash: encode_path_hash(diff_node.parent_hash),
                name: diff_node.name.clone(),
                full_path: cand.full_path,
                is_dir: diff_node.is_dir,
                has_children,
                allocated_bytes: diff_node.after_bytes,
                logical_bytes: live_meta.map_or(diff_node.after_bytes, |n| n.logical_bytes),
                file_count: diff_node.after_file_count,
                dir_count: live_meta.map_or(0, |n| n.dir_count),
                before_bytes: Some(diff_node.before_bytes),
                delta_bytes: Some(diff_node.delta_bytes),
                diff_kind: Some(diff_node.kind),
                risk_state: risk_info.risk_state,
                identity: risk_info.identity,
                category: risk_info.category,
                explain_summary: risk_info.explain_summary,
                explain_impact: risk_info.explain_impact,
                action_labels: risk_info.action_labels,
                origin_kind: risk_info.origin_kind,
                attributed_software,
                is_container: risk_info.is_container,
                subtree_summary,
                is_reparse_point: live_meta.is_some_and(|n| n.is_reparse_point),
                is_cloud_placeholder: live_meta.is_some_and(|n| n.is_cloud_placeholder),
                is_meta: live_meta.is_some_and(|n| n.is_meta),
                is_ignored,
            });
        }

        let has_more = end < effective_cap;
        let capped_at = (total_matched > MAX_SEARCH_WINDOW).then_some(MAX_SEARCH_WINDOW);

        Ok(SearchNodesResponse {
            volume: canonical.to_string(),
            mode: ExplorerMode::Diff,
            query: raw_query.to_string(),
            total_matched,
            offset,
            limit,
            has_more,
            capped_at,
            items,
        })
    }

    fn load_or_build_diff_tree(
        &self,
        canonical: &str,
        requested_base_id: Option<&str>,
        requested_target_id: Option<&str>,
        cached_live: Option<&CachedVolumeScan>,
        noise_threshold_bytes: u64,
    ) -> Result<CachedDiffTree, CommandError> {
        let clean_base_id = requested_base_id.map(str::trim).filter(|s| !s.is_empty());
        let clean_target_id = requested_target_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let snapshot_revision = self.snapshot_revision();

        // Fast path: when base snapshot is explicitly specified (and target is either explicit or
        // live scan), check in-memory `diff_cache` BEFORE acquiring `snapshot_store` mutex/SQLite.
        if let Some(explicit_base) = clean_base_id {
            if clean_target_id.is_some() || cached_live.is_some() {
                let fast_key = DiffCacheKey {
                    volume: canonical.to_string(),
                    base_snapshot_id: explicit_base.to_string(),
                    target_snapshot_id: clean_target_id.clone(),
                    live_scanned_at: if clean_target_id.is_none() {
                        cached_live.map(|c| c.summary.scanned_at)
                    } else {
                        None
                    },
                    noise_threshold_bytes,
                    snapshot_revision,
                };
                if let Ok(guard) = self.diff_cache().read() {
                    if let Some(existing) = guard.as_ref() {
                        if existing.key == fast_key {
                            return Ok(existing.clone());
                        }
                    }
                }
            }
        }

        let store = self
            .snapshot_store()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "snapshot_store lock poisoned"))?;
        let snapshots = store
            .list_snapshots(Some(canonical))
            .map_err(CommandError::from_snapshot)?;

        let base_meta = select_active_base_snapshot(
            &snapshots,
            requested_base_id,
            if clean_target_id.is_none() {
                cached_live.map(|c| &c.summary)
            } else {
                None
            },
            if clean_target_id.is_none() {
                cached_live.and_then(|c| c.auto_snapshot_id.as_deref())
            } else {
                None
            },
        )
        .ok_or_else(|| {
            CommandError::new(
                "no_baseline_snapshot",
                format!("卷 {canonical} 暂无历史基准快照，请先拍摄至少一份快照后再启用 Diff 对比"),
            )
        })?;

        let resolved_target_id = match clean_target_id {
            Some(tid) => Some(tid),
            None => {
                if cached_live.is_some() {
                    None
                } else if let Some(newest) = snapshots.first().filter(|s| s.id != base_meta.id) {
                    Some(newest.id.clone())
                } else {
                    return Err(CommandError::new(
                        "not_scanned",
                        format!(
                            "卷 {canonical} 尚未执行实时扫描，请先扫描或选择另一份目标快照进行对比"
                        ),
                    ));
                }
            }
        };

        let key = DiffCacheKey {
            volume: canonical.to_string(),
            base_snapshot_id: base_meta.id.clone(),
            target_snapshot_id: resolved_target_id.clone(),
            live_scanned_at: if resolved_target_id.is_none() {
                cached_live.map(|c| c.summary.scanned_at)
            } else {
                None
            },
            noise_threshold_bytes,
            snapshot_revision,
        };

        if let Ok(guard) = self.diff_cache().read() {
            if let Some(existing) = guard.as_ref() {
                if existing.key == key {
                    return Ok(existing.clone());
                }
            }
        }

        let diff_opts = DiffOptions {
            noise_threshold_bytes,
            include_unchanged: false,
            preserve_ancestor_dirs: true,
            resolve_full_paths: true,
            sort_mode: DiffSortMode::DeltaDesc,
            limit: None,
        };

        let summary = match (&resolved_target_id, cached_live) {
            (Some(target_id), _) => store
                .diff_snapshots(&base_meta.id, target_id, &diff_opts)
                .map_err(CommandError::from_snapshot)?,
            (None, Some(live)) => store
                .diff_snapshot_with_tree(
                    &base_meta.id,
                    &live.summary,
                    &live.tree,
                    &PruneOptions::default(),
                    &diff_opts,
                )
                .map_err(CommandError::from_snapshot)?,
            (None, None) => {
                return Err(CommandError::new(
                    "not_scanned",
                    format!("卷 {canonical} 尚未执行实时扫描"),
                ));
            }
        };

        let built = CachedDiffTree::from_nodes(key, canonical, summary.nodes);
        if let Ok(mut guard) = self.diff_cache().write() {
            *guard = Some(built.clone());
        }
        Ok(built)
    }
}

/// Precomputed O(1) lookup indices built from a scanned volume's `DirectoryTree` and Layer 1
/// `TreeClassification`.
pub(crate) struct ClassificationIndices {
    pub class_by_node: HashMap<NodeId, usize>,
    pub class_by_norm_path: HashMap<String, usize>,
    pub risk_ancestor_mask: HashMap<NodeId, u8>,
    pub subtree_summaries: HashMap<NodeId, SubtreeGovernanceSummaryDto>,
}

/// Builds fast O(1) lookup indices (`class_by_node`, `class_by_norm_path`, `risk_ancestor_mask`,
/// and non-overlapping `subtree_summaries`) for a scanned volume's `DirectoryTree` and Layer 1
/// `TreeClassification`.
pub(crate) fn build_classification_indices(
    tree: &DirectoryTree,
    classification: &TreeClassification,
    engine: &CompiledRuleEngine,
) -> ClassificationIndices {
    let mut class_by_node = HashMap::with_capacity(classification.items.len());
    let mut class_by_norm_path = HashMap::with_capacity(classification.items.len());
    let mut risk_ancestor_mask: HashMap<NodeId, u8> = HashMap::new();
    let mut subtree_summaries: HashMap<NodeId, SubtreeGovernanceSummaryDto> = HashMap::new();

    for (idx, item) in classification.items.iter().enumerate() {
        class_by_node.insert(item.node_id, idx);
        class_by_norm_path.insert(normalize_path_for_hash(&item.path), idx);
        let bit = risk_level_bit(item.risk_level);
        mark_ancestor_mask(tree, item.node_id, bit, &mut risk_ancestor_mask);
    }

    // Aggregate non-overlapping actionable governance bytes/counts onto strict ancestor
    // directories so container directories (like `C:\Users` / `AppData`) immediately show how
    // much inside them is cleanable, compactable, or movable without double-counting nested hits.
    for item in &classification.items {
        if matches!(item.risk_level, RiskLevel::Forbidden) {
            continue;
        }
        if has_classified_strict_ancestor(tree, item.node_id, &class_by_node) {
            continue;
        }
        let mut cur = tree.get(item.node_id).and_then(|n| n.parent);
        let mut guard = 0usize;
        while let Some(anc_id) = cur {
            guard += 1;
            if guard > 256 {
                break;
            }
            let entry = subtree_summaries.entry(anc_id).or_default();
            match item.risk_level {
                RiskLevel::Safe => {
                    entry.safe_bytes = entry.safe_bytes.saturating_add(item.allocated_bytes);
                    entry.safe_count += 1;
                }
                RiskLevel::Command => {
                    entry.command_bytes = entry.command_bytes.saturating_add(item.allocated_bytes);
                    entry.command_count += 1;
                }
                RiskLevel::Migrate => {
                    entry.migrate_bytes = entry.migrate_bytes.saturating_add(item.allocated_bytes);
                    entry.migrate_count += 1;
                }
                RiskLevel::Forbidden => {}
            }
            cur = tree.get(anc_id).and_then(|n| n.parent);
        }
    }

    // Also mark shallow truly-forbidden system directories (depth <= 4, excluding structural
    // containers such as `C:\Users`, `%USERPROFILE%`, `AppData`, `Downloads`, `Program Files`,
    // `ProgramData`) so filtering by `Forbidden` surfaces ancestors only when a genuine protected
    // subtree (e.g. `Windows`, `WindowsApps`, `Packages`, `OneDrive`) exists beneath them.
    if !tree.is_empty() {
        let root_id = tree.root_id();
        if let Some(root_node) = tree.get(root_id) {
            let mut stack: Vec<(NodeId, String, usize)> =
                vec![(root_id, root_node.name.clone(), 0)];
            while let Some((dir_id, dir_path, depth)) = stack.pop() {
                if depth >= 4 {
                    continue;
                }
                for child_id in tree.children(dir_id) {
                    let Some(child) = tree.get(child_id) else {
                        continue;
                    };
                    if !child.is_dir {
                        continue;
                    }
                    let child_path = join_win_path(&dir_path, &child.name);
                    if engine
                        .blacklist()
                        .check_delete_forbidden(&child_path)
                        .is_some()
                        && engine
                            .blacklist()
                            .classify_structural_container(&child_path)
                            .is_none()
                    {
                        mark_ancestor_mask(
                            tree,
                            child_id,
                            RISK_MASK_FORBIDDEN,
                            &mut risk_ancestor_mask,
                        );
                    }
                    stack.push((child_id, child_path, depth + 1));
                }
            }
        }
    }

    ClassificationIndices {
        class_by_node,
        class_by_norm_path,
        risk_ancestor_mask,
        subtree_summaries,
    }
}

fn has_classified_strict_ancestor(
    tree: &DirectoryTree,
    start: NodeId,
    class_by_node: &HashMap<NodeId, usize>,
) -> bool {
    let mut cur = tree.get(start).and_then(|n| n.parent);
    let mut guard = 0usize;
    while let Some(id) = cur {
        guard += 1;
        if guard > 256 {
            break;
        }
        if class_by_node.contains_key(&id) {
            return true;
        }
        cur = tree.get(id).and_then(|n| n.parent);
    }
    false
}

/// Returns `true` when `start` has a strict ancestor that was classified with the exact same
/// `RiskLevel` (e.g. a `Safe` cache directory inside an already-`Safe` parent). Cross-risk
/// descendants (such as a `Safe` cache folder nested inside a `Migrate` data folder) return
/// `false` so they still surface directly in the `可直清` flat view.
fn has_same_risk_strict_ancestor(
    tree: &DirectoryTree,
    start: NodeId,
    target_level: RiskLevel,
    class_by_node: &HashMap<NodeId, usize>,
    classification: &TreeClassification,
) -> bool {
    let mut cur = tree.get(start).and_then(|n| n.parent);
    let mut guard = 0usize;
    while let Some(id) = cur {
        guard += 1;
        if guard > 256 {
            break;
        }
        if let Some(&idx) = class_by_node.get(&id) {
            if classification
                .items
                .get(idx)
                .is_some_and(|hit| hit.risk_level == target_level)
            {
                return true;
            }
        }
        cur = tree.get(id).and_then(|n| n.parent);
    }
    false
}

fn mark_ancestor_mask(
    tree: &DirectoryTree,
    start: NodeId,
    bit: u8,
    masks: &mut HashMap<NodeId, u8>,
) {
    let mut cur = Some(start);
    let mut guard = 0usize;
    while let Some(id) = cur {
        guard += 1;
        if guard > 256 {
            break;
        }
        let entry = masks.entry(id).or_insert(0);
        if (*entry & bit) == bit {
            break;
        }
        *entry |= bit;
        cur = tree.get(id).and_then(|n| n.parent);
    }
}

const fn risk_level_bit(level: RiskLevel) -> u8 {
    match level {
        RiskLevel::Safe => RISK_MASK_SAFE,
        RiskLevel::Command => RISK_MASK_COMMAND,
        RiskLevel::Migrate => RISK_MASK_MIGRATE,
        RiskLevel::Forbidden => RISK_MASK_FORBIDDEN,
    }
}

fn parse_optional_hash(hex_opt: Option<&str>) -> Result<Option<u64>, CommandError> {
    match hex_opt.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(hex) => decode_path_hash(hex)
            .map(Some)
            .map_err(|err| CommandError::new("invalid_request", err)),
    }
}

fn resolve_stock_parent_node_id(
    cached: &CachedVolumeScan,
    parent_hash_opt: Option<u64>,
) -> Result<NodeId, CommandError> {
    if cached.tree.is_empty() {
        return Err(CommandError::new("not_scanned", "当前扫描目录树为空"));
    }
    match parent_hash_opt {
        None | Some(ROOT_PARENT_HASH) => Ok(cached.tree.root_id()),
        Some(hash) => cached
            .dir_hash_index
            .get(&hash)
            .copied()
            .ok_or_else(|| CommandError::new("node_not_found", "未在目录索引中找到指定父目录")),
    }
}

fn display_node_path(tree: &DirectoryTree, node_id: NodeId) -> String {
    let raw = tree.full_path(node_id);
    if raw.len() == 2 && raw.ends_with(':') {
        format!("{raw}\\")
    } else {
        raw
    }
}

fn normalize_display_path(raw: &str, canonical_volume: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case(canonical_volume) {
        format!("{canonical_volume}\\")
    } else if trimmed.len() == 2 && trimmed.ends_with(':') {
        format!("{trimmed}\\")
    } else {
        trimmed.to_string()
    }
}

fn build_stock_breadcrumbs(tree: &DirectoryTree, target_id: NodeId) -> Vec<BreadcrumbItemDto> {
    let mut chain: Vec<NodeId> = Vec::new();
    let mut cur = Some(target_id);
    let mut guard = 0usize;
    while let Some(id) = cur {
        guard += 1;
        if guard > 256 {
            break;
        }
        chain.push(id);
        cur = tree.get(id).and_then(|n| n.parent);
    }
    chain.reverse();

    chain
        .into_iter()
        .filter_map(|id| {
            let node = tree.get(id)?;
            let full_path = display_node_path(tree, id);
            let name = if node.parent.is_none() {
                full_path.clone()
            } else {
                node.name.clone()
            };
            Some(BreadcrumbItemDto {
                path_hash: encode_path_hash(compute_path_hash(&full_path)),
                name,
                full_path,
            })
        })
        .collect()
}

fn build_diff_breadcrumbs(
    diff_tree: &CachedDiffTree,
    target_hash: u64,
    canonical_volume: &str,
) -> Vec<BreadcrumbItemDto> {
    let mut chain: Vec<&DiffNode> = Vec::new();
    let mut visited: HashSet<u64> = HashSet::new();
    let mut cur = target_hash;
    while cur != ROOT_PARENT_HASH && visited.insert(cur) {
        let Some(node) = diff_tree.nodes_by_hash.get(&cur) else {
            break;
        };
        chain.push(node);
        cur = node.parent_hash;
    }
    chain.reverse();

    chain
        .into_iter()
        .map(|node| {
            let full_path = normalize_display_path(
                node.full_path.as_deref().unwrap_or(&node.name),
                canonical_volume,
            );
            let name = if node.parent_hash == ROOT_PARENT_HASH {
                full_path.clone()
            } else {
                node.name.clone()
            };
            BreadcrumbItemDto {
                path_hash: encode_path_hash(node.path_hash),
                name,
                full_path,
            }
        })
        .collect()
}

fn resolve_stock_risk(
    cached: &CachedVolumeScan,
    node_id: NodeId,
    full_path: &str,
    node: &TreeNode,
    engine: &CompiledRuleEngine,
) -> ResolvedRiskInfo {
    if let (Some(cls), Some(&idx)) = (
        cached.classification.as_ref(),
        cached.class_by_node.get(&node_id),
    ) {
        if let Some(hit) = cls.items.get(idx) {
            return from_node_classification(hit);
        }
    }

    if let Some(container_kind) = engine.blacklist().classify_structural_container(full_path) {
        return ResolvedRiskInfo {
            risk_state: RiskStateDto::Unknown,
            is_container: true,
            identity: Some(container_kind.identity().to_string()),
            category: None,
            explain_summary: Some(container_kind.explain_summary().to_string()),
            explain_impact: Some(container_kind.explain_impact().to_string()),
            action_labels: Vec::new(),
            origin_kind: Some("structural_container".to_string()),
        };
    }

    if engine
        .blacklist()
        .check_delete_forbidden(full_path)
        .is_some()
    {
        return ResolvedRiskInfo {
            risk_state: RiskStateDto::Forbidden,
            is_container: false,
            identity: Some("受保护系统目录".to_string()),
            category: Some(RuleCategory::System),
            explain_summary: Some(
                "位于引擎硬编码系统核心黑名单中，禁止删除或创建 Junction。".to_string(),
            ),
            explain_impact: Some("强行改动会导致 Windows 无法启动或组件损坏。".to_string()),
            action_labels: Vec::new(),
            origin_kind: Some("system_blacklist".to_string()),
        };
    }

    if node.is_meta {
        return ResolvedRiskInfo {
            risk_state: RiskStateDto::Forbidden,
            is_container: false,
            identity: Some("NTFS 文件系统元文件".to_string()),
            category: Some(RuleCategory::System),
            explain_summary: Some(
                "NTFS 分区内部元数据（如 $MFT / $LogFile / $Bitmap），由内核独占管理。".to_string(),
            ),
            explain_impact: Some("不可删除或移动。".to_string()),
            action_labels: Vec::new(),
            origin_kind: Some("ntfs_meta".to_string()),
        };
    }

    ResolvedRiskInfo {
        risk_state: RiskStateDto::Unknown,
        is_container: false,
        identity: None,
        category: None,
        explain_summary: None,
        explain_impact: None,
        action_labels: Vec::new(),
        origin_kind: None,
    }
}

fn resolve_diff_risk(
    node: &DiffNode,
    full_path: &str,
    cached: Option<&CachedVolumeScan>,
    engine: &CompiledRuleEngine,
) -> ResolvedRiskInfo {
    let norm = normalize_path_for_hash(full_path);

    if let Some(live) = cached {
        if let (Some(cls), Some(&idx)) = (
            live.classification.as_ref(),
            live.class_by_norm_path.get(&norm),
        ) {
            if let Some(hit) = cls.items.get(idx) {
                return from_node_classification(hit);
            }
        }
    }

    if let Some(rule_hit) = engine.match_path_with_size(full_path, node.after_bytes) {
        return ResolvedRiskInfo {
            risk_state: RiskStateDto::from(rule_hit.risk_level),
            is_container: false,
            identity: Some(rule_hit.name),
            category: Some(rule_hit.category),
            explain_summary: Some(rule_hit.explain.summary),
            explain_impact: Some(rule_hit.explain.impact),
            action_labels: rule_hit
                .actions
                .iter()
                .map(|a| a.label().to_string())
                .collect(),
            origin_kind: Some("yaml_rule".to_string()),
        };
    }

    if let Some(container_kind) = engine.blacklist().classify_structural_container(full_path) {
        return ResolvedRiskInfo {
            risk_state: RiskStateDto::Unknown,
            is_container: true,
            identity: Some(container_kind.identity().to_string()),
            category: None,
            explain_summary: Some(container_kind.explain_summary().to_string()),
            explain_impact: Some(container_kind.explain_impact().to_string()),
            action_labels: Vec::new(),
            origin_kind: Some("structural_container".to_string()),
        };
    }

    if engine
        .blacklist()
        .check_delete_forbidden(full_path)
        .is_some()
    {
        return ResolvedRiskInfo {
            risk_state: RiskStateDto::Forbidden,
            is_container: false,
            identity: Some("受保护系统目录".to_string()),
            category: Some(RuleCategory::System),
            explain_summary: Some(
                "位于引擎硬编码系统核心黑名单中，禁止删除或创建 Junction。".to_string(),
            ),
            explain_impact: Some("强行改动会导致 Windows 无法启动或组件损坏。".to_string()),
            action_labels: Vec::new(),
            origin_kind: Some("system_blacklist".to_string()),
        };
    }

    ResolvedRiskInfo {
        risk_state: RiskStateDto::Unknown,
        is_container: false,
        identity: None,
        category: None,
        explain_summary: None,
        explain_impact: None,
        action_labels: Vec::new(),
        origin_kind: None,
    }
}

fn from_node_classification(hit: &NodeClassification) -> ResolvedRiskInfo {
    ResolvedRiskInfo {
        risk_state: RiskStateDto::from(hit.risk_level),
        is_container: false,
        identity: Some(hit.name.clone()),
        category: Some(hit.category),
        explain_summary: Some(hit.explain.summary.clone()),
        explain_impact: Some(hit.explain.impact.clone()),
        action_labels: hit.actions.iter().map(|a| a.label().to_string()).collect(),
        origin_kind: Some(match_origin_kind(&hit.origin).to_string()),
    }
}

#[allow(clippy::too_many_arguments)]
fn stock_child_passes_filter(
    cached: &CachedVolumeScan,
    child_id: NodeId,
    child: &TreeNode,
    risk_info: &ResolvedRiskInfo,
    delta_bytes: Option<i64>,
    optional_diff: Option<&CachedDiffTree>,
    child_hash: u64,
    filter: ExplorerRiskFilter,
) -> bool {
    match filter {
        ExplorerRiskFilter::All => true,
        ExplorerRiskFilter::Safe => {
            risk_info.risk_state == RiskStateDto::Safe
                || (child.is_dir
                    && (cached
                        .risk_ancestor_mask
                        .get(&child_id)
                        .copied()
                        .unwrap_or(0)
                        & RISK_MASK_SAFE)
                        != 0)
        }
        ExplorerRiskFilter::Command => {
            risk_info.risk_state == RiskStateDto::Command
                || (child.is_dir
                    && (cached
                        .risk_ancestor_mask
                        .get(&child_id)
                        .copied()
                        .unwrap_or(0)
                        & RISK_MASK_COMMAND)
                        != 0)
        }
        ExplorerRiskFilter::Migrate => {
            risk_info.risk_state == RiskStateDto::Migrate
                || (child.is_dir
                    && (cached
                        .risk_ancestor_mask
                        .get(&child_id)
                        .copied()
                        .unwrap_or(0)
                        & RISK_MASK_MIGRATE)
                        != 0)
        }
        ExplorerRiskFilter::Forbidden => {
            (!risk_info.is_container && risk_info.risk_state == RiskStateDto::Forbidden)
                || (child.is_dir
                    && (cached
                        .risk_ancestor_mask
                        .get(&child_id)
                        .copied()
                        .unwrap_or(0)
                        & RISK_MASK_FORBIDDEN)
                        != 0)
        }
        ExplorerRiskFilter::Unknown => {
            !risk_info.is_container && risk_info.risk_state == RiskStateDto::Unknown
        }
        ExplorerRiskFilter::Changed => {
            delta_bytes.is_some_and(|d| d > 0)
                || optional_diff.is_some_and(|dt| dt.positive_ancestor_hashes.contains(&child_hash))
        }
    }
}

fn diff_node_passes_filter(
    diff_node: &DiffNode,
    risk_info: &ResolvedRiskInfo,
    diff_tree: &CachedDiffTree,
    cached: Option<&CachedVolumeScan>,
    engine: &CompiledRuleEngine,
    filter: ExplorerRiskFilter,
    has_children: bool,
) -> bool {
    match filter {
        ExplorerRiskFilter::All => true,
        ExplorerRiskFilter::Changed => {
            diff_node.delta_bytes > 0
                || diff_tree
                    .positive_ancestor_hashes
                    .contains(&diff_node.path_hash)
        }
        _ => {
            if exact_risk_matches(
                risk_info.risk_state,
                risk_info.is_container,
                Some(diff_node.delta_bytes),
                filter,
            ) {
                return true;
            }
            if !has_children {
                return false;
            }
            // In Diff mode the tree is already pruned to changed nodes; check if any descendant
            // matches the requested risk filter so nested drilldown remains intact.
            diff_subtree_has_risk(diff_node.path_hash, diff_tree, cached, engine, filter)
        }
    }
}

fn diff_subtree_has_risk(
    start_hash: u64,
    diff_tree: &CachedDiffTree,
    cached: Option<&CachedVolumeScan>,
    engine: &CompiledRuleEngine,
    filter: ExplorerRiskFilter,
) -> bool {
    let mut stack = vec![start_hash];
    let mut visited = 0usize;
    while let Some(cur) = stack.pop() {
        let Some(children) = diff_tree.children_by_parent.get(&cur) else {
            continue;
        };
        for &cid in children {
            visited += 1;
            if visited > 4_096 {
                // Safeguard against worst-case degenerate traversal: keep container visible.
                return true;
            }
            let Some(node) = diff_tree.nodes_by_hash.get(&cid) else {
                continue;
            };
            let full_path = node.full_path.as_deref().unwrap_or(&node.name);
            let risk = resolve_diff_risk(node, full_path, cached, engine);
            if exact_risk_matches(
                risk.risk_state,
                risk.is_container,
                Some(node.delta_bytes),
                filter,
            ) {
                return true;
            }
            if node.is_dir {
                stack.push(cid);
            }
        }
    }
    false
}

fn exact_risk_matches(
    state: RiskStateDto,
    is_container: bool,
    delta_bytes: Option<i64>,
    filter: ExplorerRiskFilter,
) -> bool {
    match filter {
        ExplorerRiskFilter::All => true,
        ExplorerRiskFilter::Safe => state == RiskStateDto::Safe,
        ExplorerRiskFilter::Command => state == RiskStateDto::Command,
        ExplorerRiskFilter::Migrate => state == RiskStateDto::Migrate,
        ExplorerRiskFilter::Forbidden => !is_container && state == RiskStateDto::Forbidden,
        ExplorerRiskFilter::Unknown => !is_container && state == RiskStateDto::Unknown,
        ExplorerRiskFilter::Changed => delta_bytes.is_some_and(|d| d > 0),
    }
}

fn matches_query(name: &str, full_path: &str, identity: Option<&str>, query_lower: &str) -> bool {
    name.to_lowercase().contains(query_lower)
        || full_path.to_lowercase().contains(query_lower)
        || identity.is_some_and(|id| id.to_lowercase().contains(query_lower))
}

/// Lightweight candidate kept in a bounded Top-K max-heap where the *worst* element sits at the
/// root so it can be evicted in O(log K) without ever allocating `ExplorerRowDto` for rejected nodes.
#[derive(Debug, Clone, Eq, PartialEq)]
struct StockSearchCandidate {
    allocated_bytes: u64,
    is_dir: bool,
    full_path_lower: String,
    node_id: NodeId,
    parent_hash: u64,
    full_path: String,
}

impl Ord for StockSearchCandidate {
    fn cmp(&self, other: &Self) -> Ordering {
        // Order worst candidate FIRST (largest in Rust's max-heap):
        // smaller allocated_bytes < larger, file < dir, larger path_lower < smaller path_lower.
        other
            .allocated_bytes
            .cmp(&self.allocated_bytes)
            .then_with(|| other.is_dir.cmp(&self.is_dir))
            .then_with(|| self.full_path_lower.cmp(&other.full_path_lower))
    }
}

impl PartialOrd for StockSearchCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Lightweight candidate kept in a bounded Top-K max-heap for `search_diff_nodes` (Spec 06 §3.2).
#[derive(Debug, Clone, Eq, PartialEq)]
struct DiffSearchCandidate {
    delta_bytes: i64,
    allocated_bytes: u64,
    full_path_lower: String,
    path_hash: u64,
    full_path: String,
}

fn compare_diff_search_best_first(a: &DiffSearchCandidate, b: &DiffSearchCandidate) -> Ordering {
    b.delta_bytes
        .cmp(&a.delta_bytes)
        .then_with(|| {
            b.delta_bytes
                .unsigned_abs()
                .cmp(&a.delta_bytes.unsigned_abs())
        })
        .then_with(|| b.allocated_bytes.cmp(&a.allocated_bytes))
        .then_with(|| a.full_path_lower.cmp(&b.full_path_lower))
}

impl Ord for DiffSearchCandidate {
    fn cmp(&self, other: &Self) -> Ordering {
        // Worst candidate sits at root of Rust's max-heap so it is evicted in O(log K).
        compare_diff_search_best_first(self, other)
    }
}

impl PartialOrd for DiffSearchCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Bounded heap candidate for `get_large_files` (Spec 05 §7.1 & Spec 06 §3.3):
/// places the *worst* candidate (according to `sort_by`) at the root of Rust's max-heap so worst
/// elements are evicted in O(log K) without ever sorting all leaf files in memory.
#[derive(Debug, Clone, Eq, PartialEq)]
struct LargeFileCandidate {
    sort_by: LargeFileSortBy,
    allocated_bytes: u64,
    modified_time_ms: i64,
    name_lower: String,
    full_path_lower: String,
    node_id: NodeId,
    full_path: String,
}

fn compare_large_file_best_first(a: &LargeFileCandidate, b: &LargeFileCandidate) -> Ordering {
    match a.sort_by {
        LargeFileSortBy::SizeDesc => b
            .allocated_bytes
            .cmp(&a.allocated_bytes)
            .then_with(|| a.full_path_lower.cmp(&b.full_path_lower)),
        LargeFileSortBy::MtimeDesc => b
            .modified_time_ms
            .cmp(&a.modified_time_ms)
            .then_with(|| b.allocated_bytes.cmp(&a.allocated_bytes))
            .then_with(|| a.full_path_lower.cmp(&b.full_path_lower)),
        LargeFileSortBy::MtimeAsc => {
            let a_missing = a.modified_time_ms <= 0;
            let b_missing = b.modified_time_ms <= 0;
            a_missing
                .cmp(&b_missing)
                .then_with(|| a.modified_time_ms.cmp(&b.modified_time_ms))
                .then_with(|| b.allocated_bytes.cmp(&a.allocated_bytes))
                .then_with(|| a.full_path_lower.cmp(&b.full_path_lower))
        }
        LargeFileSortBy::NameAsc => a
            .name_lower
            .cmp(&b.name_lower)
            .then_with(|| b.allocated_bytes.cmp(&a.allocated_bytes))
            .then_with(|| a.full_path_lower.cmp(&b.full_path_lower)),
    }
}

impl Ord for LargeFileCandidate {
    fn cmp(&self, other: &Self) -> Ordering {
        // Worst candidate compares GREATER so it stays at the top of Rust's max-heap.
        compare_large_file_best_first(self, other)
    }
}

impl PartialOrd for LargeFileCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Extracts the dot-prefixed extension slice from a filename (e.g. `"ext4.VHDX"` -> `Some(".VHDX")`),
/// returning `None` for extensionless files, trailing-dot names, or leading-dot hidden names
/// without a secondary dot (e.g. `".gitignore"`).
fn extract_extension_slice(name: &str) -> Option<&str> {
    let dot_idx = name.rfind('.')?;
    if dot_idx == 0 || dot_idx + 1 >= name.len() {
        return None;
    }
    Some(&name[dot_idx..])
}

/// Normalizes a user-supplied extension string (e.g. `"VHDX"`, `".gguf"`) into lowercase with
/// leading dot (e.g. `".vhdx"`, `".gguf"`), skipping empty/punctuation-only values.
fn normalize_custom_extension(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    Some(format!(".{}", trimmed.to_ascii_lowercase()))
}

fn extension_matches_filter(
    ext_raw: Option<&str>,
    group: LargeFileExtensionGroup,
    custom_extensions: &[String],
) -> bool {
    if let Some(group_exts) = group.extensions() {
        let Some(ext) = ext_raw else {
            return false;
        };
        if !group_exts.iter().any(|g| ext.eq_ignore_ascii_case(g)) {
            return false;
        }
    }
    if !custom_extensions.is_empty() {
        let Some(ext) = ext_raw else {
            return false;
        };
        if !custom_extensions
            .iter()
            .any(|c| ext.eq_ignore_ascii_case(c))
        {
            return false;
        }
    }
    true
}

/// Resolves risk state and identity for a leaf large file by checking:
/// 1. Direct classification or YAML rule hit on the file itself (guarded against marking any
///    engine-blacklisted path as 🟢 `Safe`);
/// 2. Engine hardcoded `ProtectedBlacklist` (`check_delete_forbidden`), guaranteeing system
///    directory files are never mislabeled 🟢 `Safe`;
/// 3. Nearest classified ancestor directory in the scanned tree;
/// 4. Standalone `.vhdx` virtual disk fallback -> 🟡 `Command` (native `virtdisk.dll` compaction).
fn resolve_large_file_risk(
    cached: &CachedVolumeScan,
    node_id: NodeId,
    full_path: &str,
    ext_lower: &str,
    node: &TreeNode,
    engine: &CompiledRuleEngine,
) -> (RiskStateDto, Option<String>) {
    let is_delete_forbidden = engine
        .blacklist()
        .check_delete_forbidden(full_path)
        .is_some();

    // 1. Direct Layer 1 classification hit on the file node itself.
    if let (Some(cls), Some(&idx)) = (
        cached.classification.as_ref(),
        cached.class_by_node.get(&node_id),
    ) {
        if let Some(hit) = cls.items.get(idx) {
            let state = RiskStateDto::from(hit.risk_level);
            if state == RiskStateDto::Safe && is_delete_forbidden {
                return (RiskStateDto::Forbidden, Some("受保护系统文件".to_string()));
            }
            return (state, Some(hit.name.clone()));
        }
    }

    // 2. Direct YAML rule path match (catches file-level rules like `hiberfil.sys` or `ext4.vhdx`).
    if let Some(rule_hit) = engine.match_path_with_size(full_path, node.allocated_bytes) {
        let state = RiskStateDto::from(rule_hit.risk_level);
        if state == RiskStateDto::Safe && is_delete_forbidden {
            return (RiskStateDto::Forbidden, Some("受保护系统文件".to_string()));
        }
        return (state, Some(rule_hit.name));
    }

    // 3. Hardcoded system blacklist guardrail (never mislabel system files as Safe or Unknown).
    if is_delete_forbidden {
        return (RiskStateDto::Forbidden, Some("受保护系统文件".to_string()));
    }

    // 4. Nearest classified ancestor directory in the tree.
    if let Some(cls) = cached.classification.as_ref() {
        let mut cur = node.parent;
        let mut guard = 0usize;
        while let Some(anc_id) = cur {
            guard += 1;
            if guard > 256 {
                break;
            }
            if let Some(&idx) = cached.class_by_node.get(&anc_id) {
                if let Some(hit) = cls.items.get(idx) {
                    return (RiskStateDto::from(hit.risk_level), Some(hit.name.clone()));
                }
            }
            cur = cached.tree.get(anc_id).and_then(|n| n.parent);
        }
    }

    // 5. Standalone `.vhdx` virtual disk outside protected system paths -> native compaction.
    if ext_lower == ".vhdx" {
        return (
            RiskStateDto::Command,
            Some("虚拟磁盘镜像（支持原生压缩）".to_string()),
        );
    }

    (RiskStateDto::Unknown, None)
}

/// Walks from `node_id` up through ancestor directories to find the nearest positive
/// installed-software attribution.
fn resolve_inherited_software_attribution(
    cached: &CachedVolumeScan,
    node_id: NodeId,
) -> Option<&core_rules::SoftwareAttribution> {
    let mut cur = Some(node_id);
    let mut guard = 0usize;
    while let Some(id) = cur {
        guard += 1;
        if guard > 256 {
            break;
        }
        if let Some(attr) = cached.attributions_by_node.get(&id) {
            return Some(attr);
        }
        cur = cached.tree.get(id).and_then(|n| n.parent);
    }
    None
}

/// Builds a lowercased child path into a reusable buffer without per-file heap allocations on the
/// common ASCII fast path.
fn build_lower_child_path(buf: &mut String, dir_lower_trimmed: &str, child_name: &str) {
    buf.clear();
    buf.push_str(dir_lower_trimmed);
    buf.push('\\');
    if child_name.is_ascii() {
        buf.reserve(child_name.len());
        for b in child_name.bytes() {
            buf.push(b.to_ascii_lowercase() as char);
        }
    } else {
        buf.push_str(&child_name.to_lowercase());
    }
}

fn row_to_treemap_tile(metric_bytes: u64, row: ExplorerRowDto) -> TreemapTileDto {
    TreemapTileDto {
        path_hash: Some(row.path_hash),
        name: row.name,
        full_path: row.full_path,
        is_dir: row.is_dir,
        is_other_bucket: false,
        other_count: 0,
        metric_bytes,
        allocated_bytes: row.allocated_bytes,
        delta_bytes: row.delta_bytes,
        diff_kind: row.diff_kind,
        risk_state: row.risk_state,
        identity: row.identity,
        is_container: row.is_container,
        subtree_summary: row.subtree_summary,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    use core_mft::{
        build_tree_from_mft, encode_tree_binary, DirectoryTree, FileNameAttr, FileNameNamespace,
        FileReference, MftRecord, FILE_ATTR_DIRECTORY, FRN_ROOT_DIR,
    };
    use core_protocol::{
        resolve_data_dir_with, BackendKind, GhostBreakdown, HelperConnectionState, HelperStatus,
        InstalledSoftwareInventoryPayload, IpcError, IpcErrorCode, PongInfo, PrivilegedBackend,
        ScanMode, ScanVolumeIpcOutput, ScanVolumeIpcRequest, ScanVolumeMeta, UserContext,
        VolumeSummary, DEFAULT_HELPER_IDLE_TIMEOUT_SECS,
    };
    use core_rules::{EnvContext, InstalledSoftwareInventory};

    use super::*;

    struct SyntheticTreeBackend {
        summary: VolumeSummary,
        tree: DirectoryTree,
    }

    impl PrivilegedBackend for SyntheticTreeBackend {
        fn backend_kind(&self) -> BackendKind {
            BackendKind::OnDemandHelper
        }

        fn ping(&self, _user_ctx: &UserContext) -> Result<PongInfo, IpcError> {
            Ok(PongInfo {
                helper_version: "1.0.0".to_string(),
                helper_pid: 1,
                is_elevated: true,
                uptime_ms: 0,
                idle_timeout_ms: DEFAULT_HELPER_IDLE_TIMEOUT_SECS * 1_000,
                remaining_idle_ms: DEFAULT_HELPER_IDLE_TIMEOUT_SECS * 1_000,
                capabilities: Vec::new(),
            })
        }

        fn scan_volume(
            &self,
            _user_ctx: &UserContext,
            _request: &ScanVolumeIpcRequest,
        ) -> Result<ScanVolumeIpcOutput, IpcError> {
            let payload = encode_tree_binary(&self.tree)
                .map_err(|err| IpcError::new(IpcErrorCode::InternalError, err.to_string()))?;
            Ok(ScanVolumeIpcOutput {
                meta: ScanVolumeMeta {
                    summary: self.summary.clone(),
                    fallback_reason: None,
                    mft_record_count: Some(self.tree.len() as u64),
                    binary_node_count: self.tree.len() as u32,
                    binary_byte_len: payload.len() as u64,
                },
                binary_tree_payload: payload,
            })
        }

        fn collect_software_inventory(
            &self,
            _user_ctx: &UserContext,
        ) -> Result<InstalledSoftwareInventoryPayload, IpcError> {
            Err(IpcError::new(
                IpcErrorCode::UnsupportedCommand,
                "unused in test",
            ))
        }

        fn execute_command_template(
            &self,
            _user_ctx: &UserContext,
            _template_json: &str,
            _dry_run: bool,
        ) -> Result<String, IpcError> {
            Err(IpcError::new(
                IpcErrorCode::UnsupportedCommand,
                "unused in test",
            ))
        }

        fn shutdown(&self) -> Result<(), IpcError> {
            Ok(())
        }

        fn status(&self) -> HelperStatus {
            HelperStatus {
                backend_kind: BackendKind::OnDemandHelper,
                state: HelperConnectionState::Stopped,
                helper_pid: None,
                is_elevated: false,
                pipe_name: None,
                uptime_ms: None,
                idle_timeout_ms: DEFAULT_HELPER_IDLE_TIMEOUT_SECS * 1_000,
                remaining_idle_ms: None,
                last_error: None,
            }
        }
    }

    fn build_large_synthetic_tree(dir_count: usize, files_per_dir: usize) -> DirectoryTree {
        let mut records = Vec::with_capacity(dir_count * (files_per_dir + 1) + 8);
        let push_dir = |recs: &mut Vec<MftRecord>, frn: u64, parent: u64, name: String| {
            recs.push(MftRecord {
                frn,
                sequence_number: 1,
                is_directory: true,
                is_meta: false,
                file_attributes: FILE_ATTR_DIRECTORY,
                created_time: 0,
                modified_time: 0,
                hard_link_count: 1,
                reparse_tag: None,
                names: vec![FileNameAttr {
                    parent_ref: FileReference::from_parts(parent, 1),
                    created_time: 0,
                    modified_time: 0,
                    mft_modified_time: 0,
                    accessed_time: 0,
                    allocated_size: 0,
                    real_size: 0,
                    flags: FILE_ATTR_DIRECTORY,
                    reparse_value: 0,
                    namespace: FileNameNamespace::Win32,
                    name,
                }],
                streams: Vec::new(),
                allocated_size: 0,
                logical_size: 0,
                is_compressed_or_sparse: false,
                merged_extension_count: 0,
            });
        };
        let push_file =
            |recs: &mut Vec<MftRecord>, frn: u64, parent: u64, name: String, bytes: u64| {
                recs.push(MftRecord {
                    frn,
                    sequence_number: 1,
                    is_directory: false,
                    is_meta: false,
                    file_attributes: 0,
                    created_time: 0,
                    modified_time: 0,
                    hard_link_count: 1,
                    reparse_tag: None,
                    names: vec![FileNameAttr {
                        parent_ref: FileReference::from_parts(parent, 1),
                        created_time: 0,
                        modified_time: 0,
                        mft_modified_time: 0,
                        accessed_time: 0,
                        allocated_size: bytes,
                        real_size: bytes,
                        flags: 0,
                        reparse_value: 0,
                        namespace: FileNameNamespace::Win32,
                        name,
                    }],
                    streams: Vec::new(),
                    allocated_size: bytes,
                    logical_size: bytes,
                    is_compressed_or_sparse: false,
                    merged_extension_count: 0,
                });
            };

        let mut frn: u64 = 100;
        for d in 0..dir_count {
            frn += 1;
            let dir_frn = frn;
            push_dir(
                &mut records,
                dir_frn,
                FRN_ROOT_DIR,
                format!("Bucket_{d:04}"),
            );
            for f in 0..files_per_dir {
                frn += 1;
                let size = ((d * files_per_dir + f) as u64 % 8_192) + 512;
                push_file(&mut records, frn, dir_frn, format!("f_{f:03}.dat"), size);
            }
        }

        // Add TopAssets directory with two equal-size files to verify deterministic tie-breaking.
        frn += 1;
        let top_dir_frn = frn;
        push_dir(
            &mut records,
            top_dir_frn,
            FRN_ROOT_DIR,
            "TopAssets".to_string(),
        );
        frn += 1;
        push_file(
            &mut records,
            frn,
            top_dir_frn,
            "z_tie.bin".to_string(),
            900_000_000,
        );
        frn += 1;
        push_file(
            &mut records,
            frn,
            top_dir_frn,
            "a_tie.bin".to_string(),
            900_000_000,
        );

        build_tree_from_mft("C:", &records).expect("synthetic tree build")
    }

    #[test]
    fn rev_r1_044_search_stock_nodes_top_k_heap_handles_100k_nodes_fast_and_deterministically() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let sandbox = std::env::temp_dir().join(format!(
            "diskpulse_rev_r1_044_{}_{nanos}",
            std::process::id()
        ));
        let exe_dir = sandbox.join("exe");
        let local_app = sandbox.join("local");
        std::fs::create_dir_all(&exe_dir).unwrap();
        std::fs::create_dir_all(&local_app).unwrap();

        // 200 dirs * 500 files = 100,200+ nodes all under C:\ -> query "c" matches 100% of nodes!
        let tree = build_large_synthetic_tree(200, 500);
        let expected_nodes = tree.len() - 1; // excluding root C:
        assert!(expected_nodes >= 100_000);

        let file_allocated = tree.stats().file_allocated;
        let summary = VolumeSummary {
            volume: "C:".to_string(),
            label: Some("Windows".to_string()),
            filesystem: Some("NTFS".to_string()),
            scan_mode: ScanMode::MftRaw,
            total_capacity: 500_000_000_000,
            total_used: file_allocated,
            free_bytes: 500_000_000_000u64.saturating_sub(file_allocated),
            file_allocated,
            ghost_bytes: 0,
            meta_file_bytes: 0,
            total_files: tree.stats().total_files,
            total_dirs: tree.stats().total_dirs,
            scan_duration_ms: 50,
            ghost_breakdown: GhostBreakdown::from_ghost_and_vss(0, Some(0)),
            system_highlights: Vec::new(),
            scanned_at: 1_765_300_000_000,
        };

        let data_dir = resolve_data_dir_with(&exe_dir, Some(&local_app)).unwrap();
        let rules_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../rules");
        let env = EnvContext::from_user_profile(r"C:\Users\Alice");
        let user_ctx = UserContext {
            user_sid: "S-1-5-21-1000".to_string(),
            user_profile: r"C:\Users\Alice".to_string(),
            local_app_data: r"C:\Users\Alice\AppData\Local".to_string(),
            username: Some("Alice".to_string()),
            user_env_overrides: BTreeMap::new(),
        };

        let state = DesktopState::initialize_with(
            "1.0.0".to_string(),
            data_dir,
            &rules_dir,
            env,
            user_ctx,
            false,
            Arc::new(SyntheticTreeBackend { summary, tree }),
        )
        .unwrap();

        state
            .scan_volume_with_inventory(
                "C:",
                true,
                false,
                None,
                &InstalledSoftwareInventory::default(),
            )
            .unwrap();

        let started = Instant::now();
        let resp = state
            .search_explorer_nodes(&SearchExplorerNodesRequest {
                volume: "C:".to_string(),
                mode: ExplorerMode::Stock,
                query: "c".to_string(),
                risk_filter: Some(ExplorerRiskFilter::All),
                base_snapshot_id: None,
                target_snapshot_id: None,
                offset: None,
                limit: Some(50),
            })
            .unwrap();
        let elapsed = started.elapsed();

        assert_eq!(resp.total_matched, expected_nodes);
        assert_eq!(resp.offset, 0);
        assert_eq!(resp.limit, 50);
        assert!(resp.has_more);
        assert_eq!(resp.capped_at, Some(MAX_SEARCH_WINDOW));
        assert_eq!(resp.items.len(), 50);
        // Top 1 must be TopAssets directory (1.8 GB), followed by a_tie.bin then z_tie.bin (lex tiebreak).
        assert_eq!(resp.items[0].name, "TopAssets");
        assert!(resp.items[0].is_dir);
        assert_eq!(resp.items[1].name, "a_tie.bin");
        assert_eq!(resp.items[2].name, "z_tie.bin");
        assert!(
            elapsed.as_secs_f64() < 2.0,
            "100k+ stock search for 'c' took too long: {elapsed:?}"
        );

        // E3.2 pagination: page 2 (offset=50, limit=50) is disjoint and monotonic
        let page2 = state
            .search_explorer_nodes(&SearchExplorerNodesRequest {
                volume: "C:".to_string(),
                mode: ExplorerMode::Stock,
                query: "c".to_string(),
                risk_filter: Some(ExplorerRiskFilter::All),
                base_snapshot_id: None,
                target_snapshot_id: None,
                offset: Some(50),
                limit: Some(50),
            })
            .unwrap();
        assert_eq!(page2.offset, 50);
        assert_eq!(page2.limit, 50);
        assert!(page2.has_more);
        assert_eq!(page2.capped_at, Some(MAX_SEARCH_WINDOW));
        assert_eq!(page2.items.len(), 50);
        assert!(page2.items[0].allocated_bytes <= resp.items[49].allocated_bytes);
        assert_ne!(page2.items[0].path_hash, resp.items[49].path_hash);

        // Tail page touching MAX_SEARCH_WINDOW (1950..2000) stops cleanly with has_more=false
        let tail = state
            .search_explorer_nodes(&SearchExplorerNodesRequest {
                volume: "C:".to_string(),
                mode: ExplorerMode::Stock,
                query: "c".to_string(),
                risk_filter: Some(ExplorerRiskFilter::All),
                base_snapshot_id: None,
                target_snapshot_id: None,
                offset: Some(1950),
                limit: Some(100),
            })
            .unwrap();
        assert_eq!(tail.items.len(), 50);
        assert!(!tail.has_more);
        assert_eq!(tail.capped_at, Some(MAX_SEARCH_WINDOW));

        // Offset >= MAX_SEARCH_WINDOW returns empty page immediately
        let past_cap = state
            .search_explorer_nodes(&SearchExplorerNodesRequest {
                volume: "C:".to_string(),
                mode: ExplorerMode::Stock,
                query: "c".to_string(),
                risk_filter: Some(ExplorerRiskFilter::All),
                base_snapshot_id: None,
                target_snapshot_id: None,
                offset: Some(MAX_SEARCH_WINDOW),
                limit: Some(100),
            })
            .unwrap();
        assert!(past_cap.items.is_empty());
        assert!(!past_cap.has_more);
        assert_eq!(past_cap.capped_at, Some(MAX_SEARCH_WINDOW));

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn search_stock_nodes_actionable_risk_fast_path_dedups_same_risk_descendants() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let sandbox = std::env::temp_dir().join(format!(
            "diskpulse_flat_safe_{}_{nanos}",
            std::process::id()
        ));
        let exe_dir = sandbox.join("exe");
        let local_app = sandbox.join("local");
        std::fs::create_dir_all(&exe_dir).unwrap();
        std::fs::create_dir_all(&local_app).unwrap();

        let mut records = Vec::new();
        fn push_dir(records: &mut Vec<MftRecord>, frn: u64, parent: u64, name: &str) {
            records.push(MftRecord {
                frn,
                sequence_number: 1,
                is_directory: true,
                is_meta: false,
                file_attributes: FILE_ATTR_DIRECTORY,
                created_time: 0,
                modified_time: 0,
                hard_link_count: 1,
                reparse_tag: None,
                names: vec![FileNameAttr {
                    parent_ref: FileReference::from_parts(parent, 1),
                    created_time: 0,
                    modified_time: 0,
                    mft_modified_time: 0,
                    accessed_time: 0,
                    allocated_size: 0,
                    real_size: 0,
                    flags: FILE_ATTR_DIRECTORY,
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
        }
        fn push_file(records: &mut Vec<MftRecord>, frn: u64, parent: u64, name: &str, bytes: u64) {
            records.push(MftRecord {
                frn,
                sequence_number: 1,
                is_directory: false,
                is_meta: false,
                file_attributes: 0,
                created_time: 0,
                modified_time: 0,
                hard_link_count: 1,
                reparse_tag: None,
                names: vec![FileNameAttr {
                    parent_ref: FileReference::from_parts(parent, 1),
                    created_time: 0,
                    modified_time: 0,
                    mft_modified_time: 0,
                    accessed_time: 0,
                    allocated_size: bytes,
                    real_size: bytes,
                    flags: 0,
                    reparse_value: 0,
                    namespace: FileNameNamespace::Win32,
                    name: name.to_string(),
                }],
                streams: Vec::new(),
                allocated_size: bytes,
                logical_size: bytes,
                is_compressed_or_sparse: false,
                merged_extension_count: 0,
            });
        }

        // C:\Users\Alice\AppData\Local\Temp (Safe) -> nested Temp\pip\cache (also Safe, must dedup)
        // C:\Users\Alice\AppData\Local\uv\cache (Safe, separate top-level Safe target)
        push_dir(&mut records, 10, FRN_ROOT_DIR, "Users");
        push_dir(&mut records, 11, 10, "Alice");
        push_dir(&mut records, 12, 11, "AppData");
        push_dir(&mut records, 13, 12, "Local");
        push_dir(&mut records, 14, 13, "Temp");
        push_dir(&mut records, 15, 14, "pip");
        push_dir(&mut records, 16, 15, "cache");
        push_file(&mut records, 17, 16, "pkg.whl", 200_000_000);
        push_dir(&mut records, 18, 13, "uv");
        push_dir(&mut records, 19, 18, "cache");
        push_file(&mut records, 20, 19, "uv.whl", 500_000_000);

        let tree = build_tree_from_mft("C:", &records).expect("tree build");
        let file_allocated = tree.stats().file_allocated;
        let summary = VolumeSummary {
            volume: "C:".to_string(),
            label: Some("Windows".to_string()),
            filesystem: Some("NTFS".to_string()),
            scan_mode: ScanMode::MftRaw,
            total_capacity: 500_000_000_000,
            total_used: file_allocated,
            free_bytes: 500_000_000_000u64.saturating_sub(file_allocated),
            file_allocated,
            ghost_bytes: 0,
            meta_file_bytes: 0,
            total_files: tree.stats().total_files,
            total_dirs: tree.stats().total_dirs,
            scan_duration_ms: 10,
            ghost_breakdown: GhostBreakdown::from_ghost_and_vss(0, Some(0)),
            system_highlights: Vec::new(),
            scanned_at: 1_765_300_000_000,
        };

        let data_dir = resolve_data_dir_with(&exe_dir, Some(&local_app)).unwrap();
        let rules_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../rules");
        let env = EnvContext::from_user_profile(r"C:\Users\Alice");
        let user_ctx = UserContext {
            user_sid: "S-1-5-21-1000".to_string(),
            user_profile: r"C:\Users\Alice".to_string(),
            local_app_data: r"C:\Users\Alice\AppData\Local".to_string(),
            username: Some("Alice".to_string()),
            user_env_overrides: BTreeMap::new(),
        };

        let state = DesktopState::initialize_with(
            "1.0.0".to_string(),
            data_dir,
            &rules_dir,
            env,
            user_ctx,
            false,
            Arc::new(SyntheticTreeBackend { summary, tree }),
        )
        .unwrap();

        state
            .scan_volume_with_inventory(
                "C:",
                true,
                false,
                None,
                &InstalledSoftwareInventory::default(),
            )
            .unwrap();

        let resp = state
            .search_explorer_nodes(&SearchExplorerNodesRequest {
                volume: "C:".to_string(),
                mode: ExplorerMode::Stock,
                query: String::new(),
                risk_filter: Some(ExplorerRiskFilter::Safe),
                base_snapshot_id: None,
                target_snapshot_id: None,
                offset: None,
                limit: Some(200),
            })
            .unwrap();

        let paths: Vec<&str> = resp.items.iter().map(|it| it.full_path.as_str()).collect();
        assert!(
            paths
                .iter()
                .any(|p| p.eq_ignore_ascii_case(r"C:\Users\Alice\AppData\Local\uv\cache")),
            "expected uv cache in flat safe list, got: {paths:?}"
        );
        assert!(
            paths
                .iter()
                .any(|p| p.eq_ignore_ascii_case(r"C:\Users\Alice\AppData\Local\Temp")),
            "expected Temp in flat safe list, got: {paths:?}"
        );
        assert!(
            !paths
                .iter()
                .any(|p| p.eq_ignore_ascii_case(r"C:\Users\Alice\AppData\Local\Temp\pip\cache")),
            "nested same-risk descendant under Temp must be deduplicated, got: {paths:?}"
        );
        // Sorted by allocated_bytes desc: uv\cache (500MB) before Temp (200MB).
        assert!(resp.items[0].allocated_bytes >= resp.items[1].allocated_bytes);

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn get_large_files_min_heap_filters_groups_guardrails_and_inspects_vhdx() {
        use core_mft::{
            build_tree_from_mft, FileNameAttr, FileNameNamespace, FileReference, MftRecord,
            FILE_ATTR_DIRECTORY, FILE_ATTR_OFFLINE, FILE_ATTR_RECALL_ON_DATA_ACCESS, FRN_ROOT_DIR,
        };
        use core_protocol::{
            resolve_data_dir_with, GhostBreakdown, ScanMode, SystemHighlight, SystemHighlightKind,
            UserContext, VolumeSummary,
        };
        use core_rules::{EnvContext, InstalledSoftwareInventory};
        use std::collections::BTreeMap;
        use std::path::PathBuf;
        use std::sync::Arc;

        let sandbox = std::env::temp_dir().join(format!(
            "diskpulse-large-files-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let exe_dir = sandbox.join("exe");
        let local_app = sandbox.join("local");
        std::fs::create_dir_all(&exe_dir).unwrap();
        std::fs::create_dir_all(&local_app).unwrap();

        let data_dir = resolve_data_dir_with(&exe_dir, Some(&local_app)).unwrap();
        // Pre-seed config.json with one ignored ancestor path to verify `is_ignored` propagation.
        let ignored_cfg = serde_json::json!({
            "theme": "dark",
            "ignored_paths": [{
                "normalized_path": normalize_path_for_hash(r"C:\Users\Alice\Videos"),
                "display_path": r"C:\Users\Alice\Videos",
                "volume": "C:",
                "created_at_ms": 1_765_000_000_000i64
            }]
        });
        std::fs::create_dir_all(&data_dir.root).unwrap();
        std::fs::write(
            data_dir.config_path(),
            serde_json::to_string_pretty(&ignored_cfg).unwrap(),
        )
        .unwrap();

        let mut records = Vec::new();
        fn mk_dir(records: &mut Vec<MftRecord>, frn: u64, parent: u64, name: &str) {
            records.push(MftRecord {
                frn,
                sequence_number: 1,
                is_directory: true,
                is_meta: false,
                file_attributes: FILE_ATTR_DIRECTORY,
                created_time: 0,
                modified_time: 0,
                hard_link_count: 1,
                reparse_tag: None,
                names: vec![FileNameAttr {
                    parent_ref: FileReference::from_parts(parent, 1),
                    created_time: 0,
                    modified_time: 0,
                    mft_modified_time: 0,
                    accessed_time: 0,
                    allocated_size: 0,
                    real_size: 0,
                    flags: FILE_ATTR_DIRECTORY,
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
        }
        #[allow(clippy::too_many_arguments)]
        fn mk_file(
            records: &mut Vec<MftRecord>,
            frn: u64,
            parent: u64,
            name: &str,
            alloc: u64,
            logical: u64,
            is_meta: bool,
            attrs: u32,
            compressed: bool,
        ) {
            records.push(MftRecord {
                frn,
                sequence_number: 1,
                is_directory: false,
                is_meta,
                file_attributes: attrs,
                created_time: 0,
                modified_time: 133_700_000_000_000_000,
                hard_link_count: 1,
                reparse_tag: None,
                names: vec![FileNameAttr {
                    parent_ref: FileReference::from_parts(parent, 1),
                    created_time: 0,
                    modified_time: 133_700_000_000_000_000,
                    mft_modified_time: 0,
                    accessed_time: 0,
                    allocated_size: alloc,
                    real_size: logical,
                    flags: attrs,
                    reparse_value: 0,
                    namespace: FileNameNamespace::Win32,
                    name: name.to_string(),
                }],
                streams: Vec::new(),
                allocated_size: alloc,
                logical_size: logical,
                is_compressed_or_sparse: compressed,
                merged_extension_count: 0,
            });
        }

        const MIB: u64 = 1024 * 1024;
        const GIB: u64 = 1024 * MIB;

        mk_dir(&mut records, 10, FRN_ROOT_DIR, "Users");
        mk_dir(&mut records, 11, 10, "Alice");
        mk_dir(&mut records, 12, 11, "VMs");
        mk_dir(&mut records, 13, 11, "Models");
        mk_dir(&mut records, 14, 11, "Downloads");
        mk_dir(&mut records, 15, 11, "Videos");
        mk_dir(&mut records, 16, 11, "AppData");
        mk_dir(&mut records, 17, 16, "Local");
        mk_dir(&mut records, 18, 17, "Temp");
        mk_dir(&mut records, 19, FRN_ROOT_DIR, "Windows");
        mk_dir(&mut records, 20, 19, "System32");

        // 1. Standalone .vhdx (20 GB allocated, 32 GB logical, 12 GB hole)
        mk_file(
            &mut records,
            100,
            12,
            "dev.VHDX",
            20 * GIB,
            32 * GIB,
            false,
            0,
            true,
        );
        // 2. AI model .gguf (12 GB)
        mk_file(
            &mut records,
            101,
            13,
            "qwen-32b.gguf",
            12 * GIB,
            12 * GIB,
            false,
            0,
            false,
        );
        // 3. ISO installer (5 GB)
        mk_file(
            &mut records,
            102,
            14,
            "ubuntu.iso",
            5 * GIB,
            5 * GIB,
            false,
            0,
            false,
        );
        // 4. Video under ignored ancestor C:\Users\Alice\Videos (3 GB)
        mk_file(
            &mut records,
            103,
            15,
            "demo.mp4",
            3 * GIB,
            3 * GIB,
            false,
            0,
            false,
        );
        // 5. Large log inside Safe Temp folder (600 MB) -> inherits Safe
        mk_file(
            &mut records,
            104,
            18,
            "trace.dmp",
            600 * MIB,
            600 * MIB,
            false,
            0,
            false,
        );
        // 6. System32 large DLL (900 MB) -> MUST be Forbidden, never Safe/Unknown
        mk_file(
            &mut records,
            105,
            20,
            "kernel_pack.dll",
            900 * MIB,
            900 * MIB,
            false,
            0,
            false,
        );
        // 7. Small file below 100 MiB threshold (20 MB) -> excluded by default threshold
        mk_file(
            &mut records,
            106,
            14,
            "tiny.zip",
            20 * MIB,
            20 * MIB,
            false,
            0,
            false,
        );
        // 8. NTFS meta file (4 GB) -> MUST be excluded
        mk_file(
            &mut records,
            107,
            FRN_ROOT_DIR,
            "$MFT",
            4 * GIB,
            4 * GIB,
            true,
            0,
            false,
        );
        // 9. Cloud placeholder (8 GB logical, offline) -> MUST be excluded
        mk_file(
            &mut records,
            108,
            14,
            "cloud_only.mp4",
            8 * GIB,
            8 * GIB,
            false,
            FILE_ATTR_OFFLINE | FILE_ATTR_RECALL_ON_DATA_ACCESS,
            false,
        );
        // 10. Hardlink duplicate (2 names pointing to same FRN 109) -> only primary counted
        records.push(MftRecord {
            frn: 109,
            sequence_number: 1,
            is_directory: false,
            is_meta: false,
            file_attributes: 0,
            created_time: 0,
            modified_time: 0,
            hard_link_count: 2,
            reparse_tag: None,
            names: vec![
                FileNameAttr {
                    parent_ref: FileReference::from_parts(14, 1),
                    created_time: 0,
                    modified_time: 0,
                    mft_modified_time: 0,
                    accessed_time: 0,
                    allocated_size: 2 * GIB,
                    real_size: 2 * GIB,
                    flags: 0,
                    reparse_value: 0,
                    namespace: FileNameNamespace::Win32,
                    name: "bundle.zip".to_string(),
                },
                FileNameAttr {
                    parent_ref: FileReference::from_parts(14, 1),
                    created_time: 0,
                    modified_time: 0,
                    mft_modified_time: 0,
                    accessed_time: 0,
                    allocated_size: 2 * GIB,
                    real_size: 2 * GIB,
                    flags: 0,
                    reparse_value: 0,
                    namespace: FileNameNamespace::Win32,
                    name: "bundle_alias.zip".to_string(),
                },
            ],
            streams: Vec::new(),
            allocated_size: 2 * GIB,
            logical_size: 2 * GIB,
            is_compressed_or_sparse: false,
            merged_extension_count: 0,
        });

        let tree = build_tree_from_mft("C:", &records).expect("tree build");
        let file_allocated = tree.stats().file_allocated;
        let summary = VolumeSummary {
            volume: "C:".to_string(),
            label: Some("Windows".to_string()),
            filesystem: Some("NTFS".to_string()),
            scan_mode: ScanMode::MftRaw,
            total_capacity: 500 * GIB,
            total_used: file_allocated,
            free_bytes: (500 * GIB).saturating_sub(file_allocated),
            file_allocated,
            ghost_bytes: 0,
            meta_file_bytes: 0,
            total_files: tree.stats().total_files,
            total_dirs: tree.stats().total_dirs,
            scan_duration_ms: 10,
            ghost_breakdown: GhostBreakdown::from_ghost_and_vss(0, Some(0)),
            system_highlights: vec![SystemHighlight {
                kind: SystemHighlightKind::VirtualDiskVhdx,
                name: "dev.VHDX".to_string(),
                path: r"C:\Users\Alice\VMs\dev.VHDX".to_string(),
                allocated_bytes: 20 * GIB,
                logical_bytes: 32 * GIB,
                compactable_hole_bytes: Some(12 * GIB),
                included_in_file_allocated: true,
                note: None,
            }],
            scanned_at: 1_765_300_000_000,
        };

        let rules_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../rules");
        let env = EnvContext::from_user_profile(r"C:\Users\Alice");
        let user_ctx = UserContext {
            user_sid: "S-1-5-21-1000".to_string(),
            user_profile: r"C:\Users\Alice".to_string(),
            local_app_data: r"C:\Users\Alice\AppData\Local".to_string(),
            username: Some("Alice".to_string()),
            user_env_overrides: BTreeMap::new(),
        };

        let state = DesktopState::initialize_with(
            "1.0.0".to_string(),
            data_dir,
            &rules_dir,
            env,
            user_ctx,
            false,
            Arc::new(SyntheticTreeBackend { summary, tree }),
        )
        .unwrap();

        state
            .scan_volume_with_inventory(
                "C:",
                true,
                false,
                None,
                &InstalledSoftwareInventory::default(),
            )
            .unwrap();

        // 1. Top N with limit = 3 verifies bounded min-heap + full totals + exclusions
        let top3 = state
            .get_large_files(&LargeFilesRequest {
                volume: "C:".to_string(),
                min_bytes: None, // defaults to 100 MiB
                extension_group: Some(LargeFileExtensionGroup::All),
                extensions: None,
                query: None,
                limit: Some(3),
                sort_by: None,
            })
            .unwrap();

        assert_eq!(top3.min_bytes, DEFAULT_LARGE_FILE_MIN_BYTES);
        // Eligible >= 100 MiB files: dev.VHDX, qwen-32b.gguf, ubuntu.iso, demo.mp4, bundle.zip,
        // kernel_pack.dll, trace.dmp => 7 files (excludes $MFT, cloud_only.mp4, bundle_alias.zip, tiny.zip).
        assert_eq!(top3.total_matched_count, 7);
        assert_eq!(top3.items.len(), 3);
        assert_eq!(top3.items[0].name, "dev.VHDX");
        assert_eq!(top3.items[0].extension, ".vhdx");
        assert_eq!(top3.items[0].risk_state, RiskStateDto::Command);
        assert_eq!(top3.items[0].compactable_hole_bytes, Some(12 * GIB));
        assert!(top3.items[0].is_compressed_or_sparse);
        assert_eq!(top3.items[1].name, "qwen-32b.gguf");
        assert_eq!(top3.items[2].name, "ubuntu.iso");

        // 2. Full list verifies System32 guardrail, Temp inheritance, and ignored-ancestor marking
        let all_items = state
            .get_large_files(&LargeFilesRequest {
                volume: "C:".to_string(),
                min_bytes: Some(100 * MIB),
                extension_group: Some(LargeFileExtensionGroup::All),
                extensions: None,
                query: None,
                limit: Some(100),
                sort_by: None,
            })
            .unwrap();
        assert_eq!(all_items.items.len(), 7);
        assert!(!all_items.items.iter().any(|f| f.name == "$MFT"));
        assert!(!all_items.items.iter().any(|f| f.name == "cloud_only.mp4"));
        assert!(!all_items.items.iter().any(|f| f.name == "tiny.zip"));
        assert_eq!(
            all_items
                .items
                .iter()
                .filter(|f| f.name == "bundle.zip" || f.name == "bundle_alias.zip")
                .count(),
            1,
            "hardlink duplicate must not be counted twice"
        );

        let sys_dll = all_items
            .items
            .iter()
            .find(|f| f.name == "kernel_pack.dll")
            .expect("System32 DLL present");
        assert_eq!(sys_dll.risk_state, RiskStateDto::Forbidden);

        let temp_dmp = all_items
            .items
            .iter()
            .find(|f| f.name == "trace.dmp")
            .expect("Temp dmp present");
        assert_eq!(temp_dmp.risk_state, RiskStateDto::Safe);

        let ignored_mp4 = all_items
            .items
            .iter()
            .find(|f| f.name == "demo.mp4")
            .expect("demo.mp4 present");
        assert!(ignored_mp4.is_ignored);

        // 3. Extension group filtering: virtual_disk, ai_model, archive_installer, media, logs_dump
        let vdisks = state
            .get_large_files(&LargeFilesRequest {
                volume: "C:".to_string(),
                min_bytes: Some(100 * MIB),
                extension_group: Some(LargeFileExtensionGroup::VirtualDisk),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(vdisks.items.len(), 1);
        assert_eq!(vdisks.items[0].name, "dev.VHDX");

        let ai_models = state
            .get_large_files(&LargeFilesRequest {
                volume: "C:".to_string(),
                min_bytes: Some(100 * MIB),
                extension_group: Some(LargeFileExtensionGroup::AiModel),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(ai_models.items.len(), 1);
        assert_eq!(ai_models.items[0].name, "qwen-32b.gguf");

        let archives = state
            .get_large_files(&LargeFilesRequest {
                volume: "C:".to_string(),
                min_bytes: Some(100 * MIB),
                extension_group: Some(LargeFileExtensionGroup::ArchiveInstaller),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(archives.items.len(), 2); // ubuntu.iso + bundle.zip

        // 4. Custom extensions + query filter
        let custom_iso = state
            .get_large_files(&LargeFilesRequest {
                volume: "C:".to_string(),
                min_bytes: Some(100 * MIB),
                extensions: Some(vec!["ISO".to_string()]),
                query: Some("ubuntu".to_string()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(custom_iso.items.len(), 1);
        assert_eq!(custom_iso.items[0].name, "ubuntu.iso");

        // 5. Clicking a large .vhdx into inspect_remediation_target routes directly to compact_vhdx
        let vhdx_insp = state
            .inspect_remediation_target(
                "C:",
                Some(&top3.items[0].path_hash),
                Some(&top3.items[0].full_path),
                None,
            )
            .unwrap();
        assert_eq!(vhdx_insp.risk_state, RiskStateDto::Command);
        assert_eq!(vhdx_insp.allocated_bytes, 20 * GIB);
        assert!(
            vhdx_insp
                .actions
                .iter()
                .any(|a| a.template_id.as_deref() == Some("compact_vhdx")),
            "standalone .vhdx must expose compact_vhdx native compaction action"
        );

        // 6. Clicking a protected System32 file locks Forbidden with zero actions
        let sys_insp = state
            .inspect_remediation_target(
                "C:",
                Some(&sys_dll.path_hash),
                Some(&sys_dll.full_path),
                None,
            )
            .unwrap();
        assert_eq!(sys_insp.risk_state, RiskStateDto::Forbidden);
        assert!(sys_insp.is_protected_delete);
        assert!(sys_insp.actions.is_empty());

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn get_large_files_supports_multi_dimensional_bounded_heap_sorting_e32() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let sandbox = std::env::temp_dir().join(format!(
            "diskpulse_large_sort_{}_{nanos}",
            std::process::id()
        ));
        let exe_dir = sandbox.join("exe");
        let local_app = sandbox.join("local");
        std::fs::create_dir_all(&exe_dir).unwrap();
        std::fs::create_dir_all(&local_app).unwrap();

        let mut records = Vec::new();
        fn mk_dir(records: &mut Vec<MftRecord>, frn: u64, parent: u64, name: &str) {
            records.push(MftRecord {
                frn,
                sequence_number: 1,
                is_directory: true,
                is_meta: false,
                file_attributes: FILE_ATTR_DIRECTORY,
                created_time: 0,
                modified_time: 0,
                hard_link_count: 1,
                reparse_tag: None,
                names: vec![FileNameAttr {
                    parent_ref: FileReference::from_parts(parent, 1),
                    created_time: 0,
                    modified_time: 0,
                    mft_modified_time: 0,
                    accessed_time: 0,
                    allocated_size: 0,
                    real_size: 0,
                    flags: FILE_ATTR_DIRECTORY,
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
        }
        fn mk_file_mtime(
            records: &mut Vec<MftRecord>,
            frn: u64,
            parent: u64,
            name: &str,
            alloc: u64,
            filetime: u64,
        ) {
            records.push(MftRecord {
                frn,
                sequence_number: 1,
                is_directory: false,
                is_meta: false,
                file_attributes: 0,
                created_time: 0,
                modified_time: filetime,
                hard_link_count: 1,
                reparse_tag: None,
                names: vec![FileNameAttr {
                    parent_ref: FileReference::from_parts(parent, 1),
                    created_time: 0,
                    modified_time: filetime,
                    mft_modified_time: 0,
                    accessed_time: 0,
                    allocated_size: alloc,
                    real_size: alloc,
                    flags: 0,
                    reparse_value: 0,
                    namespace: FileNameNamespace::Win32,
                    name: name.to_string(),
                }],
                streams: Vec::new(),
                allocated_size: alloc,
                logical_size: alloc,
                is_compressed_or_sparse: false,
                merged_extension_count: 0,
            });
        }

        const GIB: u64 = 1024 * 1024 * 1024;
        // Windows FILETIME values (100ns since 1601-01-01): larger = newer
        const T_OLD: u64 = 133_500_000_000_000_000;
        const T_MID: u64 = 133_700_000_000_000_000;
        const T_NEW: u64 = 133_900_000_000_000_000;

        mk_dir(&mut records, 10, FRN_ROOT_DIR, "Data");
        mk_file_mtime(&mut records, 101, 10, "zeta.bin", 10 * GIB, T_OLD);
        mk_file_mtime(&mut records, 102, 10, "Alpha.bin", 2 * GIB, T_NEW);
        mk_file_mtime(&mut records, 103, 10, "mid.bin", 6 * GIB, T_MID);
        mk_file_mtime(&mut records, 104, 10, "beta.bin", 4 * GIB, 0); // unknown mtime -> last in MtimeAsc/Desc

        let tree = build_tree_from_mft("C:", &records).expect("tree build");
        let file_allocated = tree.stats().file_allocated;
        let summary = VolumeSummary {
            volume: "C:".to_string(),
            label: Some("Windows".to_string()),
            filesystem: Some("NTFS".to_string()),
            scan_mode: ScanMode::MftRaw,
            total_capacity: 500 * GIB,
            total_used: file_allocated,
            free_bytes: (500 * GIB).saturating_sub(file_allocated),
            file_allocated,
            ghost_bytes: 0,
            meta_file_bytes: 0,
            total_files: tree.stats().total_files,
            total_dirs: tree.stats().total_dirs,
            scan_duration_ms: 5,
            ghost_breakdown: GhostBreakdown::from_ghost_and_vss(0, Some(0)),
            system_highlights: Vec::new(),
            scanned_at: 1_765_400_000_000,
        };

        let data_dir = resolve_data_dir_with(&exe_dir, Some(&local_app)).unwrap();
        let rules_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../rules");
        let env = EnvContext::from_user_profile(r"C:\Users\Alice");
        let user_ctx = UserContext {
            user_sid: "S-1-5-21-1000".to_string(),
            user_profile: r"C:\Users\Alice".to_string(),
            local_app_data: r"C:\Users\Alice\AppData\Local".to_string(),
            username: Some("Alice".to_string()),
            user_env_overrides: BTreeMap::new(),
        };

        let state = DesktopState::initialize_with(
            "1.0.0".to_string(),
            data_dir,
            &rules_dir,
            env,
            user_ctx,
            false,
            Arc::new(SyntheticTreeBackend { summary, tree }),
        )
        .unwrap();

        state
            .scan_volume_with_inventory(
                "C:",
                true,
                false,
                None,
                &InstalledSoftwareInventory::default(),
            )
            .unwrap();

        let query_names = |sort_by: LargeFileSortBy, limit: usize| -> Vec<String> {
            state
                .get_large_files(&LargeFilesRequest {
                    volume: "C:".to_string(),
                    min_bytes: Some(GIB),
                    limit: Some(limit),
                    sort_by: Some(sort_by),
                    ..Default::default()
                })
                .unwrap()
                .items
                .into_iter()
                .map(|it| it.name)
                .collect()
        };

        // Full order verification
        assert_eq!(
            query_names(LargeFileSortBy::SizeDesc, 10),
            vec!["zeta.bin", "mid.bin", "beta.bin", "Alpha.bin"]
        );
        assert_eq!(
            query_names(LargeFileSortBy::MtimeDesc, 10),
            vec!["Alpha.bin", "mid.bin", "zeta.bin", "beta.bin"]
        );
        assert_eq!(
            query_names(LargeFileSortBy::MtimeAsc, 10),
            vec!["zeta.bin", "mid.bin", "Alpha.bin", "beta.bin"]
        );
        assert_eq!(
            query_names(LargeFileSortBy::NameAsc, 10),
            vec!["Alpha.bin", "beta.bin", "mid.bin", "zeta.bin"]
        );

        // Bounded heap Top-2 eviction accuracy for each sort mode
        assert_eq!(
            query_names(LargeFileSortBy::MtimeDesc, 2),
            vec!["Alpha.bin", "mid.bin"]
        );
        assert_eq!(
            query_names(LargeFileSortBy::MtimeAsc, 2),
            vec!["zeta.bin", "mid.bin"]
        );
        assert_eq!(
            query_names(LargeFileSortBy::NameAsc, 2),
            vec!["Alpha.bin", "beta.bin"]
        );

        let _ = std::fs::remove_dir_all(&sandbox);
    }
}
