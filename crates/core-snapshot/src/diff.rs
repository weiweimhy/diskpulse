use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use core_mft::DirectoryTree;
use core_protocol::{
    hash_u64_to_i64, normalize_volume, signed_delta, DiffKind, DiffNode, DiffSummary, SnapshotMeta,
    SnapshotNode, VolumeSummary, DEFAULT_DIFF_NOISE_THRESHOLD_BYTES, ROOT_PARENT_HASH,
};
use serde::{Deserialize, Serialize};

use crate::error::SnapshotError;
use crate::prune::{join_windows_path, prune_directory_tree, PruneOptions};

/// Sorting strategy for [`DiffSummary::nodes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DiffSortMode {
    /// Net growth descending (`delta_bytes DESC`, then `|delta_bytes| DESC`, then `path_hash ASC`).
    /// Surfaces top space-growth culprits immediately.
    #[default]
    DeltaDesc,
    /// Absolute byte change descending (`|delta_bytes| DESC`, then `delta_bytes DESC`, then `path_hash ASC`).
    AbsDeltaDesc,
    /// Ascending SQLite `path_hash` (`i64`) order.
    PathHashAsc,
}

/// Options controlling the dual-snapshot linear Diff engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffOptions {
    /// Minimum `|delta_bytes|` required to keep a changed node.
    /// Defaults to [`DEFAULT_DIFF_NOISE_THRESHOLD_BYTES`] (`1 MiB`).
    pub noise_threshold_bytes: u64,
    /// Whether to include [`DiffKind::Unchanged`] nodes when `noise_threshold_bytes == 0`.
    pub include_unchanged: bool,
    /// When `true`, retains ancestor directory nodes connecting every surviving diff node back
    /// to the volume root even if an intermediate ancestor's net `|delta_bytes|` fell below the
    /// noise threshold (e.g. a sibling grew +50 MiB while another shrank -50 MiB).
    pub preserve_ancestor_dirs: bool,
    /// When `true` (default), populates `DiffNode::full_path` by walking `parent_hash -> 0`.
    pub resolve_full_paths: bool,
    /// Output ordering for `DiffSummary::nodes`.
    pub sort_mode: DiffSortMode,
    /// Optional cap on returned nodes after sorting.
    pub limit: Option<usize>,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self {
            noise_threshold_bytes: DEFAULT_DIFF_NOISE_THRESHOLD_BYTES,
            include_unchanged: false,
            preserve_ancestor_dirs: false,
            resolve_full_paths: true,
            sort_mode: DiffSortMode::DeltaDesc,
            limit: None,
        }
    }
}

/// Canonical SQLite-aligned merge key (`path_hash as i64`) so rows returned by
/// `ORDER BY path_hash ASC` require zero re-sorting before linear merging.
#[inline]
pub(crate) const fn merge_key(node: &SnapshotNode) -> i64 {
    hash_u64_to_i64(node.path_hash)
}

/// Performs an `O(|base| + |target|)` two-pointer linear merge on `path_hash` to compute
/// filtered [`DiffNode`] results.
///
/// When both slices are already sorted by SQLite `path_hash` (`i64`) ascending order (as
/// returned by [`crate::SnapshotStore::load_snapshot_nodes`]), zero sorting is performed.
/// Unsorted inputs are automatically indexed in sorted order without mutating the slices.
pub fn diff_nodes(
    base_nodes: &[SnapshotNode],
    target_nodes: &[SnapshotNode],
    options: &DiffOptions,
) -> Vec<DiffNode> {
    let base_view = SortedSliceView::new(base_nodes);
    let target_view = SortedSliceView::new(target_nodes);

    let mut raw_diffs: Vec<(usize, Option<usize>, Option<usize>)> = Vec::new();
    let mut surviving_indices: Vec<usize> = Vec::new();
    let mut i = 0usize;
    let mut j = 0usize;

    while i < base_view.len() && j < target_view.len() {
        let b_node = base_view.get(i);
        let t_node = target_view.get(j);
        match merge_key(b_node).cmp(&merge_key(t_node)) {
            Ordering::Less => {
                if passes_filter(Some(b_node), None, options) {
                    surviving_indices.push(raw_diffs.len());
                }
                if options.preserve_ancestor_dirs || passes_filter(Some(b_node), None, options) {
                    raw_diffs.push((raw_diffs.len(), Some(i), None));
                }
                i += 1;
            }
            Ordering::Greater => {
                if passes_filter(None, Some(t_node), options) {
                    surviving_indices.push(raw_diffs.len());
                }
                if options.preserve_ancestor_dirs || passes_filter(None, Some(t_node), options) {
                    raw_diffs.push((raw_diffs.len(), None, Some(j)));
                }
                j += 1;
            }
            Ordering::Equal => {
                let keep = passes_filter(Some(b_node), Some(t_node), options);
                if keep {
                    surviving_indices.push(raw_diffs.len());
                }
                if options.preserve_ancestor_dirs || keep {
                    raw_diffs.push((raw_diffs.len(), Some(i), Some(j)));
                }
                i += 1;
                j += 1;
            }
        }
    }

    while i < base_view.len() {
        let b_node = base_view.get(i);
        let keep = passes_filter(Some(b_node), None, options);
        if keep {
            surviving_indices.push(raw_diffs.len());
        }
        if options.preserve_ancestor_dirs || keep {
            raw_diffs.push((raw_diffs.len(), Some(i), None));
        }
        i += 1;
    }

    while j < target_view.len() {
        let t_node = target_view.get(j);
        let keep = passes_filter(None, Some(t_node), options);
        if keep {
            surviving_indices.push(raw_diffs.len());
        }
        if options.preserve_ancestor_dirs || keep {
            raw_diffs.push((raw_diffs.len(), None, Some(j)));
        }
        j += 1;
    }

    let selected_positions: Vec<usize> = if options.preserve_ancestor_dirs {
        expand_with_ancestor_dirs(&raw_diffs, &surviving_indices, &base_view, &target_view)
    } else {
        // When preserve_ancestor_dirs is false, raw_diffs already contains only surviving entries.
        (0..raw_diffs.len()).collect()
    };

    let mut path_cache_target: HashMap<u64, String> = HashMap::new();
    let mut path_cache_base: HashMap<u64, String> = HashMap::new();

    let mut result: Vec<DiffNode> = Vec::with_capacity(selected_positions.len());
    for pos in selected_positions {
        let (_, b_idx, t_idx) = raw_diffs[pos];
        let before = b_idx.map(|idx| base_view.get(idx));
        let after = t_idx.map(|idx| target_view.get(idx));

        let full_path = if options.resolve_full_paths {
            match (before, after) {
                (_, Some(t_node)) => Some(resolve_sorted_path(
                    t_node.path_hash,
                    &target_view,
                    &base_view,
                    &mut path_cache_target,
                )),
                (Some(b_node), None) => Some(resolve_sorted_path(
                    b_node.path_hash,
                    &base_view,
                    &target_view,
                    &mut path_cache_base,
                )),
                (None, None) => None,
            }
        } else {
            None
        };

        if let Some(diff_node) = DiffNode::from_nodes(before, after, full_path) {
            result.push(diff_node);
        }
    }

    sort_diff_nodes(&mut result, options.sort_mode);

    if let Some(limit) = options.limit {
        result.truncate(limit);
    }

    result
}

/// Computes a full [`DiffSummary`] between two snapshots' metadata and pruned node slices.
pub fn diff_snapshots_data(
    base_meta: &SnapshotMeta,
    base_nodes: &[SnapshotNode],
    target_meta: &SnapshotMeta,
    target_nodes: &[SnapshotNode],
    options: &DiffOptions,
) -> Result<DiffSummary, SnapshotError> {
    ensure_matching_volume(&base_meta.volume, &target_meta.volume)?;
    let nodes = diff_nodes(base_nodes, target_nodes, options);
    Ok(DiffSummary::from_snapshots(
        base_meta,
        target_meta,
        options.noise_threshold_bytes,
        nodes,
    ))
}

/// Computes a full [`DiffSummary`] comparing a persisted baseline snapshot against an unsaved
/// live [`DirectoryTree`] and [`VolumeSummary`].
///
/// The live tree is pruned using `prune_options` before linear merging so small files below the
/// snapshot threshold do not appear as false-positive `Added` entries.
pub fn diff_snapshot_against_live_tree(
    base_meta: &SnapshotMeta,
    base_nodes: &[SnapshotNode],
    live_summary: &VolumeSummary,
    live_tree: &DirectoryTree,
    prune_options: &PruneOptions,
    diff_options: &DiffOptions,
) -> Result<DiffSummary, SnapshotError> {
    ensure_matching_volume(&base_meta.volume, &live_summary.volume)?;

    let pruned_live = prune_directory_tree(live_tree, prune_options);
    let nodes = diff_nodes(base_nodes, &pruned_live.nodes, diff_options);
    let target_ghost =
        VolumeSummary::compute_ghost_bytes(live_summary.total_used, live_summary.file_allocated);

    Ok(DiffSummary {
        volume: normalize_volume(&live_summary.volume)?,
        base_snapshot_id: base_meta.id.clone(),
        target_snapshot_id: None,
        base_created_at: base_meta.created_at,
        target_created_at: live_summary.scanned_at,
        base_total_used: base_meta.total_used,
        target_total_used: live_summary.total_used,
        delta_total_used: signed_delta(live_summary.total_used, base_meta.total_used),
        base_file_allocated: base_meta.file_allocated,
        target_file_allocated: live_summary.file_allocated,
        delta_file_allocated: signed_delta(live_summary.file_allocated, base_meta.file_allocated),
        base_ghost_bytes: base_meta.ghost_bytes,
        target_ghost_bytes: target_ghost,
        delta_ghost_bytes: signed_delta(target_ghost, base_meta.ghost_bytes),
        noise_threshold_bytes: diff_options.noise_threshold_bytes,
        nodes,
    })
}

fn ensure_matching_volume(base_volume: &str, target_volume: &str) -> Result<(), SnapshotError> {
    let base_norm = normalize_volume(base_volume)?;
    let target_norm = normalize_volume(target_volume)?;
    if base_norm != target_norm {
        return Err(SnapshotError::VolumeMismatch {
            base_volume: base_norm,
            target_volume: target_norm,
        });
    }
    Ok(())
}

#[inline]
fn passes_filter(
    before: Option<&SnapshotNode>,
    after: Option<&SnapshotNode>,
    options: &DiffOptions,
) -> bool {
    let before_bytes = before.map_or(0, |n| n.allocated_bytes);
    let after_bytes = after.map_or(0, |n| n.allocated_bytes);
    let delta = signed_delta(after_bytes, before_bytes);

    let kind = match (before, after) {
        (None, Some(_)) => DiffKind::Added,
        (Some(_), None) => DiffKind::Removed,
        (Some(_), Some(_)) => match after_bytes.cmp(&before_bytes) {
            Ordering::Greater => DiffKind::Grown,
            Ordering::Less => DiffKind::Shrunk,
            Ordering::Equal => DiffKind::Unchanged,
        },
        (None, None) => return false,
    };

    if kind == DiffKind::Unchanged && !options.include_unchanged {
        return false;
    }

    delta.unsigned_abs() >= options.noise_threshold_bytes
}

fn expand_with_ancestor_dirs(
    raw_diffs: &[(usize, Option<usize>, Option<usize>)],
    surviving_indices: &[usize],
    base_view: &SortedSliceView<'_>,
    target_view: &SortedSliceView<'_>,
) -> Vec<usize> {
    if surviving_indices.is_empty() {
        return Vec::new();
    }

    let mut keep_flags = vec![false; raw_diffs.len()];
    for &idx in surviving_indices {
        keep_flags[idx] = true;
    }

    // Build path_hash -> raw_diffs position map for O(1) ancestor lookup.
    let mut hash_to_pos: HashMap<u64, usize> = HashMap::with_capacity(raw_diffs.len());
    for &(pos, b_idx, t_idx) in raw_diffs {
        let hash = t_idx
            .map(|idx| target_view.get(idx).path_hash)
            .or_else(|| b_idx.map(|idx| base_view.get(idx).path_hash));
        if let Some(h) = hash {
            hash_to_pos.insert(h, pos);
        }
    }

    for &start_pos in surviving_indices {
        let (_, b_idx, t_idx) = raw_diffs[start_pos];
        let mut parent_hash = t_idx
            .map(|idx| target_view.get(idx).parent_hash)
            .or_else(|| b_idx.map(|idx| base_view.get(idx).parent_hash))
            .unwrap_or(ROOT_PARENT_HASH);

        let mut steps = 0usize;
        while parent_hash != ROOT_PARENT_HASH && steps < raw_diffs.len() {
            steps += 1;
            let Some(&parent_pos) = hash_to_pos.get(&parent_hash) else {
                break;
            };
            if keep_flags[parent_pos] {
                break;
            }
            keep_flags[parent_pos] = true;

            let (_, pb_idx, pt_idx) = raw_diffs[parent_pos];
            parent_hash = pt_idx
                .map(|idx| target_view.get(idx).parent_hash)
                .or_else(|| pb_idx.map(|idx| base_view.get(idx).parent_hash))
                .unwrap_or(ROOT_PARENT_HASH);
        }
    }

    keep_flags
        .into_iter()
        .enumerate()
        .filter_map(|(pos, keep)| keep.then_some(pos))
        .collect()
}

fn resolve_sorted_path(
    path_hash: u64,
    primary: &SortedSliceView<'_>,
    fallback: &SortedSliceView<'_>,
    cache: &mut HashMap<u64, String>,
) -> String {
    if let Some(cached) = cache.get(&path_hash) {
        return cached.clone();
    }

    let mut chain: Vec<(u64, &str)> = Vec::with_capacity(8);
    let mut visited: HashSet<u64> = HashSet::new();
    let mut cursor = path_hash;
    let mut prefix: Option<String> = None;

    while cursor != ROOT_PARENT_HASH {
        if let Some(cached) = cache.get(&cursor) {
            prefix = Some(cached.clone());
            break;
        }
        if !visited.insert(cursor) {
            break;
        }
        let Some(node) = primary
            .find_by_hash(cursor)
            .or_else(|| fallback.find_by_hash(cursor))
        else {
            break;
        };
        chain.push((cursor, &node.name));
        cursor = node.parent_hash;
    }

    let mut current = prefix.unwrap_or_default();
    for (hash, name) in chain.into_iter().rev() {
        current = if current.is_empty() {
            name.to_string()
        } else {
            join_windows_path(&current, name)
        };
        cache.insert(hash, current.clone());
    }

    current
}

fn sort_diff_nodes(nodes: &mut [DiffNode], mode: DiffSortMode) {
    match mode {
        DiffSortMode::DeltaDesc => {
            nodes.sort_unstable_by(|a, b| {
                b.delta_bytes
                    .cmp(&a.delta_bytes)
                    .then_with(|| {
                        b.delta_bytes
                            .unsigned_abs()
                            .cmp(&a.delta_bytes.unsigned_abs())
                    })
                    .then_with(|| a.path_hash.cmp(&b.path_hash))
            });
        }
        DiffSortMode::AbsDeltaDesc => {
            nodes.sort_unstable_by(|a, b| {
                b.delta_bytes
                    .unsigned_abs()
                    .cmp(&a.delta_bytes.unsigned_abs())
                    .then_with(|| b.delta_bytes.cmp(&a.delta_bytes))
                    .then_with(|| a.path_hash.cmp(&b.path_hash))
            });
        }
        DiffSortMode::PathHashAsc => {
            nodes.sort_unstable_by(|a, b| {
                hash_u64_to_i64(a.path_hash).cmp(&hash_u64_to_i64(b.path_hash))
            });
        }
    }
}

/// Zero-copy sorted view over `&[SnapshotNode]` ordered by SQLite `i64` `path_hash` ascending.
///
/// If the input slice is already sorted, uses direct indexing (`O(1)` construction, zero allocation).
/// Otherwise builds a compact `Vec<usize>` permutation sorted by `merge_key`.
enum SortedSliceView<'a> {
    Direct(&'a [SnapshotNode]),
    Indexed {
        slice: &'a [SnapshotNode],
        order: Vec<usize>,
    },
}

impl<'a> SortedSliceView<'a> {
    fn new(slice: &'a [SnapshotNode]) -> Self {
        let already_sorted = slice
            .windows(2)
            .all(|pair| merge_key(&pair[0]) <= merge_key(&pair[1]));
        if already_sorted {
            Self::Direct(slice)
        } else {
            let mut order: Vec<usize> = (0..slice.len()).collect();
            order.sort_unstable_by_key(|&idx| merge_key(&slice[idx]));
            Self::Indexed { slice, order }
        }
    }

    #[inline]
    fn len(&self) -> usize {
        match self {
            Self::Direct(s) => s.len(),
            Self::Indexed { order, .. } => order.len(),
        }
    }

    #[inline]
    fn get(&self, pos: usize) -> &'a SnapshotNode {
        match self {
            Self::Direct(s) => &s[pos],
            Self::Indexed { slice, order } => &slice[order[pos]],
        }
    }

    fn find_by_hash(&self, path_hash: u64) -> Option<&'a SnapshotNode> {
        let target_key = hash_u64_to_i64(path_hash);
        match self {
            Self::Direct(s) => s
                .binary_search_by_key(&target_key, merge_key)
                .ok()
                .map(|idx| &s[idx]),
            Self::Indexed { slice, order } => order
                .binary_search_by_key(&target_key, |&idx| merge_key(&slice[idx]))
                .ok()
                .map(|pos| &slice[order[pos]]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_protocol::compute_path_hash;

    fn node(
        path: &str,
        parent_path: Option<&str>,
        name: &str,
        is_dir: bool,
        bytes: u64,
        files: u64,
    ) -> SnapshotNode {
        SnapshotNode {
            path_hash: compute_path_hash(path),
            parent_hash: parent_path.map_or(ROOT_PARENT_HASH, compute_path_hash),
            name: name.to_string(),
            is_dir,
            allocated_bytes: bytes,
            logical_bytes: bytes,
            file_count: files,
        }
    }

    #[test]
    fn linear_diff_handles_all_kinds_noise_filter_and_ancestor_preservation() {
        let mib = 1024 * 1024;
        let base = vec![
            node("C:", None, "C:", true, 100 * mib, 10),
            node(r"C:\Users", Some("C:"), "Users", true, 100 * mib, 10),
            node(
                r"C:\Users\Cache",
                Some(r"C:\Users"),
                "Cache",
                true,
                20 * mib,
                4,
            ),
            node(
                r"C:\Users\Downloads",
                Some(r"C:\Users"),
                "Downloads",
                true,
                80 * mib,
                6,
            ),
            node(
                r"C:\Users\OldDir",
                Some(r"C:\Users"),
                "OldDir",
                true,
                5 * mib,
                1,
            ),
            node(
                r"C:\Users\Tiny",
                Some(r"C:\Users"),
                "Tiny",
                true,
                100_000,
                1,
            ),
        ];

        // Net delta at C:\Users cancels out: Cache +50 MiB, Downloads -50 MiB, OldDir -5 MiB, NewDir +5 MiB -> 0!
        // Tiny grew by +500 KB (< 1 MiB noise threshold)
        let target = vec![
            node("C:", None, "C:", true, 100 * mib + 500_000, 11),
            node(
                r"C:\Users",
                Some("C:"),
                "Users",
                true,
                100 * mib + 500_000,
                11,
            ),
            node(
                r"C:\Users\Cache",
                Some(r"C:\Users"),
                "Cache",
                true,
                70 * mib,
                8,
            ),
            node(
                r"C:\Users\Downloads",
                Some(r"C:\Users"),
                "Downloads",
                true,
                30 * mib,
                2,
            ),
            node(
                r"C:\Users\NewDir",
                Some(r"C:\Users"),
                "NewDir",
                true,
                5 * mib,
                1,
            ),
            node(
                r"C:\Users\Tiny",
                Some(r"C:\Users"),
                "Tiny",
                true,
                600_000,
                1,
            ),
        ];

        // Default mode: noise < 1 MiB filtered out, sorted by delta_bytes DESC
        let flat = diff_nodes(&base, &target, &DiffOptions::default());
        assert_eq!(flat.len(), 4);
        assert_eq!(flat[0].full_path.as_deref(), Some(r"C:\Users\Cache"));
        assert_eq!(flat[0].kind, DiffKind::Grown);
        assert_eq!(flat[0].delta_bytes, (50 * mib) as i64);

        assert_eq!(flat[1].full_path.as_deref(), Some(r"C:\Users\NewDir"));
        assert_eq!(flat[1].kind, DiffKind::Added);
        assert_eq!(flat[1].delta_bytes, (5 * mib) as i64);

        assert_eq!(flat[2].full_path.as_deref(), Some(r"C:\Users\OldDir"));
        assert_eq!(flat[2].kind, DiffKind::Removed);
        assert_eq!(flat[2].delta_bytes, -((5 * mib) as i64));

        assert_eq!(flat[3].full_path.as_deref(), Some(r"C:\Users\Downloads"));
        assert_eq!(flat[3].kind, DiffKind::Shrunk);
        assert_eq!(flat[3].delta_bytes, -((50 * mib) as i64));

        // Nested tree mode: retains C: and C:\Users ancestors even though their net delta is 500 KB (< 1 MiB)
        let nested_opts = DiffOptions {
            preserve_ancestor_dirs: true,
            ..DiffOptions::default()
        };
        let nested = diff_nodes(&base, &target, &nested_opts);
        let paths: HashSet<&str> = nested
            .iter()
            .filter_map(|n| n.full_path.as_deref())
            .collect();
        assert!(paths.contains("C:"));
        assert!(paths.contains(r"C:\Users"));
        assert!(paths.contains(r"C:\Users\Cache"));
        assert!(paths.contains(r"C:\Users\Downloads"));
        assert!(!paths.contains(r"C:\Users\Tiny"));
    }
}
