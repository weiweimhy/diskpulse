use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use core_protocol::{compute_path_hash, normalize_path_for_hash, ScanMode};
use serde::{Deserialize, Serialize};

use crate::attributes::{
    is_cloud_placeholder_attributes, is_name_surrogate_reparse_tag, FILE_ATTR_DIRECTORY,
    FILE_ATTR_REPARSE_POINT,
};
use crate::error::MftError;
use crate::record::{MftRecord, FRN_ROOT_DIR};

/// Number of 100-nanosecond ticks between the Windows FILETIME epoch (`1601-01-01`)
/// and the Unix epoch (`1970-01-01`).
const FILETIME_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;

/// Compact 32-bit index referencing a [`TreeNode`] inside a [`DirectoryTree`] flat arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NodeId(pub u32);

impl NodeId {
    /// Index of the volume or walk root node in every non-empty [`DirectoryTree`].
    pub const ROOT: Self = Self(0);

    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// Converts a Windows NTFS FILETIME (100ns ticks since `1601-01-01 UTC`) into Unix epoch
/// milliseconds. Returns `0` for zero or pre-1970 timestamps.
#[inline]
pub const fn filetime_to_unix_ms(filetime: u64) -> i64 {
    if filetime <= FILETIME_UNIX_EPOCH_TICKS {
        0
    } else {
        ((filetime - FILETIME_UNIX_EPOCH_TICKS) / 10_000) as i64
    }
}

/// Converts a `std::time::SystemTime` into Unix epoch milliseconds (`0` if before Unix epoch).
#[inline]
pub fn system_time_to_unix_ms(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(dur) => i64::try_from(dur.as_millis()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}

/// Single entry inside a flat arena [`DirectoryTree`].
///
/// Child lists are represented via intrusive `first_child` / `next_sibling` indices so a tree of
/// 1,000,000+ entries requires zero per-node child `Vec` heap allocations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeNode {
    pub parent: Option<NodeId>,
    pub first_child: Option<NodeId>,
    pub next_sibling: Option<NodeId>,
    /// NTFS File Record Number (or Windows file index in fallback mode), when available.
    pub frn: Option<u64>,
    /// File or directory name (for [`NodeId::ROOT`], the canonical volume like `"C:"` or walk root).
    pub name: String,
    pub is_dir: bool,
    /// `true` for NTFS system metadata files/dirs (`$MFT`, `$LogFile`, `$Extend`, `$UsnJrnl`, etc.).
    pub is_meta: bool,
    /// `true` if `FILE_ATTRIBUTE_REPARSE_POINT` is set or a reparse tag is present.
    pub is_reparse_point: bool,
    /// NTFS reparse tag (e.g. `IO_REPARSE_TAG_MOUNT_POINT`, `IO_REPARSE_TAG_SYMLINK`, `IO_REPARSE_TAG_WOF`).
    pub reparse_tag: Option<u32>,
    /// `true` for OneDrive / Cloud Filter offline placeholders whose physical on-disk footprint is `0`.
    pub is_cloud_placeholder: bool,
    /// `true` when the underlying file stream is NTFS-compressed or sparse (e.g. `.vhdx`).
    pub is_compressed_or_sparse: bool,
    /// `true` when this node is a secondary hard-link alias whose FRN was already credited elsewhere.
    pub is_hardlink_duplicate: bool,
    /// Reported link count for this file record (`>= 1`).
    pub hard_link_count: u16,
    /// Raw Windows `FILE_ATTRIBUTE_*` bitmask.
    pub file_attributes: u32,
    /// Last modification time in Unix epoch milliseconds (`0` if unavailable).
    pub modified_time_ms: i64,
    /// Physical allocated bytes directly owned by this node (`0` for cloud placeholders, resident
    /// small files, secondary hard-link duplicates, and typical directories).
    pub own_allocated_bytes: u64,
    /// Deduplicated physical allocated bytes (for directories, subtree sum; for files, `own_allocated_bytes`).
    pub allocated_bytes: u64,
    /// Deduplicated logical byte size (for directories, subtree sum; `0` for secondary hard-link duplicates).
    pub logical_bytes: u64,
    /// Unique files in this node's subtree (`1` for primary file, `0` for secondary hard-link duplicate).
    pub file_count: u64,
    /// Subdirectories strictly beneath this node.
    pub dir_count: u64,
}

impl TreeNode {
    /// Returns `true` when this node is a name-surrogate reparse point (Junction / Symlink / Mount Point).
    #[inline]
    pub const fn is_name_surrogate_reparse(&self) -> bool {
        match self.reparse_tag {
            Some(tag) => is_name_surrogate_reparse_tag(tag),
            None => false,
        }
    }
}

/// Aggregated accounting and diagnostic statistics for a [`DirectoryTree`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeStats {
    /// Total FRN-deduplicated physical allocated bytes (`== root.allocated_bytes`).
    pub file_allocated: u64,
    /// Total deduplicated logical bytes (`== root.logical_bytes`).
    pub total_logical_bytes: u64,
    /// Subset of `file_allocated` attributable to NTFS system metadata (`is_meta == true`).
    pub meta_file_bytes: u64,
    /// Total unique files (`== root.file_count`).
    pub total_files: u64,
    /// Total subdirectories beneath root (`== root.dir_count`).
    pub total_dirs: u64,
    /// Total arena nodes (root + directories + primary files + secondary hard-link aliases).
    pub total_nodes: u64,
    /// Number of secondary hard-link entries deduplicated to `0` physical bytes.
    pub hardlink_duplicate_entries: u64,
    /// Physical bytes prevented from double-counting via FRN hard-link deduplication.
    pub hardlink_deduped_bytes: u64,
    /// Number of cloud placeholder files (`RECALL_ON_DATA_ACCESS` / `OFFLINE`) zeroed on disk.
    pub cloud_placeholder_files: u64,
    /// Sum of logical bytes represented by cloud placeholder files.
    pub cloud_placeholder_logical_bytes: u64,
    /// Number of reparse point nodes recorded in the tree.
    pub reparse_point_nodes: u64,
    /// Number of name-surrogate reparse directories (Junction / Symlink / Mount Point) not traversed.
    pub skipped_reparse_dirs: u64,
    /// Number of nodes whose parent FRN was missing/invalid and were re-attached under root.
    pub orphan_nodes: u64,
    /// Number of directory parent cycles detected and broken during MFT tree construction.
    pub cycles_broken: u64,
    /// Number of I/O or permission errors skipped during fallback filesystem traversal.
    pub walk_errors: u64,
}

/// Summary of in-place mutations applied to a [`DirectoryTree`] during post-action reconciliation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TreeReconcileDelta {
    pub removed_allocated_bytes: u64,
    pub removed_logical_bytes: u64,
    pub removed_files: u64,
    pub removed_dirs: u64,
    pub touched: bool,
}

/// Incremental USN Change Journal patch operation applied to an existing [`DirectoryTree`]
/// (used by V1.5 `DiskPulseService` to materialize `GetLiveTreeSnapshot` and compact baselines).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsnTreePatchOp {
    UpsertNode {
        frn48: u64,
        parent_frn48: u64,
        name: String,
        is_dir: bool,
        is_meta: bool,
        is_reparse_point: bool,
        reparse_tag: Option<u32>,
        is_cloud_placeholder: bool,
        is_compressed_or_sparse: bool,
        is_hardlink_duplicate: bool,
        hard_link_count: u16,
        file_attributes: u32,
        modified_time_ms: i64,
        allocated_bytes: u64,
        logical_bytes: u64,
    },
    DeleteNode {
        frn48: u64,
    },
    RenameOrMove {
        frn48: u64,
        new_parent_frn48: u64,
        new_name: String,
    },
}

const FRN48_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

#[derive(Debug, Clone, Copy, Default)]
struct SubtreeRemoveCounts {
    allocated_bytes: u64,
    logical_bytes: u64,
    meta_bytes: u64,
    files: u64,
    dirs: u64,
}

#[inline]
fn cmp_name_case_insensitive(a: &str, b: &str) -> std::cmp::Ordering {
    if a.is_ascii() && b.is_ascii() {
        a.bytes()
            .map(|ch| ch.to_ascii_lowercase())
            .cmp(b.bytes().map(|ch| ch.to_ascii_lowercase()))
    } else {
        a.to_lowercase().cmp(&b.to_lowercase())
    }
}

#[inline]
fn is_metadata_reparse_point(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        (meta.file_attributes() & FILE_ATTR_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Flat arena directory tree produced either from raw NTFS `$MFT` records or parallel fallback walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryTree {
    volume: String,
    scan_mode: ScanMode,
    nodes: Vec<TreeNode>,
    stats: TreeStats,
}

impl DirectoryTree {
    /// Internal constructor used by `crate::wire` after full structural validation.
    pub(crate) fn from_validated_parts(
        volume: String,
        scan_mode: ScanMode,
        nodes: Vec<TreeNode>,
        stats: TreeStats,
    ) -> Self {
        Self {
            volume,
            scan_mode,
            nodes,
            stats,
        }
    }

    /// Reconstructs an in-memory [`DirectoryTree`] from persisted pruned SQLite
    /// [`core_protocol::SnapshotNode`] rows (used by headless `diskpulse-cli --from-snapshot`).
    pub fn from_snapshot_nodes(
        volume: &str,
        snapshot_nodes: &[core_protocol::SnapshotNode],
    ) -> Result<Self, MftError> {
        use core_protocol::ROOT_PARENT_HASH;

        let canonical_vol = volume.trim().trim_end_matches(['\\', '/']).to_string();
        if canonical_vol.is_empty() {
            return Err(MftError::InvalidVolume {
                input: volume.to_string(),
            });
        }

        let root_snap = snapshot_nodes
            .iter()
            .find(|n| n.parent_hash == ROOT_PARENT_HASH);

        let mut nodes: Vec<TreeNode> = Vec::with_capacity(snapshot_nodes.len().max(1));
        nodes.push(TreeNode {
            parent: None,
            first_child: None,
            next_sibling: None,
            frn: None,
            name: root_snap
                .map(|r| r.name.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| canonical_vol.clone()),
            is_dir: true,
            is_meta: false,
            is_reparse_point: false,
            reparse_tag: None,
            is_cloud_placeholder: false,
            is_compressed_or_sparse: false,
            is_hardlink_duplicate: false,
            hard_link_count: 1,
            file_attributes: FILE_ATTR_DIRECTORY,
            modified_time_ms: 0,
            own_allocated_bytes: 0,
            allocated_bytes: root_snap.map(|r| r.allocated_bytes).unwrap_or(0),
            logical_bytes: root_snap.map(|r| r.logical_bytes).unwrap_or(0),
            file_count: root_snap.map(|r| r.file_count).unwrap_or(0),
            dir_count: 0,
        });

        let mut hash_to_id: HashMap<u64, NodeId> =
            HashMap::with_capacity(snapshot_nodes.len().saturating_add(1));
        if let Some(root) = root_snap {
            hash_to_id.insert(root.path_hash, NodeId::ROOT);
        } else {
            hash_to_id.insert(
                compute_path_hash(&normalize_path_for_hash(&canonical_vol)),
                NodeId::ROOT,
            );
        }

        let mut non_root_indices: Vec<usize> = Vec::with_capacity(snapshot_nodes.len());
        for (idx, sn) in snapshot_nodes.iter().enumerate() {
            if sn.parent_hash == ROOT_PARENT_HASH {
                continue;
            }
            let id = NodeId(nodes.len() as u32);
            hash_to_id.entry(sn.path_hash).or_insert(id);
            non_root_indices.push(idx);
            nodes.push(TreeNode {
                parent: None,
                first_child: None,
                next_sibling: None,
                frn: None,
                name: sn.name.clone(),
                is_dir: sn.is_dir,
                is_meta: false,
                is_reparse_point: false,
                reparse_tag: None,
                is_cloud_placeholder: false,
                is_compressed_or_sparse: false,
                is_hardlink_duplicate: false,
                hard_link_count: 1,
                file_attributes: if sn.is_dir { FILE_ATTR_DIRECTORY } else { 0 },
                modified_time_ms: 0,
                own_allocated_bytes: if sn.is_dir { 0 } else { sn.allocated_bytes },
                allocated_bytes: sn.allocated_bytes,
                logical_bytes: sn.logical_bytes,
                file_count: sn.file_count,
                dir_count: 0,
            });
        }

        // First pass: resolve raw parent pointers for every non-root node.
        let mut resolved_parent: Vec<Option<NodeId>> = vec![None; nodes.len()];
        for (offset, &snap_idx) in non_root_indices.iter().enumerate() {
            let child_id = NodeId((offset + 1) as u32);
            let sn = &snapshot_nodes[snap_idx];
            let parent_id = hash_to_id
                .get(&sn.parent_hash)
                .copied()
                .filter(|&pid| pid != child_id)
                .unwrap_or(NodeId::ROOT);
            resolved_parent[child_id.index()] = Some(parent_id);
        }

        // Second pass: break any multi-node parent cycles in corrupted snapshot rows (0 = unvisited,
        // 1 = visiting, 2 = verified acyclic) before linking intrusive child pointers.
        let mut cycles_broken: u64 = 0;
        let mut state: Vec<u8> = vec![0; nodes.len()];
        state[NodeId::ROOT.index()] = 2;
        let mut chain: Vec<NodeId> = Vec::new();
        for raw_idx in 1..nodes.len() {
            if state[raw_idx] == 2 {
                continue;
            }
            chain.clear();
            let mut cur = NodeId(raw_idx as u32);
            loop {
                match state[cur.index()] {
                    2 => break,
                    1 => {
                        if let Some(&edge_source) = chain.last() {
                            resolved_parent[edge_source.index()] = Some(NodeId::ROOT);
                        } else {
                            resolved_parent[cur.index()] = Some(NodeId::ROOT);
                        }
                        cycles_broken = cycles_broken.saturating_add(1);
                        break;
                    }
                    _ => {
                        state[cur.index()] = 1;
                        chain.push(cur);
                        match resolved_parent[cur.index()] {
                            Some(next_parent) => cur = next_parent,
                            None => {
                                resolved_parent[cur.index()] = Some(NodeId::ROOT);
                                break;
                            }
                        }
                    }
                }
            }
            for id in &chain {
                state[id.index()] = 2;
            }
        }

        // Third pass: link acyclic intrusive child pointers and accumulate `dir_count`.
        let mut total_dirs: u64 = 0;
        let mut last_child: Vec<Option<NodeId>> = vec![None; nodes.len()];
        for (offset, snap_idx) in non_root_indices.into_iter().enumerate() {
            let child_id = NodeId((offset + 1) as u32);
            let sn = &snapshot_nodes[snap_idx];
            let parent_id = resolved_parent[child_id.index()].unwrap_or(NodeId::ROOT);
            nodes[child_id.index()].parent = Some(parent_id);
            if let Some(prev) = last_child[parent_id.index()] {
                nodes[prev.index()].next_sibling = Some(child_id);
            } else {
                nodes[parent_id.index()].first_child = Some(child_id);
            }
            last_child[parent_id.index()] = Some(child_id);
            if sn.is_dir {
                total_dirs = total_dirs.saturating_add(1);
                let mut cur = Some(parent_id);
                while let Some(anc) = cur {
                    nodes[anc.index()].dir_count = nodes[anc.index()].dir_count.saturating_add(1);
                    cur = resolved_parent[anc.index()];
                }
            }
        }

        let stats = TreeStats {
            file_allocated: nodes[NodeId::ROOT.index()].allocated_bytes,
            total_logical_bytes: nodes[NodeId::ROOT.index()].logical_bytes,
            meta_file_bytes: 0,
            total_files: nodes[NodeId::ROOT.index()].file_count,
            total_dirs,
            total_nodes: nodes.len() as u64,
            cycles_broken,
            ..TreeStats::default()
        };

        Ok(Self {
            volume: canonical_vol,
            scan_mode: ScanMode::WalkFallback,
            nodes,
            stats,
        })
    }

    /// Returns the root node identifier (`NodeId(0)`).
    #[inline]
    pub const fn root_id(&self) -> NodeId {
        NodeId::ROOT
    }

    /// Returns a reference to the root node.
    #[inline]
    pub fn root(&self) -> &TreeNode {
        &self.nodes[NodeId::ROOT.index()]
    }

    /// Returns the volume identifier or root display label (e.g. `"C:"`).
    #[inline]
    pub fn volume(&self) -> &str {
        &self.volume
    }

    /// Returns the scan strategy used to construct this tree.
    #[inline]
    pub const fn scan_mode(&self) -> ScanMode {
        self.scan_mode
    }

    /// Returns tree-wide accounting and deduplication statistics.
    #[inline]
    pub const fn stats(&self) -> &TreeStats {
        &self.stats
    }

    /// Returns the total number of nodes in the arena.
    #[inline]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns `true` if the arena contains no nodes.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Returns a read-only slice over the entire flat arena.
    #[inline]
    pub fn nodes(&self) -> &[TreeNode] {
        &self.nodes
    }

    /// Fetches a node by [`NodeId`].
    #[inline]
    pub fn get(&self, id: NodeId) -> Option<&TreeNode> {
        self.nodes.get(id.index())
    }

    /// Iterates over the direct child [`NodeId`]s of `parent`.
    #[inline]
    pub fn children(&self, parent: NodeId) -> ChildrenIter<'_> {
        let next = self.get(parent).and_then(|n| n.first_child);
        ChildrenIter {
            nodes: &self.nodes,
            next,
        }
    }

    /// Iterates over every `(NodeId, &TreeNode)` in iterative pre-order starting from [`NodeId::ROOT`].
    pub fn iter_preorder(&self) -> PreorderIter<'_> {
        let mut stack = Vec::new();
        if !self.nodes.is_empty() {
            stack.push(NodeId::ROOT);
        }
        PreorderIter {
            nodes: &self.nodes,
            stack,
        }
    }

    /// Reconstructs the canonical Windows path for `id` by walking `parent` pointers to root.
    ///
    /// Example: root `"C:"` -> `"C:"`; child `"Users"` -> `"C:\\Users"`.
    pub fn full_path(&self, id: NodeId) -> String {
        let mut segments: Vec<&str> = Vec::new();
        let mut cursor = Some(id);
        // Guard against any pathological corruption with an upper bound equal to arena length.
        let mut steps = 0usize;
        while let Some(cur) = cursor {
            if steps >= self.nodes.len() {
                break;
            }
            steps += 1;
            let Some(node) = self.get(cur) else {
                break;
            };
            segments.push(&node.name);
            cursor = node.parent;
        }
        segments.reverse();

        if segments.is_empty() {
            return String::new();
        }
        if segments.len() == 1 {
            return segments[0].to_string();
        }

        let total_len: usize = segments.iter().map(|s| s.len()).sum::<usize>() + segments.len() - 1;
        let mut out = String::with_capacity(total_len);
        for (idx, seg) in segments.iter().enumerate() {
            if idx > 0 && !out.ends_with('\\') {
                out.push('\\');
            }
            out.push_str(seg);
        }
        out
    }

    /// Computes the V1 canonical `xxh3_64` path hash for `id` (guaranteed non-zero).
    #[inline]
    pub fn path_hash(&self, id: NodeId) -> u64 {
        compute_path_hash(&self.full_path(id))
    }

    /// Looks up a node by full path (case-insensitive, `/` or `\`, optional trailing slash).
    pub fn find_by_path(&self, path: &str) -> Option<NodeId> {
        if self.nodes.is_empty() {
            return None;
        }
        let target_norm = normalize_path_for_hash(path);
        let root_norm = normalize_path_for_hash(&self.root().name);

        if target_norm == root_norm {
            return Some(NodeId::ROOT);
        }

        let rest = target_norm.strip_prefix(&root_norm)?.strip_prefix('\\')?;
        if rest.is_empty() {
            return Some(NodeId::ROOT);
        }

        let mut current = NodeId::ROOT;
        for segment in rest.split('\\') {
            if segment.is_empty() {
                continue;
            }
            let mut found = None;
            for child_id in self.children(current) {
                let child_name = &self.nodes[child_id.index()].name;
                if child_name.eq_ignore_ascii_case(segment)
                    || (!child_name.is_ascii() && child_name.to_lowercase() == segment)
                {
                    found = Some(child_id);
                    break;
                }
            }
            current = found?;
        }
        Some(current)
    }

    /// Sorts every directory's intrusive child linked list in-place by:
    /// `allocated_bytes DESC`, then `logical_bytes DESC`, then `name ASC` (case-insensitive).
    pub fn sort_children_by_allocated_desc(&mut self) {
        let mut buf: Vec<NodeId> = Vec::new();
        for parent_idx in 0..self.nodes.len() {
            let Some(first) = self.nodes[parent_idx].first_child else {
                continue;
            };
            // Fast path: 0 or 1 child needs no sorting.
            if self.nodes[first.index()].next_sibling.is_none() {
                continue;
            }

            buf.clear();
            let mut cur = Some(first);
            while let Some(cid) = cur {
                buf.push(cid);
                cur = self.nodes[cid.index()].next_sibling;
            }

            buf.sort_unstable_by(|&a, &b| {
                let na = &self.nodes[a.index()];
                let nb = &self.nodes[b.index()];
                nb.allocated_bytes
                    .cmp(&na.allocated_bytes)
                    .then_with(|| nb.logical_bytes.cmp(&na.logical_bytes))
                    .then_with(|| cmp_name_case_insensitive(&na.name, &nb.name))
            });

            self.nodes[parent_idx].first_child = buf.first().copied();
            for pair in buf.windows(2) {
                self.nodes[pair[0].index()].next_sibling = Some(pair[1]);
            }
            if let Some(&last) = buf.last() {
                self.nodes[last.index()].next_sibling = None;
            }
        }
    }

    /// Reconciles an existing node (and, for surviving directories, its descendants up to
    /// `max_probes` filesystem metadata queries) against live disk state so post-clean /
    /// post-migrate UI views update immediately without waiting for a full volume rescan.
    ///
    /// Preserves all [`DirectoryTree`] accounting invariants (`root.* == stats.*`, ancestor sums,
    /// descending child sort order, and zeroed detached arena slots).
    pub fn reconcile_path_from_disk(
        &mut self,
        full_path: &str,
        max_probes: usize,
    ) -> TreeReconcileDelta {
        let Some(node_id) = self.find_by_path(full_path) else {
            return TreeReconcileDelta::default();
        };
        if node_id == NodeId::ROOT {
            return TreeReconcileDelta::default();
        }

        let target_path = Path::new(full_path);
        let mut delta = TreeReconcileDelta::default();

        match fs::symlink_metadata(target_path) {
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let parent_opt = self.nodes[node_id.index()].parent;
                let removed = self.detach_subtree(node_id);
                delta.removed_allocated_bytes = removed.allocated_bytes;
                delta.removed_logical_bytes = removed.logical_bytes;
                delta.removed_files = removed.files;
                delta.removed_dirs = removed.dirs;
                delta.touched = true;
                if let Some(parent_id) = parent_opt {
                    self.resort_ancestor_chain(parent_id);
                }
            }
            Ok(meta) if is_metadata_reparse_point(&meta) => {
                if !self.nodes[node_id.index()].is_reparse_point
                    || self.nodes[node_id.index()].first_child.is_some()
                    || self.nodes[node_id.index()].allocated_bytes > 0
                {
                    let reparse_tag = crate::win32::query_reparse_tag(target_path).ok().flatten();
                    let removed = self.clear_children_and_mark_reparse(node_id, reparse_tag);
                    delta.removed_allocated_bytes = removed.allocated_bytes;
                    delta.removed_logical_bytes = removed.logical_bytes;
                    delta.removed_files = removed.files;
                    delta.removed_dirs = removed.dirs;
                    delta.touched = true;
                    if let Some(parent_id) = self.nodes[node_id.index()].parent {
                        self.resort_ancestor_chain(parent_id);
                    }
                }
            }
            Ok(meta) if meta.is_dir() && self.nodes[node_id.index()].is_dir => {
                let mut probes = 0usize;
                let mut stack: Vec<(NodeId, PathBuf)> = vec![(node_id, target_path.to_path_buf())];
                let mut touched_dirs: Vec<NodeId> = Vec::new();
                let mut touched_set: HashSet<NodeId> = HashSet::new();

                while let Some((cur_dir, cur_path)) = stack.pop() {
                    let children: Vec<NodeId> = self.children(cur_dir).collect();
                    let mut dir_mutated = false;

                    for cid in children {
                        if probes >= max_probes {
                            break;
                        }
                        probes += 1;

                        let child_path = cur_path.join(&self.nodes[cid.index()].name);
                        match fs::symlink_metadata(&child_path) {
                            Err(err) if err.kind() == ErrorKind::NotFound => {
                                let removed = self.detach_subtree(cid);
                                delta.removed_allocated_bytes = delta
                                    .removed_allocated_bytes
                                    .saturating_add(removed.allocated_bytes);
                                delta.removed_logical_bytes = delta
                                    .removed_logical_bytes
                                    .saturating_add(removed.logical_bytes);
                                delta.removed_files =
                                    delta.removed_files.saturating_add(removed.files);
                                delta.removed_dirs =
                                    delta.removed_dirs.saturating_add(removed.dirs);
                                delta.touched = true;
                                dir_mutated = true;
                            }
                            Ok(cmeta)
                                if is_metadata_reparse_point(&cmeta)
                                    && (!self.nodes[cid.index()].is_reparse_point
                                        || self.nodes[cid.index()].first_child.is_some()
                                        || self.nodes[cid.index()].allocated_bytes > 0) =>
                            {
                                let reparse_tag =
                                    crate::win32::query_reparse_tag(&child_path).ok().flatten();
                                let removed =
                                    self.clear_children_and_mark_reparse(cid, reparse_tag);
                                delta.removed_allocated_bytes = delta
                                    .removed_allocated_bytes
                                    .saturating_add(removed.allocated_bytes);
                                delta.removed_logical_bytes = delta
                                    .removed_logical_bytes
                                    .saturating_add(removed.logical_bytes);
                                delta.removed_files =
                                    delta.removed_files.saturating_add(removed.files);
                                delta.removed_dirs =
                                    delta.removed_dirs.saturating_add(removed.dirs);
                                delta.touched = true;
                                dir_mutated = true;
                            }
                            Ok(cmeta) if cmeta.is_dir() && self.nodes[cid.index()].is_dir => {
                                stack.push((cid, child_path));
                            }
                            Ok(cmeta) if cmeta.is_file() && !self.nodes[cid.index()].is_dir => {
                                let new_logical = cmeta.len();
                                let new_alloc = crate::win32::physical_size_or_fallback(
                                    &child_path,
                                    new_logical,
                                );
                                if let Some((dec_alloc, dec_logical)) =
                                    self.update_file_node_size(cid, new_alloc, new_logical)
                                {
                                    delta.removed_allocated_bytes =
                                        delta.removed_allocated_bytes.saturating_add(dec_alloc);
                                    delta.removed_logical_bytes =
                                        delta.removed_logical_bytes.saturating_add(dec_logical);
                                    delta.touched = true;
                                    dir_mutated = true;
                                }
                            }
                            _ => {}
                        }
                    }

                    if dir_mutated && touched_set.insert(cur_dir) {
                        touched_dirs.push(cur_dir);
                    }
                    if probes >= max_probes {
                        break;
                    }
                }

                if delta.touched {
                    let mut resort_set: HashSet<NodeId> = HashSet::new();
                    for dir_id in touched_dirs {
                        let mut cur = Some(dir_id);
                        while let Some(d) = cur {
                            if !resort_set.insert(d) {
                                break;
                            }
                            self.sort_children_of(d);
                            if d == node_id {
                                break;
                            }
                            cur = self.nodes[d.index()].parent;
                        }
                    }
                    self.resort_ancestor_chain(node_id);
                }
            }
            Ok(meta) if meta.is_file() && !self.nodes[node_id.index()].is_dir => {
                let new_logical = meta.len();
                let new_alloc = crate::win32::physical_size_or_fallback(target_path, new_logical);
                if let Some((dec_alloc, dec_logical)) =
                    self.update_file_node_size(node_id, new_alloc, new_logical)
                {
                    delta.removed_allocated_bytes = dec_alloc;
                    delta.removed_logical_bytes = dec_logical;
                    delta.touched = true;
                    if let Some(parent_id) = self.nodes[node_id.index()].parent {
                        self.resort_ancestor_chain(parent_id);
                    }
                }
            }
            _ => {}
        }

        delta
    }

    fn detach_subtree(&mut self, node_id: NodeId) -> SubtreeRemoveCounts {
        let Some(parent_id) = self.nodes[node_id.index()].parent else {
            return SubtreeRemoveCounts::default();
        };

        let counts = {
            let n = &self.nodes[node_id.index()];
            SubtreeRemoveCounts {
                allocated_bytes: n.allocated_bytes,
                logical_bytes: n.logical_bytes,
                meta_bytes: 0,
                files: n.file_count,
                dirs: n.dir_count.saturating_add(u64::from(n.is_dir)),
            }
        };

        // Unlink `node_id` from parent's intrusive linked list.
        if self.nodes[parent_id.index()].first_child == Some(node_id) {
            self.nodes[parent_id.index()].first_child = self.nodes[node_id.index()].next_sibling;
        } else {
            let mut cur = self.nodes[parent_id.index()].first_child;
            while let Some(cid) = cur {
                if self.nodes[cid.index()].next_sibling == Some(node_id) {
                    self.nodes[cid.index()].next_sibling = self.nodes[node_id.index()].next_sibling;
                    break;
                }
                cur = self.nodes[cid.index()].next_sibling;
            }
        }

        let meta_bytes = self.zero_subtree_nodes(node_id, true);
        let counts = SubtreeRemoveCounts {
            meta_bytes,
            ..counts
        };

        self.subtract_from_ancestors_and_stats(Some(parent_id), counts);
        counts
    }

    fn clear_children_and_mark_reparse(
        &mut self,
        node_id: NodeId,
        reparse_tag: Option<u32>,
    ) -> SubtreeRemoveCounts {
        let parent_opt = self.nodes[node_id.index()].parent;
        let counts = {
            let n = &self.nodes[node_id.index()];
            SubtreeRemoveCounts {
                allocated_bytes: n.allocated_bytes,
                logical_bytes: n.logical_bytes,
                meta_bytes: 0,
                files: n.file_count,
                dirs: n.dir_count,
            }
        };

        let mut meta_bytes = self.zero_subtree_nodes(node_id, false);
        let node = &mut self.nodes[node_id.index()];
        if node.is_meta {
            meta_bytes = meta_bytes.saturating_add(node.own_allocated_bytes);
        }
        node.first_child = None;
        node.is_reparse_point = true;
        if reparse_tag.is_some() {
            node.reparse_tag = reparse_tag;
        }
        node.own_allocated_bytes = 0;
        node.allocated_bytes = 0;
        node.logical_bytes = 0;
        node.file_count = 0;
        node.dir_count = 0;

        let counts = SubtreeRemoveCounts {
            meta_bytes,
            ..counts
        };
        self.subtract_from_ancestors_and_stats(parent_opt, counts);
        counts
    }

    fn zero_subtree_nodes(&mut self, root_id: NodeId, include_root: bool) -> u64 {
        let mut stack = Vec::new();
        if include_root {
            stack.push(root_id);
        } else {
            let mut cur = self.nodes[root_id.index()].first_child;
            while let Some(cid) = cur {
                stack.push(cid);
                cur = self.nodes[cid.index()].next_sibling;
            }
        }

        let mut meta_bytes = 0u64;
        while let Some(id) = stack.pop() {
            let mut cur = self.nodes[id.index()].first_child;
            while let Some(cid) = cur {
                stack.push(cid);
                cur = self.nodes[cid.index()].next_sibling;
            }
            let n = &mut self.nodes[id.index()];
            if n.is_meta {
                meta_bytes = meta_bytes.saturating_add(n.own_allocated_bytes);
            }
            n.parent = None;
            n.first_child = None;
            n.next_sibling = None;
            n.own_allocated_bytes = 0;
            n.allocated_bytes = 0;
            n.logical_bytes = 0;
            n.file_count = 0;
            n.dir_count = 0;
        }
        meta_bytes
    }

    fn subtract_from_ancestors_and_stats(
        &mut self,
        start_parent: Option<NodeId>,
        counts: SubtreeRemoveCounts,
    ) {
        let mut cur = start_parent;
        while let Some(pid) = cur {
            let p = &mut self.nodes[pid.index()];
            p.allocated_bytes = p.allocated_bytes.saturating_sub(counts.allocated_bytes);
            p.logical_bytes = p.logical_bytes.saturating_sub(counts.logical_bytes);
            p.file_count = p.file_count.saturating_sub(counts.files);
            p.dir_count = p.dir_count.saturating_sub(counts.dirs);
            cur = p.parent;
        }
        self.stats.file_allocated = self
            .stats
            .file_allocated
            .saturating_sub(counts.allocated_bytes);
        self.stats.total_logical_bytes = self
            .stats
            .total_logical_bytes
            .saturating_sub(counts.logical_bytes);
        self.stats.meta_file_bytes = self.stats.meta_file_bytes.saturating_sub(counts.meta_bytes);
        self.stats.total_files = self.stats.total_files.saturating_sub(counts.files);
        self.stats.total_dirs = self.stats.total_dirs.saturating_sub(counts.dirs);
    }

    fn update_file_node_size(
        &mut self,
        node_id: NodeId,
        new_alloc: u64,
        new_logical: u64,
    ) -> Option<(u64, u64)> {
        let (old_alloc, old_logical, is_meta, parent_opt) = {
            let n = &self.nodes[node_id.index()];
            if n.is_dir || n.is_hardlink_duplicate || n.is_cloud_placeholder {
                return None;
            }
            (n.allocated_bytes, n.logical_bytes, n.is_meta, n.parent)
        };
        if new_alloc == old_alloc && new_logical == old_logical {
            return None;
        }

        let n = &mut self.nodes[node_id.index()];
        n.own_allocated_bytes = new_alloc;
        n.allocated_bytes = new_alloc;
        n.logical_bytes = new_logical;

        let apply_delta = |val: &mut u64, old: u64, new: u64| {
            if new >= old {
                *val = val.saturating_add(new - old);
            } else {
                *val = val.saturating_sub(old - new);
            }
        };

        let mut cur = parent_opt;
        while let Some(pid) = cur {
            let p = &mut self.nodes[pid.index()];
            apply_delta(&mut p.allocated_bytes, old_alloc, new_alloc);
            apply_delta(&mut p.logical_bytes, old_logical, new_logical);
            cur = p.parent;
        }
        apply_delta(&mut self.stats.file_allocated, old_alloc, new_alloc);
        apply_delta(
            &mut self.stats.total_logical_bytes,
            old_logical,
            new_logical,
        );
        if is_meta {
            apply_delta(&mut self.stats.meta_file_bytes, old_alloc, new_alloc);
        }

        Some((
            old_alloc.saturating_sub(new_alloc),
            old_logical.saturating_sub(new_logical),
        ))
    }

    fn sort_children_of(&mut self, parent_id: NodeId) {
        let Some(first) = self.nodes[parent_id.index()].first_child else {
            return;
        };
        if self.nodes[first.index()].next_sibling.is_none() {
            return;
        }

        let mut buf = Vec::new();
        let mut cur = Some(first);
        while let Some(cid) = cur {
            buf.push(cid);
            cur = self.nodes[cid.index()].next_sibling;
        }

        buf.sort_unstable_by(|&a, &b| {
            let na = &self.nodes[a.index()];
            let nb = &self.nodes[b.index()];
            nb.allocated_bytes
                .cmp(&na.allocated_bytes)
                .then_with(|| nb.logical_bytes.cmp(&na.logical_bytes))
                .then_with(|| cmp_name_case_insensitive(&na.name, &nb.name))
        });

        self.nodes[parent_id.index()].first_child = buf.first().copied();
        for pair in buf.windows(2) {
            self.nodes[pair[0].index()].next_sibling = Some(pair[1]);
        }
        if let Some(&last) = buf.last() {
            self.nodes[last.index()].next_sibling = None;
        }
    }

    fn resort_ancestor_chain(&mut self, start: NodeId) {
        let mut cur = Some(start);
        while let Some(id) = cur {
            self.sort_children_of(id);
            cur = self.nodes[id.index()].parent;
        }
    }

    /// Applies ordered incremental USN patch operations (`UsnTreePatchOp`) in-place, maintaining
    /// all FRN, ancestor aggregation, `TreeStats` conservation, and child-sort invariants.
    pub fn apply_usn_patch_ops(&mut self, ops: &[UsnTreePatchOp]) -> usize {
        if ops.is_empty() || self.nodes.is_empty() {
            return 0;
        }

        let mut frn_map: HashMap<u64, NodeId> = HashMap::with_capacity(self.nodes.len() / 2 + 16);
        frn_map.insert(FRN_ROOT_DIR, NodeId::ROOT);
        for (idx, node) in self.nodes.iter().enumerate() {
            if idx != NodeId::ROOT.index() && node.parent.is_none() {
                continue;
            }
            if node.is_hardlink_duplicate {
                continue;
            }
            if let Some(raw) = node.frn {
                frn_map
                    .entry(raw & FRN48_MASK)
                    .or_insert(NodeId(idx as u32));
            }
        }

        let mut applied = 0usize;
        let mut has_detached = false;

        for op in ops {
            match op {
                UsnTreePatchOp::UpsertNode {
                    frn48,
                    parent_frn48,
                    name,
                    is_dir,
                    is_meta,
                    is_reparse_point,
                    reparse_tag,
                    is_cloud_placeholder,
                    is_compressed_or_sparse,
                    is_hardlink_duplicate,
                    hard_link_count,
                    file_attributes,
                    modified_time_ms,
                    allocated_bytes,
                    logical_bytes,
                } => {
                    let frn = frn48 & FRN48_MASK;
                    let parent_frn = parent_frn48 & FRN48_MASK;
                    if frn == FRN_ROOT_DIR {
                        if let Some(root) = self.nodes.get_mut(NodeId::ROOT.index()) {
                            root.modified_time_ms = *modified_time_ms;
                            root.file_attributes = *file_attributes;
                        }
                        continue;
                    }

                    let resolved_parent = frn_map.get(&parent_frn).copied().unwrap_or(NodeId::ROOT);

                    // Hardlink duplicate entries must NEVER overwrite or zero the primary FRN
                    // node in `frn_map` (REV-R3-002). Match an existing duplicate sibling under
                    // `resolved_parent`, or fall through to insert a zero-byte duplicate node.
                    if *is_hardlink_duplicate {
                        if let Some(dup_id) = self.children(resolved_parent).find(|&cid| {
                            let n = &self.nodes[cid.index()];
                            n.is_hardlink_duplicate
                                && !n.is_dir
                                && n.frn.map(|f| f & FRN48_MASK) == Some(frn)
                                && n.name.eq_ignore_ascii_case(name)
                        }) {
                            let n = &mut self.nodes[dup_id.index()];
                            n.name = name.clone();
                            n.modified_time_ms = *modified_time_ms;
                            n.file_attributes = *file_attributes;
                            n.hard_link_count = (*hard_link_count).max(1);
                            n.reparse_tag = *reparse_tag;
                            applied += 1;
                            continue;
                        }
                    } else if let Some(&existing_id) = frn_map.get(&frn) {
                        let was_dir = self.nodes[existing_id.index()].is_dir;
                        if was_dir != *is_dir {
                            // FRN reused for a different kind: detach old subtree first and reinsert.
                            self.collect_subtree_frns_and_remove(existing_id, &mut frn_map);
                            self.detach_subtree(existing_id);
                            has_detached = true;
                        } else {
                            if self.nodes[existing_id.index()].parent != Some(resolved_parent)
                                && !self.nodes[resolved_parent.index()].is_name_surrogate_reparse()
                            {
                                let _ = self.move_node_to_parent(existing_id, resolved_parent);
                            }
                            self.nodes[existing_id.index()].name = name.clone();
                            self.nodes[existing_id.index()].modified_time_ms = *modified_time_ms;
                            self.nodes[existing_id.index()].file_attributes = *file_attributes;
                            self.nodes[existing_id.index()].hard_link_count =
                                (*hard_link_count).max(1);
                            self.nodes[existing_id.index()].reparse_tag = *reparse_tag;

                            if *is_dir {
                                let is_surrogate = *is_reparse_point
                                    && reparse_tag.is_some_and(is_name_surrogate_reparse_tag);
                                if is_surrogate
                                    && (!self.nodes[existing_id.index()].is_reparse_point
                                        || self.nodes[existing_id.index()].first_child.is_some()
                                        || self.nodes[existing_id.index()].allocated_bytes > 0)
                                {
                                    self.collect_children_frns_and_remove(
                                        existing_id,
                                        &mut frn_map,
                                    );
                                    let removed = self
                                        .clear_children_and_mark_reparse(existing_id, *reparse_tag);
                                    if removed.files > 0 || removed.dirs > 0 {
                                        has_detached = true;
                                    }
                                } else {
                                    self.nodes[existing_id.index()].is_reparse_point =
                                        *is_reparse_point;
                                }
                                self.nodes[existing_id.index()].is_meta = *is_meta;
                            } else {
                                let effective_alloc = if *is_cloud_placeholder {
                                    0
                                } else {
                                    *allocated_bytes
                                };
                                let effective_logical = *logical_bytes;
                                self.apply_file_upsert(
                                    existing_id,
                                    effective_alloc,
                                    effective_logical,
                                    *is_meta,
                                    *is_reparse_point,
                                    *is_cloud_placeholder,
                                    *is_compressed_or_sparse,
                                );
                            }
                            applied += 1;
                            continue;
                        }
                    }

                    if self.nodes[resolved_parent.index()].is_name_surrogate_reparse() {
                        continue;
                    }

                    let parent_is_meta = self.nodes[resolved_parent.index()].is_meta;
                    let eff_meta = *is_meta || parent_is_meta;
                    let effective_alloc =
                        if *is_dir || *is_cloud_placeholder || *is_hardlink_duplicate {
                            0
                        } else {
                            *allocated_bytes
                        };
                    let effective_logical = if *is_dir || *is_hardlink_duplicate {
                        0
                    } else {
                        *logical_bytes
                    };
                    let file_cnt = u64::from(!*is_dir && !*is_hardlink_duplicate);

                    let Ok(new_raw_id) = u32::try_from(self.nodes.len()) else {
                        break;
                    };
                    let new_id = NodeId(new_raw_id);
                    let old_first_child = self.nodes[resolved_parent.index()].first_child;

                    self.nodes.push(TreeNode {
                        parent: Some(resolved_parent),
                        first_child: None,
                        next_sibling: old_first_child,
                        frn: Some(frn),
                        name: name.clone(),
                        is_dir: *is_dir,
                        is_meta: eff_meta,
                        is_reparse_point: *is_reparse_point,
                        reparse_tag: *reparse_tag,
                        is_cloud_placeholder: *is_cloud_placeholder,
                        is_compressed_or_sparse: *is_compressed_or_sparse,
                        is_hardlink_duplicate: *is_hardlink_duplicate,
                        hard_link_count: (*hard_link_count).max(1),
                        file_attributes: *file_attributes,
                        modified_time_ms: *modified_time_ms,
                        own_allocated_bytes: effective_alloc,
                        allocated_bytes: effective_alloc,
                        logical_bytes: effective_logical,
                        file_count: file_cnt,
                        dir_count: 0,
                    });
                    self.nodes[resolved_parent.index()].first_child = Some(new_id);

                    let dir_inc = u64::from(*is_dir);
                    self.add_to_ancestors_and_stats(
                        Some(resolved_parent),
                        effective_alloc,
                        effective_logical,
                        if eff_meta { effective_alloc } else { 0 },
                        file_cnt,
                        dir_inc,
                    );
                    if !*is_hardlink_duplicate {
                        frn_map.insert(frn, new_id);
                    }
                    applied += 1;
                }
                UsnTreePatchOp::DeleteNode { frn48 } => {
                    let frn = frn48 & FRN48_MASK;
                    if frn == FRN_ROOT_DIR {
                        continue;
                    }
                    let Some(&node_id) = frn_map.get(&frn) else {
                        continue;
                    };
                    if node_id == NodeId::ROOT {
                        continue;
                    }
                    self.collect_subtree_frns_and_remove(node_id, &mut frn_map);
                    self.detach_subtree(node_id);
                    has_detached = true;
                    applied += 1;
                }
                UsnTreePatchOp::RenameOrMove {
                    frn48,
                    new_parent_frn48,
                    new_name,
                } => {
                    let frn = frn48 & FRN48_MASK;
                    if frn == FRN_ROOT_DIR {
                        continue;
                    }
                    let Some(&node_id) = frn_map.get(&frn) else {
                        continue;
                    };
                    if node_id == NodeId::ROOT || self.nodes[node_id.index()].parent.is_none() {
                        continue;
                    }
                    self.nodes[node_id.index()].name = new_name.clone();
                    let target_parent = frn_map
                        .get(&(new_parent_frn48 & FRN48_MASK))
                        .copied()
                        .unwrap_or(NodeId::ROOT);
                    if self.nodes[node_id.index()].parent != Some(target_parent)
                        && !self.nodes[target_parent.index()].is_name_surrogate_reparse()
                    {
                        let _ = self.move_node_to_parent(node_id, target_parent);
                    }
                    applied += 1;
                }
            }
        }

        if has_detached {
            self.compact_detached_nodes();
        }
        if applied > 0 {
            self.stats.total_nodes = self.nodes.len() as u64;
            self.sort_children_by_allocated_desc();
        }
        applied
    }

    fn compact_detached_nodes(&mut self) {
        if self.nodes.is_empty() {
            return;
        }
        let mut remap: Vec<Option<NodeId>> = vec![None; self.nodes.len()];
        let mut live_count = 0u32;
        for (idx, node) in self.nodes.iter().enumerate() {
            if idx == NodeId::ROOT.index() || node.parent.is_some() {
                remap[idx] = Some(NodeId(live_count));
                live_count += 1;
            }
        }
        if live_count as usize == self.nodes.len() {
            return;
        }
        let mut compacted = Vec::with_capacity(live_count as usize);
        for (idx, mut node) in std::mem::take(&mut self.nodes).into_iter().enumerate() {
            if remap[idx].is_none() {
                continue;
            }
            node.parent = node.parent.and_then(|p| remap[p.index()]);
            node.first_child = node.first_child.and_then(|c| remap[c.index()]);
            node.next_sibling = node.next_sibling.and_then(|s| remap[s.index()]);
            compacted.push(node);
        }
        self.nodes = compacted;
    }

    fn collect_subtree_frns_and_remove(&self, root_id: NodeId, frn_map: &mut HashMap<u64, NodeId>) {
        let mut stack = vec![root_id];
        while let Some(id) = stack.pop() {
            let node = &self.nodes[id.index()];
            if !node.is_hardlink_duplicate {
                if let Some(raw) = node.frn {
                    let key = raw & FRN48_MASK;
                    if frn_map.get(&key) == Some(&id) {
                        frn_map.remove(&key);
                    }
                }
            }
            let mut cur = node.first_child;
            while let Some(cid) = cur {
                stack.push(cid);
                cur = self.nodes[cid.index()].next_sibling;
            }
        }
    }

    fn collect_children_frns_and_remove(
        &self,
        parent_id: NodeId,
        frn_map: &mut HashMap<u64, NodeId>,
    ) {
        let mut cur = self.nodes[parent_id.index()].first_child;
        while let Some(cid) = cur {
            self.collect_subtree_frns_and_remove(cid, frn_map);
            cur = self.nodes[cid.index()].next_sibling;
        }
    }

    fn is_ancestor(&self, candidate_ancestor: NodeId, node: NodeId) -> bool {
        let mut cur = Some(node);
        let mut steps = 0usize;
        while let Some(id) = cur {
            if id == candidate_ancestor {
                return true;
            }
            steps += 1;
            if steps > self.nodes.len() {
                break;
            }
            cur = self.nodes[id.index()].parent;
        }
        false
    }

    fn move_node_to_parent(&mut self, node_id: NodeId, new_parent: NodeId) -> bool {
        if node_id == NodeId::ROOT || node_id == new_parent || self.is_ancestor(node_id, new_parent)
        {
            return false;
        }
        let Some(old_parent) = self.nodes[node_id.index()].parent else {
            return false;
        };
        if old_parent == new_parent {
            return false;
        }

        // Unlink from `old_parent`.
        if self.nodes[old_parent.index()].first_child == Some(node_id) {
            self.nodes[old_parent.index()].first_child = self.nodes[node_id.index()].next_sibling;
        } else {
            let mut cur = self.nodes[old_parent.index()].first_child;
            while let Some(cid) = cur {
                if self.nodes[cid.index()].next_sibling == Some(node_id) {
                    self.nodes[cid.index()].next_sibling = self.nodes[node_id.index()].next_sibling;
                    break;
                }
                cur = self.nodes[cid.index()].next_sibling;
            }
        }

        let (alloc, logical, files, dirs) = {
            let n = &self.nodes[node_id.index()];
            (
                n.allocated_bytes,
                n.logical_bytes,
                n.file_count,
                n.dir_count.saturating_add(u64::from(n.is_dir)),
            )
        };

        // Subtract from old ancestors (without modifying global `self.stats` totals).
        let mut cur = Some(old_parent);
        while let Some(pid) = cur {
            let p = &mut self.nodes[pid.index()];
            p.allocated_bytes = p.allocated_bytes.saturating_sub(alloc);
            p.logical_bytes = p.logical_bytes.saturating_sub(logical);
            p.file_count = p.file_count.saturating_sub(files);
            p.dir_count = p.dir_count.saturating_sub(dirs);
            cur = p.parent;
        }

        // Link under `new_parent` and add to new ancestors.
        let old_first = self.nodes[new_parent.index()].first_child;
        self.nodes[node_id.index()].parent = Some(new_parent);
        self.nodes[node_id.index()].next_sibling = old_first;
        self.nodes[new_parent.index()].first_child = Some(node_id);

        let mut cur = Some(new_parent);
        while let Some(pid) = cur {
            let p = &mut self.nodes[pid.index()];
            p.allocated_bytes = p.allocated_bytes.saturating_add(alloc);
            p.logical_bytes = p.logical_bytes.saturating_add(logical);
            p.file_count = p.file_count.saturating_add(files);
            p.dir_count = p.dir_count.saturating_add(dirs);
            cur = p.parent;
        }
        true
    }

    fn add_to_ancestors_and_stats(
        &mut self,
        start_parent: Option<NodeId>,
        alloc: u64,
        logical: u64,
        meta_alloc: u64,
        files: u64,
        dirs: u64,
    ) {
        let mut cur = start_parent;
        while let Some(pid) = cur {
            let p = &mut self.nodes[pid.index()];
            p.allocated_bytes = p.allocated_bytes.saturating_add(alloc);
            p.logical_bytes = p.logical_bytes.saturating_add(logical);
            p.file_count = p.file_count.saturating_add(files);
            p.dir_count = p.dir_count.saturating_add(dirs);
            cur = p.parent;
        }
        self.stats.file_allocated = self.stats.file_allocated.saturating_add(alloc);
        self.stats.total_logical_bytes = self.stats.total_logical_bytes.saturating_add(logical);
        self.stats.meta_file_bytes = self.stats.meta_file_bytes.saturating_add(meta_alloc);
        self.stats.total_files = self.stats.total_files.saturating_add(files);
        self.stats.total_dirs = self.stats.total_dirs.saturating_add(dirs);
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_file_upsert(
        &mut self,
        node_id: NodeId,
        new_alloc: u64,
        new_logical: u64,
        new_is_meta: bool,
        new_is_reparse: bool,
        new_is_cloud: bool,
        new_is_comp_sparse: bool,
    ) {
        let (old_alloc, old_logical, old_is_meta, parent_opt) = {
            let n = &self.nodes[node_id.index()];
            (n.allocated_bytes, n.logical_bytes, n.is_meta, n.parent)
        };

        let n = &mut self.nodes[node_id.index()];
        n.is_meta = new_is_meta;
        n.is_reparse_point = new_is_reparse;
        n.is_cloud_placeholder = new_is_cloud;
        n.is_compressed_or_sparse = new_is_comp_sparse;
        n.own_allocated_bytes = new_alloc;
        n.allocated_bytes = new_alloc;
        n.logical_bytes = new_logical;

        let apply_delta = |val: &mut u64, old: u64, new: u64| {
            if new >= old {
                *val = val.saturating_add(new - old);
            } else {
                *val = val.saturating_sub(old - new);
            }
        };

        let mut cur = parent_opt;
        while let Some(pid) = cur {
            let p = &mut self.nodes[pid.index()];
            apply_delta(&mut p.allocated_bytes, old_alloc, new_alloc);
            apply_delta(&mut p.logical_bytes, old_logical, new_logical);
            cur = p.parent;
        }
        apply_delta(&mut self.stats.file_allocated, old_alloc, new_alloc);
        apply_delta(
            &mut self.stats.total_logical_bytes,
            old_logical,
            new_logical,
        );

        let old_meta = if old_is_meta { old_alloc } else { 0 };
        let new_meta = if new_is_meta { new_alloc } else { 0 };
        apply_delta(&mut self.stats.meta_file_bytes, old_meta, new_meta);
    }
}

/// Iterator over direct child [`NodeId`]s of a directory in a [`DirectoryTree`].
pub struct ChildrenIter<'a> {
    nodes: &'a [TreeNode],
    next: Option<NodeId>,
}

impl Iterator for ChildrenIter<'_> {
    type Item = NodeId;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let current = self.next?;
        self.next = self.nodes.get(current.index()).and_then(|n| n.next_sibling);
        Some(current)
    }
}

/// Iterative pre-order iterator over `(NodeId, &TreeNode)` in a [`DirectoryTree`].
pub struct PreorderIter<'a> {
    nodes: &'a [TreeNode],
    stack: Vec<NodeId>,
}

impl<'a> Iterator for PreorderIter<'a> {
    type Item = (NodeId, &'a TreeNode);

    fn next(&mut self) -> Option<Self::Item> {
        let id = self.stack.pop()?;
        let node = &self.nodes[id.index()];

        // Push children in reverse order so the first child is popped next.
        if let Some(first) = node.first_child {
            let start_len = self.stack.len();
            let mut cur = Some(first);
            while let Some(cid) = cur {
                self.stack.push(cid);
                cur = self.nodes[cid.index()].next_sibling;
            }
            self.stack[start_len..].reverse();
        }

        Some((id, node))
    }
}

/// Internal flat-arena builder shared by both `$MFT` and fallback walker pipelines.
pub(crate) struct ArenaBuilder {
    volume: String,
    scan_mode: ScanMode,
    nodes: Vec<TreeNode>,
    last_child: Vec<Option<NodeId>>,
    pub(crate) stats: TreeStats,
}

impl ArenaBuilder {
    pub(crate) fn new(
        volume: String,
        scan_mode: ScanMode,
        root_frn: Option<u64>,
        capacity_hint: usize,
    ) -> Self {
        let cap = capacity_hint.max(1);
        let mut nodes = Vec::with_capacity(cap);
        let mut last_child = Vec::with_capacity(cap);

        nodes.push(TreeNode {
            parent: None,
            first_child: None,
            next_sibling: None,
            frn: root_frn,
            name: volume.clone(),
            is_dir: true,
            is_meta: false,
            is_reparse_point: false,
            reparse_tag: None,
            is_cloud_placeholder: false,
            is_compressed_or_sparse: false,
            is_hardlink_duplicate: false,
            hard_link_count: 1,
            file_attributes: FILE_ATTR_DIRECTORY,
            modified_time_ms: 0,
            own_allocated_bytes: 0,
            allocated_bytes: 0,
            logical_bytes: 0,
            file_count: 0,
            dir_count: 0,
        });
        last_child.push(None);

        Self {
            volume,
            scan_mode,
            nodes,
            last_child,
            stats: TreeStats::default(),
        }
    }

    pub(crate) fn root_mut(&mut self) -> &mut TreeNode {
        &mut self.nodes[NodeId::ROOT.index()]
    }

    /// Allocates a detached node without linking it into any parent's child list yet.
    pub(crate) fn push_detached(&mut self, node: TreeNode) -> Result<NodeId, MftError> {
        let id = u32::try_from(self.nodes.len()).map_err(|_| MftError::ArenaOverflow)?;
        self.nodes.push(node);
        self.last_child.push(None);
        Ok(NodeId(id))
    }

    /// Appends an already-allocated `child` to `parent`'s intrusive child list.
    pub(crate) fn link_child(&mut self, parent: NodeId, child: NodeId) {
        self.nodes[child.index()].parent = Some(parent);
        self.nodes[child.index()].next_sibling = None;

        if let Some(prev_last) = self.last_child[parent.index()] {
            self.nodes[prev_last.index()].next_sibling = Some(child);
        } else {
            self.nodes[parent.index()].first_child = Some(child);
        }
        self.last_child[parent.index()] = Some(child);
    }

    /// Allocates `node` and links it directly under `parent`.
    pub(crate) fn push_child(
        &mut self,
        parent: NodeId,
        mut node: TreeNode,
    ) -> Result<NodeId, MftError> {
        node.parent = Some(parent);
        node.first_child = None;
        node.next_sibling = None;
        let child = self.push_detached(node)?;
        self.link_child(parent, child);
        Ok(child)
    }

    /// Runs iterative BFS + reverse bottom-up aggregation and constructs the final [`DirectoryTree`].
    pub(crate) fn finalize(mut self) -> DirectoryTree {
        // Compute topological BFS order from ROOT so children are guaranteed to be rolled up
        // strictly before their parents without recursion.
        let mut order = Vec::with_capacity(self.nodes.len());
        order.push(NodeId::ROOT);
        let mut head = 0usize;
        while head < order.len() {
            let cur = order[head];
            head += 1;
            let mut child = self.nodes[cur.index()].first_child;
            while let Some(cid) = child {
                order.push(cid);
                child = self.nodes[cid.index()].next_sibling;
            }
        }

        // Roll up allocated_bytes, logical_bytes, file_count, and dir_count bottom-up.
        for &node_id in order.iter().skip(1).rev() {
            let Some(parent_id) = self.nodes[node_id.index()].parent else {
                continue;
            };
            let child_alloc = self.nodes[node_id.index()].allocated_bytes;
            let child_logical = self.nodes[node_id.index()].logical_bytes;
            let child_files = self.nodes[node_id.index()].file_count;
            let child_dirs = self.nodes[node_id.index()].dir_count;
            let child_is_dir = self.nodes[node_id.index()].is_dir;

            let parent = &mut self.nodes[parent_id.index()];
            parent.allocated_bytes = parent.allocated_bytes.saturating_add(child_alloc);
            parent.logical_bytes = parent.logical_bytes.saturating_add(child_logical);
            parent.file_count = parent.file_count.saturating_add(child_files);
            if child_is_dir {
                parent.dir_count = parent
                    .dir_count
                    .saturating_add(1)
                    .saturating_add(child_dirs);
            }
        }

        let root = &self.nodes[NodeId::ROOT.index()];
        self.stats.file_allocated = root.allocated_bytes;
        self.stats.total_logical_bytes = root.logical_bytes;
        self.stats.total_files = root.file_count;
        self.stats.total_dirs = root.dir_count;
        self.stats.total_nodes = self.nodes.len() as u64;

        DirectoryTree {
            volume: self.volume,
            scan_mode: self.scan_mode,
            nodes: self.nodes,
            stats: self.stats,
        }
    }
}

/// Builds a cycle-free, FRN-deduplicated flat arena [`DirectoryTree`] from merged NTFS `$MFT`
/// records produced by [`crate::parse_mft_from_volume`].
///
/// Key invariants enforced:
/// 1. **Flat Arena storage**: zero per-node child `Vec` allocations.
/// 2. **FRN hard-link deduplication**: files with multiple non-DOS `$FILE_NAME` links (e.g.
///    `WinSxS` + `System32`) appear in every parent directory, while only the primary link credits
///    physical `allocated_bytes` / `logical_bytes` / `file_count` so `root.allocated_bytes` equals
///    the exact FRN-unique volume total.
/// 3. **Cloud placeholder zeroing**: files carrying `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` or
///    `FILE_ATTRIBUTE_OFFLINE` record `0` physical `allocated_bytes` while preserving `logical_bytes`.
/// 4. **Reparse point & cycle safety**: tags name-surrogate reparse points (`IO_REPARSE_TAG_MOUNT_POINT`
///    / `IO_REPARSE_TAG_SYMLINK`) and breaks any corrupt/orphan MFT directory parent cycle without
///    dropping bytes.
pub fn build_tree_from_mft(volume: &str, records: &[MftRecord]) -> Result<DirectoryTree, MftError> {
    let root_label = normalize_root_label(volume);
    let mut builder = ArenaBuilder::new(
        root_label,
        ScanMode::MftRaw,
        Some(FRN_ROOT_DIR),
        records.len().saturating_add(1),
    );

    // Maps NTFS directory FRN -> NodeId in the flat arena.
    let mut dir_frn_to_node: HashMap<u64, NodeId> = HashMap::with_capacity(records.len() / 6 + 16);
    dir_frn_to_node.insert(FRN_ROOT_DIR, NodeId::ROOT);

    // Stores `(node_id, desired_parent_frn)` for every non-root directory so we can validate
    // acyclicity before linking parent -> child edges.
    let mut dir_parent_frns: Vec<(NodeId, u64)> = Vec::new();

    // Pass 1: Allocate all directory nodes (including root metadata update).
    for rec in records {
        if !rec.is_directory {
            continue;
        }

        let is_reparse_point =
            (rec.file_attributes & FILE_ATTR_REPARSE_POINT) != 0 || rec.reparse_tag.is_some();
        let is_name_surrogate = rec.reparse_tag.is_some_and(is_name_surrogate_reparse_tag);

        if rec.frn == FRN_ROOT_DIR {
            let root = builder.root_mut();
            root.is_meta = rec.is_meta;
            root.is_reparse_point = is_reparse_point;
            root.reparse_tag = rec.reparse_tag;
            root.is_compressed_or_sparse = rec.is_compressed_or_sparse;
            root.hard_link_count = rec.hard_link_count.max(1);
            root.file_attributes = rec.file_attributes;
            root.modified_time_ms = filetime_to_unix_ms(rec.modified_time);
            root.own_allocated_bytes = rec.allocated_size;
            root.allocated_bytes = rec.allocated_size;
            root.logical_bytes = rec.logical_size;
            if rec.is_meta {
                builder.stats.meta_file_bytes = builder
                    .stats
                    .meta_file_bytes
                    .saturating_add(rec.allocated_size);
            }
            continue;
        }

        let (name, parent_frn) = match rec.primary_name() {
            Some(fn_attr) => (fn_attr.name.clone(), fn_attr.parent_ref.frn()),
            None => (format!("<FRN-{}>", rec.frn), FRN_ROOT_DIR),
        };

        if is_reparse_point {
            builder.stats.reparse_point_nodes += 1;
            if is_name_surrogate {
                builder.stats.skipped_reparse_dirs += 1;
            }
        }
        if rec.is_meta {
            builder.stats.meta_file_bytes = builder
                .stats
                .meta_file_bytes
                .saturating_add(rec.allocated_size);
        }

        let node_id = builder.push_detached(TreeNode {
            parent: None,
            first_child: None,
            next_sibling: None,
            frn: Some(rec.frn),
            name,
            is_dir: true,
            is_meta: rec.is_meta,
            is_reparse_point,
            reparse_tag: rec.reparse_tag,
            is_cloud_placeholder: false,
            is_compressed_or_sparse: rec.is_compressed_or_sparse,
            is_hardlink_duplicate: false,
            hard_link_count: rec.hard_link_count.max(1),
            file_attributes: rec.file_attributes,
            modified_time_ms: filetime_to_unix_ms(rec.modified_time),
            own_allocated_bytes: rec.allocated_size,
            allocated_bytes: rec.allocated_size,
            logical_bytes: rec.logical_size,
            file_count: 0,
            dir_count: 0,
        })?;

        dir_frn_to_node.insert(rec.frn, node_id);
        dir_parent_frns.push((node_id, parent_frn));
    }

    // Pass 2: Resolve directory parent NodeIds, detect/break any cycles, and attach orphans to ROOT.
    let node_count = builder.nodes.len();
    let mut resolved_parent: Vec<Option<NodeId>> = vec![None; node_count];
    for &(dir_id, parent_frn) in &dir_parent_frns {
        if let Some(&parent_node) = dir_frn_to_node.get(&parent_frn) {
            // Never attach children inside a name-surrogate reparse point (Junction/Symlink).
            if builder.nodes[parent_node.index()].is_name_surrogate_reparse() {
                resolved_parent[dir_id.index()] = Some(NodeId::ROOT);
                builder.stats.orphan_nodes += 1;
            } else {
                resolved_parent[dir_id.index()] = Some(parent_node);
            }
        } else {
            resolved_parent[dir_id.index()] = Some(NodeId::ROOT);
            builder.stats.orphan_nodes += 1;
        }
    }

    // Iterative 3-color cycle detection over directory parent pointers (`0=unvisited, 1=visiting, 2=safe`).
    let mut state = vec![0u8; node_count];
    state[NodeId::ROOT.index()] = 2;
    let mut chain: Vec<NodeId> = Vec::new();

    for &(start_dir, _) in &dir_parent_frns {
        if state[start_dir.index()] == 2 {
            continue;
        }
        chain.clear();
        let mut cur = start_dir;
        loop {
            match state[cur.index()] {
                2 => break,
                1 => {
                    // Cycle detected: the previous node in `chain` closes the cycle back to `cur`.
                    if let Some(&edge_source) = chain.last() {
                        resolved_parent[edge_source.index()] = Some(NodeId::ROOT);
                    } else {
                        resolved_parent[cur.index()] = Some(NodeId::ROOT);
                    }
                    builder.stats.cycles_broken += 1;
                    break;
                }
                _ => {
                    state[cur.index()] = 1;
                    chain.push(cur);
                    match resolved_parent[cur.index()] {
                        Some(next_parent) => cur = next_parent,
                        None => {
                            resolved_parent[cur.index()] = Some(NodeId::ROOT);
                            break;
                        }
                    }
                }
            }
        }
        for &visited in &chain {
            state[visited.index()] = 2;
        }
    }

    // Link all validated directory edges.
    for &(dir_id, _) in &dir_parent_frns {
        let parent_id = resolved_parent[dir_id.index()].unwrap_or(NodeId::ROOT);
        builder.link_child(parent_id, dir_id);
    }

    // Propagate `is_meta` top-down across directory hierarchy (e.g. `$Extend\$RmMetadata\$TxfLog`).
    {
        let mut dir_bfs = Vec::with_capacity(dir_parent_frns.len() + 1);
        dir_bfs.push(NodeId::ROOT);
        let mut head = 0usize;
        while head < dir_bfs.len() {
            let cur = dir_bfs[head];
            head += 1;
            let parent_is_meta = builder.nodes[cur.index()].is_meta;
            let mut child = builder.nodes[cur.index()].first_child;
            while let Some(cid) = child {
                if parent_is_meta && !builder.nodes[cid.index()].is_meta {
                    builder.nodes[cid.index()].is_meta = true;
                    builder.stats.meta_file_bytes = builder
                        .stats
                        .meta_file_bytes
                        .saturating_add(builder.nodes[cid.index()].own_allocated_bytes);
                }
                dir_bfs.push(cid);
                child = builder.nodes[cid.index()].next_sibling;
            }
        }
    }

    // Pass 3: Attach all file records with FRN hard-link deduplication & cloud placeholder handling.
    let mut seen_frns: HashSet<u64> = HashSet::with_capacity(records.len());
    let mut per_record_links: Vec<(u64, String)> = Vec::new();

    for rec in records {
        if rec.is_directory {
            continue;
        }

        // Collect unique non-DOS `$FILE_NAME` links (fallback to `primary_name` if DOS-only).
        per_record_links.clear();
        for link in rec.non_dos_names() {
            let p_frn = link.parent_ref.frn();
            if !per_record_links
                .iter()
                .any(|(pf, nm)| *pf == p_frn && nm.eq_ignore_ascii_case(&link.name))
            {
                per_record_links.push((p_frn, link.name.clone()));
            }
        }
        if per_record_links.is_empty() {
            if let Some(primary) = rec.primary_name() {
                per_record_links.push((primary.parent_ref.frn(), primary.name.clone()));
            } else if rec.allocated_size > 0 || rec.is_meta {
                per_record_links.push((FRN_ROOT_DIR, format!("<FRN-{}>", rec.frn)));
            } else {
                continue;
            }
        }

        // Order links deterministically so a reachable non-surrogate parent link is preferred as primary.
        if per_record_links.len() > 1 {
            if let Some(pos) = per_record_links.iter().position(|(p_frn, _)| {
                dir_frn_to_node
                    .get(p_frn)
                    .is_some_and(|pid| !builder.nodes[pid.index()].is_name_surrogate_reparse())
            }) {
                if pos != 0 {
                    per_record_links.swap(0, pos);
                }
            }
        }

        let is_reparse_point =
            (rec.file_attributes & FILE_ATTR_REPARSE_POINT) != 0 || rec.reparse_tag.is_some();
        let is_cloud_placeholder = is_cloud_placeholder_attributes(rec.file_attributes);
        let effective_allocated = if is_cloud_placeholder {
            0
        } else {
            rec.allocated_size
        };
        let effective_logical = rec.logical_size;
        let modified_time_ms = filetime_to_unix_ms(rec.modified_time);
        let hard_link_count = rec
            .hard_link_count
            .max(u16::try_from(per_record_links.len()).unwrap_or(u16::MAX))
            .max(1);

        let frn_already_credited = !seen_frns.insert(rec.frn);

        for (idx, (parent_frn, name)) in per_record_links.iter().enumerate() {
            let is_duplicate = frn_already_credited || idx > 0;
            let parent_id = match dir_frn_to_node.get(parent_frn).copied() {
                Some(pid) if !builder.nodes[pid.index()].is_name_surrogate_reparse() => pid,
                _ => {
                    builder.stats.orphan_nodes += 1;
                    NodeId::ROOT
                }
            };
            let is_meta = rec.is_meta || builder.nodes[parent_id.index()].is_meta;

            let (own_alloc, alloc, logical, files) = if is_duplicate {
                builder.stats.hardlink_duplicate_entries += 1;
                builder.stats.hardlink_deduped_bytes = builder
                    .stats
                    .hardlink_deduped_bytes
                    .saturating_add(effective_allocated);
                (0, 0, 0, 0)
            } else {
                if is_meta {
                    builder.stats.meta_file_bytes = builder
                        .stats
                        .meta_file_bytes
                        .saturating_add(effective_allocated);
                }
                if is_cloud_placeholder {
                    builder.stats.cloud_placeholder_files += 1;
                    builder.stats.cloud_placeholder_logical_bytes = builder
                        .stats
                        .cloud_placeholder_logical_bytes
                        .saturating_add(effective_logical);
                }
                (
                    effective_allocated,
                    effective_allocated,
                    effective_logical,
                    1,
                )
            };

            if is_reparse_point {
                builder.stats.reparse_point_nodes += 1;
            }

            builder.push_child(
                parent_id,
                TreeNode {
                    parent: Some(parent_id),
                    first_child: None,
                    next_sibling: None,
                    frn: Some(rec.frn),
                    name: name.clone(),
                    is_dir: false,
                    is_meta,
                    is_reparse_point,
                    reparse_tag: rec.reparse_tag,
                    is_cloud_placeholder,
                    is_compressed_or_sparse: rec.is_compressed_or_sparse,
                    is_hardlink_duplicate: is_duplicate,
                    hard_link_count,
                    file_attributes: rec.file_attributes,
                    modified_time_ms,
                    own_allocated_bytes: own_alloc,
                    allocated_bytes: alloc,
                    logical_bytes: logical,
                    file_count: files,
                    dir_count: 0,
                },
            )?;
        }
    }

    Ok(builder.finalize())
}

/// Normalizes a root display label: strips trailing slashes unless the string is only slashes.
pub(crate) fn normalize_root_label(label: &str) -> String {
    let trimmed = label.trim().replace('/', "\\");
    let stripped = trimmed.trim_end_matches('\\');
    if stripped.is_empty() {
        trimmed
    } else {
        stripped.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attributes::{
        FileNameAttr, FileNameNamespace, FileReference, FILE_ATTR_OFFLINE, FILE_ATTR_PINNED,
        FILE_ATTR_RECALL_ON_DATA_ACCESS, IO_REPARSE_TAG_CLOUD, IO_REPARSE_TAG_MOUNT_POINT,
        IO_REPARSE_TAG_WOF,
    };
    use crate::record::{FRN_EXTEND, FRN_MFT};

    fn make_name(parent_frn: u64, name: &str, ns: FileNameNamespace) -> FileNameAttr {
        FileNameAttr {
            parent_ref: FileReference::from_parts(parent_frn, 1),
            created_time: 0,
            modified_time: 0,
            mft_modified_time: 0,
            accessed_time: 0,
            allocated_size: 0,
            real_size: 0,
            flags: 0,
            reparse_value: 0,
            namespace: ns,
            name: name.to_string(),
        }
    }

    fn make_dir(frn: u64, parent_frn: u64, name: &str) -> MftRecord {
        MftRecord {
            frn,
            sequence_number: 1,
            is_directory: true,
            is_meta: frn < 16 && frn != FRN_ROOT_DIR,
            file_attributes: FILE_ATTR_DIRECTORY,
            created_time: 0,
            modified_time: FILETIME_UNIX_EPOCH_TICKS + 1_700_000_000_000 * 10_000,
            hard_link_count: 1,
            reparse_tag: None,
            names: vec![make_name(parent_frn, name, FileNameNamespace::Win32)],
            streams: vec![],
            allocated_size: 0,
            logical_size: 0,
            is_compressed_or_sparse: false,
            merged_extension_count: 0,
        }
    }

    fn make_file(
        frn: u64,
        names: Vec<FileNameAttr>,
        allocated_size: u64,
        logical_size: u64,
        file_attributes: u32,
        reparse_tag: Option<u32>,
    ) -> MftRecord {
        MftRecord {
            frn,
            sequence_number: 1,
            is_directory: false,
            is_meta: (frn < 16 && frn != FRN_ROOT_DIR)
                || names.iter().any(|n| n.parent_ref.frn() == FRN_EXTEND),
            file_attributes,
            created_time: 0,
            modified_time: FILETIME_UNIX_EPOCH_TICKS + 1_700_000_000_000 * 10_000,
            hard_link_count: names.len().max(1) as u16,
            reparse_tag,
            names,
            streams: vec![],
            allocated_size,
            logical_size,
            is_compressed_or_sparse: allocated_size < logical_size,
            merged_extension_count: 0,
        }
    }

    #[test]
    fn builds_arena_tree_with_frn_hardlink_dedup_cloud_placeholders_and_meta() {
        let records = vec![
            // FRN 0: $MFT meta file under root (16 MiB)
            make_file(
                FRN_MFT,
                vec![make_name(
                    FRN_ROOT_DIR,
                    "$MFT",
                    FileNameNamespace::Win32AndDos,
                )],
                16 * 1024 * 1024,
                16 * 1024 * 1024,
                0,
                None,
            ),
            // FRN 5: Root "."
            make_dir(FRN_ROOT_DIR, FRN_ROOT_DIR, "."),
            // FRN 11: $Extend meta directory + $UsnJrnl child (4 MiB)
            make_dir(FRN_EXTEND, FRN_ROOT_DIR, "$Extend"),
            make_file(
                30,
                vec![make_name(FRN_EXTEND, "$UsnJrnl", FileNameNamespace::Win32)],
                4 * 1024 * 1024,
                4 * 1024 * 1024,
                0,
                None,
            ),
            // Directories: Windows, System32, WinSxS, OneDrive, Junction
            make_dir(100, FRN_ROOT_DIR, "Windows"),
            make_dir(101, 100, "System32"),
            make_dir(102, 100, "WinSxS"),
            {
                let mut d = make_dir(103, FRN_ROOT_DIR, "OneDrive");
                d.file_attributes |= FILE_ATTR_REPARSE_POINT;
                d.reparse_tag = Some(IO_REPARSE_TAG_CLOUD);
                d
            },
            {
                let mut j = make_dir(104, FRN_ROOT_DIR, "Documents and Settings");
                j.file_attributes |= FILE_ATTR_REPARSE_POINT;
                j.reparse_tag = Some(IO_REPARSE_TAG_MOUNT_POINT);
                j
            },
            // Hard-linked DLL (10 MiB): Win32 in System32 + DOS 8.3 alias + Win32 in WinSxS
            make_file(
                200,
                vec![
                    make_name(101, "kernelbase.dll", FileNameNamespace::Win32),
                    make_name(101, "KERNEL~1.DLL", FileNameNamespace::Dos),
                    make_name(102, "kernelbase.dll", FileNameNamespace::Win32),
                ],
                10 * 1024 * 1024,
                10 * 1024 * 1024,
                0,
                None,
            ),
            // OneDrive cloud-only placeholder (logical 500 MiB, physical MUST be 0)
            make_file(
                201,
                vec![make_name(103, "cloud_movie.mp4", FileNameNamespace::Win32)],
                500 * 1024 * 1024,
                500 * 1024 * 1024,
                FILE_ATTR_REPARSE_POINT | FILE_ATTR_RECALL_ON_DATA_ACCESS | FILE_ATTR_OFFLINE,
                Some(IO_REPARSE_TAG_CLOUD),
            ),
            // OneDrive locally hydrated pinned file (logical 2 MiB, physical 2 MiB)
            make_file(
                202,
                vec![make_name(103, "local_notes.pdf", FileNameNamespace::Win32)],
                2 * 1024 * 1024,
                2 * 1024 * 1024,
                FILE_ATTR_REPARSE_POINT | FILE_ATTR_PINNED,
                Some(IO_REPARSE_TAG_CLOUD),
            ),
            // WOF-compressed system file (32 KiB physical, 100 KiB logical)
            make_file(
                203,
                vec![make_name(101, "notepad.exe", FileNameNamespace::Win32)],
                32 * 1024,
                100 * 1024,
                FILE_ATTR_REPARSE_POINT,
                Some(IO_REPARSE_TAG_WOF),
            ),
        ];

        let mut tree = build_tree_from_mft("C:", &records).unwrap();
        tree.sort_children_by_allocated_desc();

        // Total FRN-unique allocated:
        // $MFT (16 MiB) + $UsnJrnl (4 MiB) + kernelbase.dll ONCE (10 MiB)
        // + cloud_movie.mp4 (0) + local_notes.pdf (2 MiB) + notepad.exe (32 KiB)
        let expected_alloc = (16 + 4 + 10 + 2) * 1024 * 1024 + 32 * 1024;
        assert_eq!(tree.stats().file_allocated, expected_alloc);
        assert_eq!(tree.root().allocated_bytes, expected_alloc);
        assert_eq!(tree.stats().meta_file_bytes, (16 + 4) * 1024 * 1024);

        // Hard-link dedup assertions: DOS alias ignored, 1 secondary WinSxS link deduplicated
        assert_eq!(tree.stats().hardlink_duplicate_entries, 1);
        assert_eq!(tree.stats().hardlink_deduped_bytes, 10 * 1024 * 1024);
        assert_eq!(tree.stats().total_files, 6);
        assert_eq!(tree.stats().total_dirs, 6); // $Extend, Windows, System32, WinSxS, OneDrive, Junction

        // Cloud placeholder assertions
        assert_eq!(tree.stats().cloud_placeholder_files, 1);
        assert_eq!(
            tree.stats().cloud_placeholder_logical_bytes,
            500 * 1024 * 1024
        );
        let cloud_id = tree.find_by_path(r"C:\OneDrive\cloud_movie.mp4").unwrap();
        let cloud_node = tree.get(cloud_id).unwrap();
        assert!(cloud_node.is_cloud_placeholder);
        assert_eq!(cloud_node.allocated_bytes, 0);
        assert_eq!(cloud_node.logical_bytes, 500 * 1024 * 1024);

        // Hydrated OneDrive file keeps real physical bytes
        let local_id = tree.find_by_path(r"C:\OneDrive\local_notes.pdf").unwrap();
        assert!(!tree.get(local_id).unwrap().is_cloud_placeholder);
        assert_eq!(tree.get(local_id).unwrap().allocated_bytes, 2 * 1024 * 1024);
        let onedrive_id = tree.find_by_path(r"C:\OneDrive").unwrap();
        assert_eq!(
            tree.get(onedrive_id).unwrap().allocated_bytes,
            2 * 1024 * 1024
        );

        // Hardlink primary vs duplicate nodes
        let sys32_dll = tree
            .find_by_path(r"C:\Windows\System32\kernelbase.dll")
            .unwrap();
        let winsxs_dll = tree
            .find_by_path(r"C:\Windows\WinSxS\kernelbase.dll")
            .unwrap();
        assert!(!tree.get(sys32_dll).unwrap().is_hardlink_duplicate);
        assert_eq!(
            tree.get(sys32_dll).unwrap().allocated_bytes,
            10 * 1024 * 1024
        );
        assert!(tree.get(winsxs_dll).unwrap().is_hardlink_duplicate);
        assert_eq!(tree.get(winsxs_dll).unwrap().allocated_bytes, 0);

        // Junction tagged & counted in skipped_reparse_dirs
        let junc_id = tree.find_by_path(r"C:\Documents and Settings").unwrap();
        assert!(tree.get(junc_id).unwrap().is_reparse_point);
        assert!(tree.get(junc_id).unwrap().is_name_surrogate_reparse());
        assert_eq!(tree.stats().skipped_reparse_dirs, 1);

        // Canonical full_path and path_hash parity with core-protocol
        assert_eq!(tree.full_path(NodeId::ROOT), "C:");
        assert_eq!(
            tree.full_path(sys32_dll),
            r"C:\Windows\System32\kernelbase.dll"
        );
        assert_eq!(
            tree.path_hash(sys32_dll),
            compute_path_hash("c:/windows/system32/kernelbase.dll")
        );

        // Sorted children of root: $MFT (16 MiB) > Windows (10 MiB + 32 KiB) > $Extend (4 MiB) > OneDrive (2 MiB) > Junction (0)
        let root_children: Vec<&str> = tree
            .children(NodeId::ROOT)
            .map(|id| tree.get(id).unwrap().name.as_str())
            .collect();
        assert_eq!(
            root_children,
            vec![
                "$MFT",
                "Windows",
                "$Extend",
                "OneDrive",
                "Documents and Settings"
            ]
        );
    }

    #[test]
    fn breaks_directory_parent_cycles_and_rescues_orphans_without_losing_bytes() {
        let records = vec![
            // Cycle: dir 50 -> dir 51 -> dir 50
            make_dir(50, 51, "CycleA"),
            make_dir(51, 50, "CycleB"),
            // Self-loop: dir 52 -> dir 52
            make_dir(52, 52, "SelfLoop"),
            // Orphan file whose parent 9999 does not exist
            make_file(
                60,
                vec![make_name(9999, "orphan.bin", FileNameNamespace::Win32)],
                4096,
                4096,
                0,
                None,
            ),
            // File inside CycleA
            make_file(
                61,
                vec![make_name(50, "inside_cycle.bin", FileNameNamespace::Win32)],
                8192,
                8192,
                0,
                None,
            ),
        ];

        let tree = build_tree_from_mft("D:", &records).unwrap();
        assert_eq!(tree.stats().cycles_broken, 2);
        assert_eq!(tree.stats().orphan_nodes, 1);
        assert_eq!(tree.stats().file_allocated, 4096 + 8192);
        assert_eq!(tree.root().allocated_bytes, 4096 + 8192);
        assert_eq!(tree.stats().total_files, 2);
        assert_eq!(tree.stats().total_dirs, 3);

        // Preorder iteration terminates cleanly and visits every single arena node exactly once.
        let visited_count = tree.iter_preorder().count();
        assert_eq!(visited_count, tree.len());
    }

    #[test]
    fn reconcile_path_from_disk_prunes_deleted_and_shrunk_entries_preserving_invariants() {
        let unique = format!(
            "diskpulse_tree_reconcile_{}_{}",
            std::process::id(),
            system_time_to_unix_ms(SystemTime::now())
        );
        let root_dir = std::env::temp_dir().join(unique);
        let full_clean_dir = root_dir.join("FullClean");
        let shell_dir = root_dir.join("ShellTemp");
        let keep_dir = root_dir.join("KeepDir");

        fs::create_dir_all(&full_clean_dir).unwrap();
        fs::create_dir_all(&shell_dir).unwrap();
        fs::create_dir_all(&keep_dir).unwrap();

        fs::write(full_clean_dir.join("a.bin"), vec![1u8; 64 * 1024]).unwrap();
        fs::write(shell_dir.join("gone.tmp"), vec![2u8; 32 * 1024]).unwrap();
        let shrunk_file = shell_dir.join("shrink.dat");
        fs::write(&shrunk_file, vec![3u8; 48 * 1024]).unwrap();
        fs::write(keep_dir.join("stay.bin"), vec![4u8; 16 * 1024]).unwrap();

        let mut tree = crate::walk_directory_tree(
            &root_dir,
            &root_dir.to_string_lossy(),
            &crate::WalkOptions::default(),
        )
        .expect("walk temp tree");
        let initial_alloc = tree.stats().file_allocated;
        assert_eq!(tree.root().allocated_bytes, initial_alloc);
        assert_eq!(tree.stats().total_files, 4);
        assert_eq!(tree.stats().total_dirs, 3);

        // 1. Delete `FullClean` completely and reconcile.
        fs::remove_dir_all(&full_clean_dir).unwrap();
        let d1 = tree.reconcile_path_from_disk(&full_clean_dir.to_string_lossy(), 1024);
        assert!(d1.touched);
        assert!(d1.removed_allocated_bytes > 0);
        assert_eq!(d1.removed_files, 1);
        assert_eq!(d1.removed_dirs, 1);
        assert!(tree
            .find_by_path(&full_clean_dir.to_string_lossy())
            .is_none());
        assert_eq!(tree.root().allocated_bytes, tree.stats().file_allocated);
        assert_eq!(tree.stats().total_files, 3);
        assert_eq!(tree.stats().total_dirs, 2);

        // 2. Delete one file inside `ShellTemp` and shrink the other (children_only / compact).
        fs::remove_file(shell_dir.join("gone.tmp")).unwrap();
        fs::write(&shrunk_file, vec![9u8; 4 * 1024]).unwrap();
        let d2 = tree.reconcile_path_from_disk(&shell_dir.to_string_lossy(), 1024);
        assert!(d2.touched);
        assert_eq!(d2.removed_files, 1);
        assert_eq!(d2.removed_dirs, 0);
        assert!(tree.find_by_path(&shell_dir.to_string_lossy()).is_some());
        assert!(tree
            .find_by_path(&shell_dir.join("gone.tmp").to_string_lossy())
            .is_none());
        assert_eq!(tree.root().allocated_bytes, tree.stats().file_allocated);
        assert_eq!(tree.stats().total_files, 2);
        assert_eq!(tree.stats().total_dirs, 2);

        // Verify KeepDir is now sorted ahead of shrunken ShellTemp under root.
        let top_names: Vec<&str> = tree
            .children(NodeId::ROOT)
            .map(|id| tree.get(id).unwrap().name.as_str())
            .collect();
        assert_eq!(top_names, vec!["KeepDir", "ShellTemp"]);

        // Detached nodes in arena must be zeroed with parent == None so direct `.nodes()` scans skip them.
        let live_file_sum: u64 = tree
            .nodes()
            .iter()
            .filter(|n| n.parent.is_some() && !n.is_dir)
            .map(|n| n.allocated_bytes)
            .sum();
        assert_eq!(live_file_sum, tree.stats().file_allocated);

        let _ = fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn apply_usn_patch_ops_handles_upsert_move_delete_and_preserves_conservation() {
        let records = vec![
            make_dir(FRN_ROOT_DIR, FRN_ROOT_DIR, "."),
            make_dir(10, FRN_ROOT_DIR, "DirA"),
            make_dir(11, FRN_ROOT_DIR, "DirB"),
            make_file(
                20,
                vec![make_name(10, "grow.bin", FileNameNamespace::Win32)],
                4096,
                4000,
                0,
                None,
            ),
        ];
        let mut tree = build_tree_from_mft("C:", &records).unwrap();
        assert_eq!(tree.stats().file_allocated, 4096);
        assert_eq!(tree.stats().total_files, 1);
        assert_eq!(tree.stats().total_dirs, 2);

        let applied = tree.apply_usn_patch_ops(&[
            // Create new directory under DirA and a large file inside it
            UsnTreePatchOp::UpsertNode {
                frn48: 12,
                parent_frn48: 10,
                name: "Sub".to_string(),
                is_dir: true,
                is_meta: false,
                is_reparse_point: false,
                reparse_tag: None,
                is_cloud_placeholder: false,
                is_compressed_or_sparse: false,
                is_hardlink_duplicate: false,
                hard_link_count: 1,
                file_attributes: FILE_ATTR_DIRECTORY,
                modified_time_ms: 1000,
                allocated_bytes: 0,
                logical_bytes: 0,
            },
            UsnTreePatchOp::UpsertNode {
                frn48: 21,
                parent_frn48: 12,
                name: "new.vhdx".to_string(),
                is_dir: false,
                is_meta: false,
                is_reparse_point: false,
                reparse_tag: None,
                is_cloud_placeholder: false,
                is_compressed_or_sparse: true,
                is_hardlink_duplicate: false,
                hard_link_count: 1,
                file_attributes: 0x220,
                modified_time_ms: 2000,
                allocated_bytes: 65536,
                logical_bytes: 131072,
            },
            // Expand existing grow.bin
            UsnTreePatchOp::UpsertNode {
                frn48: 20,
                parent_frn48: 10,
                name: "grow.bin".to_string(),
                is_dir: false,
                is_meta: false,
                is_reparse_point: false,
                reparse_tag: None,
                is_cloud_placeholder: false,
                is_compressed_or_sparse: false,
                is_hardlink_duplicate: false,
                hard_link_count: 1,
                file_attributes: 0x20,
                modified_time_ms: 3000,
                allocated_bytes: 16384,
                logical_bytes: 16000,
            },
            // Move Sub (12) under DirB (11)
            UsnTreePatchOp::RenameOrMove {
                frn48: 12,
                new_parent_frn48: 11,
                new_name: "SubMoved".to_string(),
            },
        ]);
        assert_eq!(applied, 4);
        assert_eq!(tree.stats().total_files, 2);
        assert_eq!(tree.stats().total_dirs, 3);
        assert_eq!(tree.stats().file_allocated, 16384 + 65536);
        assert_eq!(tree.root().allocated_bytes, tree.stats().file_allocated);
        let dir_a = tree.get(tree.find_by_path(r"C:\DirA").unwrap()).unwrap();
        assert_eq!(dir_a.allocated_bytes, 16384);
        assert_eq!(dir_a.dir_count, 0);
        let dir_b = tree.get(tree.find_by_path(r"C:\DirB").unwrap()).unwrap();
        assert_eq!(dir_b.allocated_bytes, 65536);
        assert_eq!(dir_b.dir_count, 1);
        assert!(tree.find_by_path(r"C:\DirB\SubMoved\new.vhdx").is_some());

        // Delete grow.bin (20)
        tree.apply_usn_patch_ops(&[UsnTreePatchOp::DeleteNode { frn48: 20 }]);
        assert_eq!(tree.stats().total_files, 1);
        assert_eq!(tree.stats().file_allocated, 65536);
        assert_eq!(tree.root().allocated_bytes, 65536);

        // BinaryTreeV1 roundtrip validates all tree structural invariants.
        let wire = crate::encode_tree_binary(&tree).unwrap();
        let decoded = crate::decode_tree_binary(&wire).unwrap();
        assert_eq!(decoded.stats().file_allocated, 65536);
    }

    #[test]
    fn rev_r3_002_usn_patch_hardlink_duplicate_does_not_zero_or_evict_primary() {
        let records = vec![
            make_dir(FRN_ROOT_DIR, FRN_ROOT_DIR, "."),
            make_dir(10, FRN_ROOT_DIR, "PrimaryDir"),
            make_dir(11, FRN_ROOT_DIR, "DupDir"),
            make_file(
                20,
                vec![make_name(10, "primary.bin", FileNameNamespace::Win32)],
                65536,
                65536,
                0,
                None,
            ),
        ];
        let mut tree = build_tree_from_mft("C:", &records).unwrap();

        // 1. Upserting a hardlink duplicate with the same FRN 20 under DupDir must NOT zero primary.bin.
        let applied = tree.apply_usn_patch_ops(&[
            UsnTreePatchOp::UpsertNode {
                frn48: 20,
                parent_frn48: 11,
                name: "dup.bin".to_string(),
                is_dir: false,
                is_meta: false,
                is_reparse_point: false,
                reparse_tag: None,
                is_cloud_placeholder: false,
                is_compressed_or_sparse: false,
                is_hardlink_duplicate: true,
                hard_link_count: 2,
                file_attributes: 0x20,
                modified_time_ms: 1000,
                allocated_bytes: 65536,
                logical_bytes: 65536,
            },
            // 2. Deleting DupDir (which holds the duplicate) must NOT evict primary FRN 20 from frn_map,
            //    so a subsequent UpsertNode for primary FRN 20 updates primary.bin in place.
            UsnTreePatchOp::DeleteNode { frn48: 11 },
            UsnTreePatchOp::UpsertNode {
                frn48: 20,
                parent_frn48: 10,
                name: "primary.bin".to_string(),
                is_dir: false,
                is_meta: false,
                is_reparse_point: false,
                reparse_tag: None,
                is_cloud_placeholder: false,
                is_compressed_or_sparse: false,
                is_hardlink_duplicate: false,
                hard_link_count: 1,
                file_attributes: 0x20,
                modified_time_ms: 2000,
                allocated_bytes: 131072,
                logical_bytes: 131072,
            },
        ]);
        assert_eq!(applied, 3);
        assert_eq!(tree.stats().total_files, 1);
        assert_eq!(tree.stats().file_allocated, 131072);
        let primary = tree
            .get(tree.find_by_path(r"C:\PrimaryDir\primary.bin").unwrap())
            .unwrap();
        assert_eq!(primary.allocated_bytes, 131072);
        assert!(tree.find_by_path(r"C:\DupDir").is_none());
    }

    #[test]
    fn rev_r3_007_find_by_path_empty_tree_safe_and_reconcile_resorts_intermediate_dir() {
        let empty = DirectoryTree {
            volume: "C:".to_string(),
            scan_mode: ScanMode::MftRaw,
            nodes: Vec::new(),
            stats: TreeStats::default(),
        };
        assert!(empty.find_by_path(r"C:\Any").is_none());

        let root_dir = std::env::temp_dir().join(format!(
            "diskpulse_rev_r3_007_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let a = root_dir.join("A");
        let b = a.join("B");
        let c_big = b.join("CBig");
        let c_small = b.join("CSmall");
        fs::create_dir_all(&c_big).unwrap();
        fs::create_dir_all(&c_small).unwrap();
        fs::write(c_big.join("big.bin"), vec![1u8; 65536]).unwrap();
        fs::write(c_small.join("small.bin"), vec![2u8; 16384]).unwrap();

        let mut tree = crate::walk_directory_tree(
            &root_dir,
            &root_dir.to_string_lossy(),
            &crate::WalkOptions::default(),
        )
        .expect("walk temp tree");
        // Remove big.bin inside grandchild CBig and reconcile from A; intermediate B must re-sort CSmall > CBig.
        fs::remove_file(c_big.join("big.bin")).unwrap();
        let delta = tree.reconcile_path_from_disk(&a.to_string_lossy(), 1000);
        assert!(delta.touched);
        let b_id = tree.find_by_path(&b.to_string_lossy()).unwrap();
        let ordered: Vec<&str> = tree
            .children(b_id)
            .map(|cid| tree.get(cid).unwrap().name.as_str())
            .collect();
        assert_eq!(ordered, vec!["CSmall", "CBig"]);
        let _ = fs::remove_dir_all(&root_dir);
    }
}
