//! Compact `< 30MB` resident directory topology and cold disk FRN index for `DiskPulseService`
//! (Spec 07 §3.2–3.3).
//!
//! `core_mft::DirectoryTree` allocates per-node `String` names (`~160–190 B/node`), reaching
//! `180–250 MB` RAM for 1M+ files. The resident Windows Service never holds a full `DirectoryTree`
//! at steady state; instead it retains only:
//! - [`CompactDirTopology`] (directory-only FRN tree, `48 B/dir` + `16 B/dir` sorted FRN lookup)
//! - [`HotFrnSizeCache`] (bounded `32_768`-entry LRU/ring cache of recently active file FRNs)
//! - [`LargeFilesMap`] (files `>= 10 MiB`)
//!
//! All per-file FRN records (`28 B/file`) and the full `BinaryTreeV1` baseline (`<VOL>_tree.dpt1`)
//! are spilled to `%ProgramData%\DiskPulse\cache\`.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use core_mft::{encode_tree_binary, DirectoryTree, NodeId, UsnTreePatchOp, FRN_ROOT_DIR};
use core_protocol::{
    normalize_volume, IpcError, IpcErrorCode, VolumeSummary, DEFAULT_PRUNE_MIN_FILE_BYTES,
};
use serde::{Deserialize, Serialize};

/// Mask extracting the 48-bit NTFS File Record Number (ignoring 16-bit sequence number).
pub const FRN48_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;
/// Sentinel `parent_idx` indicating the volume root entry in [`CompactDirTopology`].
pub const COMPACT_ROOT_PARENT: u32 = u32::MAX;
/// Maximum ancestor walk depth while bubbling USN deltas (Spec 07 §4.2 anti-cycle guard).
pub const MAX_BUBBLE_DEPTH: usize = 512;
/// Maximum hot FRN entries retained in memory for zero-I/O old-size lookup (Spec 07 §3.2).
pub const HOT_FRN_CACHE_CAP: usize = 32_768;
/// Fixed on-disk byte size of a single record inside `<VOL>_frn.idx` (P2-03: includes `logical_bytes`).
pub const FRN_COLD_ENTRY_BYTES: usize = 36;
/// Maximum uncompacted USN operations retained before forcing compaction (Spec 07 §3.2–3.3).
pub const MAX_USN_OP_LOG_LEN: usize = 50_000;
/// Hard safety cap on uncompacted USN operations when compaction fails repeatedly (P1-04).
pub const HARD_MAX_USN_OP_LOG_LEN: usize = 100_000;
/// Hard safety cap on estimated resident heap bytes of `UsnOpLog` when compaction fails (P1-04).
pub const HARD_MAX_USN_OP_LOG_BYTES: usize = 16 * 1024 * 1024;
/// Soft resident heap budget for a single volume's [`CompactDirTopology`] (P2-02).
pub const SERVICE_TOPOLOGY_SOFT_BUDGET_BYTES: usize = 24 * 1024 * 1024;
/// Maximum compaction interval (6 hours) when incremental operations are pending (Spec 07 §3.3).
pub const COMPACTION_INTERVAL_MS: i64 = 6 * 3600 * 1000;
/// Maximum open-extend FRNs tracked for 15-second sampling (Spec 07 §4.2).
pub const MAX_PENDING_OPEN_EXTENDS: usize = 1024;

pub const COMPACT_FLAG_IS_DIR: u16 = 1 << 0;
pub const COMPACT_FLAG_IS_META: u16 = 1 << 1;
pub const COMPACT_FLAG_IS_REPARSE: u16 = 1 << 2;
pub const COMPACT_FLAG_IS_CLOUD_PLACEHOLDER: u16 = 1 << 3;
pub const COMPACT_FLAG_IS_COMPRESSED_OR_SPARSE: u16 = 1 << 4;
pub const COMPACT_FLAG_REMOVED: u16 = 1 << 5;

/// Compact directory-only entry (~48 bytes, zero heap allocations per node).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct CompactDirEntry {
    pub frn48: u64,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub parent_idx: u32,
    pub flags: u16,
}

/// Directory-only resident FRN topology (`~4.8 MB` + `1.6 MB` lookup for 100k directories).
#[derive(Debug, Clone, Default)]
pub struct CompactDirTopology {
    volume: String,
    entries: Vec<CompactDirEntry>,
    /// Sorted `(frn48, entry_idx)` index for `O(log D)` lookup without `HashMap` bucket overhead.
    frn_index: Vec<(u64, u32)>,
    /// Reusable removed slot indices (P2-02) preventing unbounded `entries` growth under dir churn.
    free_slots: Vec<u32>,
}

impl CompactDirTopology {
    /// Extracts a compact directory-only topology from a scanned [`DirectoryTree`].
    pub fn from_directory_tree(tree: &DirectoryTree) -> Self {
        let nodes = tree.nodes();
        let mut node_to_compact = vec![u32::MAX; nodes.len()];
        let dir_estimate = (tree.stats().total_dirs as usize).saturating_add(1);
        let mut entries = Vec::with_capacity(dir_estimate);
        let mut frn_index = Vec::with_capacity(dir_estimate);

        for (raw_idx, node) in nodes.iter().enumerate() {
            if !node.is_dir && raw_idx != NodeId::ROOT.index() {
                continue;
            }
            let compact_idx = u32::try_from(entries.len()).unwrap_or(u32::MAX - 1);
            node_to_compact[raw_idx] = compact_idx;

            let frn48 = match node.frn {
                Some(raw) => raw & FRN48_MASK,
                None if raw_idx == NodeId::ROOT.index() => FRN_ROOT_DIR,
                None => (raw_idx as u64) | (1u64 << 47),
            };
            let parent_idx = match node.parent {
                Some(pid) => node_to_compact
                    .get(pid.index())
                    .copied()
                    .unwrap_or(COMPACT_ROOT_PARENT),
                None => COMPACT_ROOT_PARENT,
            };

            let mut flags = COMPACT_FLAG_IS_DIR;
            if node.is_meta {
                flags |= COMPACT_FLAG_IS_META;
            }
            if node.is_reparse_point {
                flags |= COMPACT_FLAG_IS_REPARSE;
            }
            if node.is_cloud_placeholder {
                flags |= COMPACT_FLAG_IS_CLOUD_PLACEHOLDER;
            }
            if node.is_compressed_or_sparse {
                flags |= COMPACT_FLAG_IS_COMPRESSED_OR_SPARSE;
            }

            entries.push(CompactDirEntry {
                frn48,
                allocated_bytes: node.allocated_bytes,
                logical_bytes: node.logical_bytes,
                file_count: node.file_count,
                dir_count: node.dir_count,
                parent_idx,
                flags,
            });
            frn_index.push((frn48, compact_idx));
        }

        frn_index.sort_unstable_by_key(|(frn, _)| *frn);

        Self {
            volume: tree.volume().to_string(),
            entries,
            frn_index,
            free_slots: Vec::new(),
        }
    }

    #[inline]
    pub fn volume(&self) -> &str {
        &self.volume
    }

    #[inline]
    pub fn dir_count(&self) -> usize {
        self.frn_index.len()
    }

    #[inline]
    pub fn free_slot_count(&self) -> usize {
        self.free_slots.len()
    }

    #[inline]
    pub fn estimated_heap_bytes(&self) -> usize {
        self.entries.capacity() * std::mem::size_of::<CompactDirEntry>()
            + self.frn_index.capacity() * std::mem::size_of::<(u64, u32)>()
            + self.free_slots.capacity() * std::mem::size_of::<u32>()
    }

    #[inline]
    pub fn exceeds_memory_budget(&self) -> bool {
        self.estimated_heap_bytes() > SERVICE_TOPOLOGY_SOFT_BUDGET_BYTES
    }

    #[inline]
    pub fn root(&self) -> Option<&CompactDirEntry> {
        self.entries.first()
    }

    /// Binary-searches `frn48` in `O(log D)`.
    #[inline]
    pub fn lookup_idx(&self, frn48: u64) -> Option<u32> {
        let masked = frn48 & FRN48_MASK;
        self.frn_index
            .binary_search_by_key(&masked, |(f, _)| *f)
            .ok()
            .map(|pos| self.frn_index[pos].1)
            .filter(|&idx| {
                self.entries
                    .get(idx as usize)
                    .is_some_and(|e| (e.flags & COMPACT_FLAG_REMOVED) == 0)
            })
    }

    #[inline]
    pub fn get_by_frn(&self, frn48: u64) -> Option<&CompactDirEntry> {
        self.lookup_idx(frn48)
            .and_then(|idx| self.entries.get(idx as usize))
    }

    /// Inserts a newly created directory `frn48` under `parent_frn48`, bubbling `dir_delta = +1`
    /// to ancestors. Returns `true` if inserted (or `false` if already present / parent is reparse).
    pub fn insert_dir(&mut self, frn48: u64, parent_frn48: u64, flags: u16) -> bool {
        let masked = frn48 & FRN48_MASK;
        if masked == FRN_ROOT_DIR || self.lookup_idx(masked).is_some() {
            return false;
        }
        let parent_idx = self
            .lookup_idx(parent_frn48 & FRN48_MASK)
            .or_else(|| self.lookup_idx(FRN_ROOT_DIR))
            .unwrap_or(0);
        let Some(parent_entry) = self.entries.get(parent_idx as usize) else {
            return false;
        };
        if (parent_entry.flags & COMPACT_FLAG_IS_REPARSE) != 0 {
            return false;
        }
        let eff_flags = (flags | COMPACT_FLAG_IS_DIR | (parent_entry.flags & COMPACT_FLAG_IS_META))
            & !COMPACT_FLAG_REMOVED;

        let new_entry = CompactDirEntry {
            frn48: masked,
            allocated_bytes: 0,
            logical_bytes: 0,
            file_count: 0,
            dir_count: 0,
            parent_idx,
            flags: eff_flags,
        };
        // P2-02: Reuse freed slots from deleted directories before appending to `entries`.
        let new_idx = if let Some(reused) = self.free_slots.pop() {
            if let Some(slot) = self.entries.get_mut(reused as usize) {
                *slot = new_entry;
                reused
            } else {
                let Ok(idx) = u32::try_from(self.entries.len()) else {
                    return false;
                };
                self.entries.push(new_entry);
                idx
            }
        } else {
            let Ok(idx) = u32::try_from(self.entries.len()) else {
                return false;
            };
            self.entries.push(new_entry);
            idx
        };
        match self.frn_index.binary_search_by_key(&masked, |(f, _)| *f) {
            Ok(pos) => self.frn_index[pos].1 = new_idx,
            Err(pos) => self.frn_index.insert(pos, (masked, new_idx)),
        }
        self.bubble_delta_from_idx(parent_idx, 0, 0, 0, 1);
        true
    }

    /// Updates directory flags (e.g. meta/reparse) for `frn48`.
    pub fn update_dir_flags(&mut self, frn48: u64, flags: u16) {
        if let Some(idx) = self.lookup_idx(frn48) {
            if let Some(entry) = self.entries.get_mut(idx as usize) {
                entry.flags = (flags | COMPACT_FLAG_IS_DIR) & !COMPACT_FLAG_REMOVED;
            }
        }
    }

    /// Returns `true` if `dir_frn48` or any ancestor (bounded by `MAX_BUBBLE_DEPTH`) is `COMPACT_FLAG_IS_META`.
    pub fn is_meta_dir_or_ancestor(&self, dir_frn48: u64) -> bool {
        let Some(mut cur_idx) = self.lookup_idx(dir_frn48) else {
            return false;
        };
        for _ in 0..MAX_BUBBLE_DEPTH {
            let Some(entry) = self.entries.get(cur_idx as usize) else {
                break;
            };
            if (entry.flags & COMPACT_FLAG_IS_META) != 0 {
                return true;
            }
            if entry.parent_idx == COMPACT_ROOT_PARENT || entry.parent_idx == cur_idx {
                break;
            }
            cur_idx = entry.parent_idx;
        }
        false
    }

    /// Removes `dir_frn48` and all descendant directories, deducting its subtree totals from
    /// ancestors. Returns `Some((allocated_bytes, logical_bytes, file_count, dirs_incl_self))`.
    pub fn remove_dir_subtree(&mut self, dir_frn48: u64) -> Option<(u64, u64, u64, u64)> {
        let masked = dir_frn48 & FRN48_MASK;
        if masked == FRN_ROOT_DIR {
            return None;
        }
        let target_idx = self.lookup_idx(masked)?;
        let target = self.entries[target_idx as usize];
        let removed_totals = (
            target.allocated_bytes,
            target.logical_bytes,
            target.file_count,
            target.dir_count.saturating_add(1),
        );
        let parent_idx = target.parent_idx;

        // Fast path for leaf directories (`dir_count == 0`): no child directories to scan.
        let mut removed_indices = Vec::with_capacity(if target.dir_count == 0 { 1 } else { 16 });
        removed_indices.push(target_idx);
        if target.dir_count > 0 {
            self.collect_descendant_indices(target_idx, &mut removed_indices);
        }

        if parent_idx != COMPACT_ROOT_PARENT && parent_idx != target_idx {
            self.bubble_delta_from_idx(
                parent_idx,
                -(removed_totals.0 as i64),
                -(removed_totals.1 as i64),
                -(removed_totals.2 as i64),
                -(removed_totals.3 as i64),
            );
        }

        self.mark_entries_removed(&removed_indices);

        Some(removed_totals)
    }

    /// Clears all descendants of `dir_frn48` when it becomes a name-surrogate reparse point
    /// (Junction/Symlink), keeping `dir_frn48` itself with zeroed stats.
    pub fn clear_dir_children_and_mark_reparse(
        &mut self,
        dir_frn48: u64,
    ) -> Option<(u64, u64, u64, u64)> {
        let masked = dir_frn48 & FRN48_MASK;
        if masked == FRN_ROOT_DIR {
            return None;
        }
        let target_idx = self.lookup_idx(masked)?;
        let target = self.entries[target_idx as usize];
        let cleared = (
            target.allocated_bytes,
            target.logical_bytes,
            target.file_count,
            target.dir_count,
        );
        let parent_idx = target.parent_idx;

        let mut child_indices = Vec::new();
        if target.dir_count > 0 {
            self.collect_descendant_indices(target_idx, &mut child_indices);
        }

        if parent_idx != COMPACT_ROOT_PARENT && parent_idx != target_idx {
            self.bubble_delta_from_idx(
                parent_idx,
                -(cleared.0 as i64),
                -(cleared.1 as i64),
                -(cleared.2 as i64),
                -(cleared.3 as i64),
            );
        }

        if let Some(entry) = self.entries.get_mut(target_idx as usize) {
            entry.flags |= COMPACT_FLAG_IS_REPARSE;
            entry.allocated_bytes = 0;
            entry.logical_bytes = 0;
            entry.file_count = 0;
            entry.dir_count = 0;
        }

        self.mark_entries_removed(&child_indices);

        Some(cleared)
    }

    /// Collects all live strict descendants of `target_idx` in `O(D)` using memoized parent walks.
    fn collect_descendant_indices(&self, target_idx: u32, out: &mut Vec<u32>) {
        // 0 = unvisited, 1 = strict descendant, 2 = not descendant
        let mut memo = vec![0u8; self.entries.len()];
        memo[target_idx as usize] = 1;
        let mut path_buf: Vec<usize> = Vec::with_capacity(32);

        for start in 0..self.entries.len() {
            if start == target_idx as usize {
                continue;
            }
            if (self.entries[start].flags & COMPACT_FLAG_REMOVED) != 0 {
                memo[start] = 2;
                continue;
            }
            if memo[start] != 0 {
                if memo[start] == 1 {
                    out.push(start as u32);
                }
                continue;
            }

            path_buf.clear();
            let mut cur = start;
            let mut result = 2u8;
            for _ in 0..MAX_BUBBLE_DEPTH {
                if memo[cur] != 0 {
                    result = memo[cur];
                    break;
                }
                path_buf.push(cur);
                let Some(entry) = self.entries.get(cur) else {
                    break;
                };
                if (entry.flags & COMPACT_FLAG_REMOVED) != 0
                    || entry.parent_idx == COMPACT_ROOT_PARENT
                    || entry.parent_idx as usize == cur
                {
                    break;
                }
                cur = entry.parent_idx as usize;
            }
            for &node in &path_buf {
                memo[node] = result;
            }
            if result == 1 {
                out.push(start as u32);
            }
        }
    }

    fn mark_entries_removed(&mut self, indices: &[u32]) {
        for &idx in indices {
            if let Some(entry) = self.entries.get_mut(idx as usize) {
                let already_removed = (entry.flags & COMPACT_FLAG_REMOVED) != 0;
                if let Ok(pos) = self
                    .frn_index
                    .binary_search_by_key(&entry.frn48, |(f, _)| *f)
                {
                    self.frn_index.remove(pos);
                }
                entry.flags |= COMPACT_FLAG_REMOVED;
                entry.allocated_bytes = 0;
                entry.logical_bytes = 0;
                entry.file_count = 0;
                entry.dir_count = 0;
                entry.parent_idx = COMPACT_ROOT_PARENT;
                if idx != 0 && !already_removed {
                    self.free_slots.push(idx);
                }
            }
        }
    }

    /// Moves `dir_frn48` under `new_parent_frn48` with cycle protection, transferring subtree
    /// totals between old and new ancestor chains.
    pub fn move_dir(&mut self, dir_frn48: u64, new_parent_frn48: u64) -> bool {
        let masked = dir_frn48 & FRN48_MASK;
        if masked == FRN_ROOT_DIR {
            return false;
        }
        let Some(target_idx) = self.lookup_idx(masked) else {
            return false;
        };
        let new_parent_idx = self
            .lookup_idx(new_parent_frn48 & FRN48_MASK)
            .or_else(|| self.lookup_idx(FRN_ROOT_DIR))
            .unwrap_or(0);
        if target_idx == new_parent_idx
            || (self.entries[new_parent_idx as usize].flags & COMPACT_FLAG_IS_REPARSE) != 0
            || self.is_idx_descendant_of(new_parent_idx, target_idx)
        {
            return false;
        }
        let old_parent_idx = self.entries[target_idx as usize].parent_idx;
        if old_parent_idx == new_parent_idx {
            return false;
        }

        let moved = self.entries[target_idx as usize];
        let dir_incl_self = moved.dir_count.saturating_add(1);
        if old_parent_idx != COMPACT_ROOT_PARENT && old_parent_idx != target_idx {
            self.bubble_delta_from_idx(
                old_parent_idx,
                -(moved.allocated_bytes as i64),
                -(moved.logical_bytes as i64),
                -(moved.file_count as i64),
                -(dir_incl_self as i64),
            );
        }
        self.entries[target_idx as usize].parent_idx = new_parent_idx;
        self.bubble_delta_from_idx(
            new_parent_idx,
            moved.allocated_bytes as i64,
            moved.logical_bytes as i64,
            moved.file_count as i64,
            dir_incl_self as i64,
        );
        true
    }

    fn is_idx_descendant_of(&self, mut idx: u32, ancestor_idx: u32) -> bool {
        for _ in 0..MAX_BUBBLE_DEPTH {
            if idx == ancestor_idx {
                return true;
            }
            let Some(entry) = self.entries.get(idx as usize) else {
                return false;
            };
            if entry.parent_idx == COMPACT_ROOT_PARENT || entry.parent_idx == idx {
                return false;
            }
            idx = entry.parent_idx;
        }
        false
    }

    /// Bubbles byte and count deltas from `start_dir_frn48` up to the volume root with a
    /// `MAX_BUBBLE_DEPTH` (512) anti-cycle guard. Returns `true` if the start directory existed.
    pub fn bubble_delta(
        &mut self,
        start_dir_frn48: u64,
        alloc_delta: i64,
        logical_delta: i64,
        file_delta: i64,
        dir_delta: i64,
    ) -> bool {
        let Some(cur_idx) = self.lookup_idx(start_dir_frn48) else {
            return false;
        };
        self.bubble_delta_from_idx(cur_idx, alloc_delta, logical_delta, file_delta, dir_delta);
        true
    }

    fn bubble_delta_from_idx(
        &mut self,
        mut cur_idx: u32,
        alloc_delta: i64,
        logical_delta: i64,
        file_delta: i64,
        dir_delta: i64,
    ) {
        for _ in 0..MAX_BUBBLE_DEPTH {
            let Some(entry) = self.entries.get_mut(cur_idx as usize) else {
                break;
            };
            if (entry.flags & COMPACT_FLAG_REMOVED) != 0 {
                break;
            }
            entry.allocated_bytes = apply_signed_delta(entry.allocated_bytes, alloc_delta);
            entry.logical_bytes = apply_signed_delta(entry.logical_bytes, logical_delta);
            entry.file_count = apply_signed_delta(entry.file_count, file_delta);
            entry.dir_count = apply_signed_delta(entry.dir_count, dir_delta);

            if entry.parent_idx == COMPACT_ROOT_PARENT || entry.parent_idx == cur_idx {
                break;
            }
            cur_idx = entry.parent_idx;
        }
    }
}

#[inline]
fn apply_signed_delta(base: u64, delta: i64) -> u64 {
    if delta >= 0 {
        base.saturating_add(delta as u64)
    } else {
        base.saturating_sub(delta.unsigned_abs())
    }
}

/// Bounded FIFO FRN map with generation-stamped eviction & periodic tombstones compaction so
/// repeated `insert`/`remove` cycles never leak `order` entries or evict freshly re-inserted FRNs.
#[derive(Debug, Clone)]
struct BoundedFrnMap<V> {
    capacity: usize,
    next_gen: u64,
    entries: HashMap<u64, (V, u64)>,
    order: VecDeque<(u64, u64)>,
}

impl<V> BoundedFrnMap<V> {
    fn with_capacity(capacity: usize, initial_reserve_cap: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            next_gen: 1,
            entries: HashMap::with_capacity(cap.min(initial_reserve_cap)),
            order: VecDeque::with_capacity(cap.min(initial_reserve_cap)),
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn get_copied(&self, frn48: u64) -> Option<V>
    where
        V: Copy,
    {
        self.entries.get(&(frn48 & FRN48_MASK)).map(|(val, _)| *val)
    }

    fn insert(&mut self, frn48: u64, value: V) {
        let key = frn48 & FRN48_MASK;
        if let Some((existing, _)) = self.entries.get_mut(&key) {
            *existing = value;
            return;
        }
        while self.entries.len() >= self.capacity {
            let Some((evicted_key, evicted_gen)) = self.order.pop_front() else {
                break;
            };
            if self
                .entries
                .get(&evicted_key)
                .is_some_and(|(_, cur_gen)| *cur_gen == evicted_gen)
            {
                self.entries.remove(&evicted_key);
            }
        }
        let gen = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        self.entries.insert(key, (value, gen));
        self.order.push_back((key, gen));

        let compact_threshold = self.capacity.saturating_mul(2).max(64);
        if self.order.len() > compact_threshold {
            self.order.retain(|&(k, g)| {
                self.entries
                    .get(&k)
                    .is_some_and(|(_, cur_gen)| *cur_gen == g)
            });
            self.order.shrink_to(self.entries.len().max(16));
        }
    }

    fn remove(&mut self, frn48: u64) -> Option<V> {
        let removed = self
            .entries
            .remove(&(frn48 & FRN48_MASK))
            .map(|(val, _)| val);
        if self.entries.is_empty() && !self.order.is_empty() {
            self.order.clear();
        } else {
            let compact_threshold = self.capacity.saturating_mul(2).max(64);
            if self.order.len() > compact_threshold {
                self.order.retain(|&(k, g)| {
                    self.entries
                        .get(&k)
                        .is_some_and(|(_, cur_gen)| *cur_gen == g)
                });
                self.order.shrink_to(self.entries.len().max(16));
            }
        }
        removed
    }

    fn values_copied(&self) -> Vec<V>
    where
        V: Copy,
    {
        self.entries.values().map(|(val, _)| *val).collect()
    }

    #[cfg(test)]
    fn queue_len(&self) -> usize {
        self.order.len()
    }
}

/// Recently accessed file FRN metadata retained in [`HotFrnSizeCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotFrnEntry {
    pub parent_frn48: u64,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub flags: u16,
}

/// Bounded cache (`HOT_FRN_CACHE_CAP = 32_768`) for zero-I/O lookup of recently written file FRNs.
#[derive(Debug, Clone)]
pub struct HotFrnSizeCache {
    inner: BoundedFrnMap<HotFrnEntry>,
}

impl Default for HotFrnSizeCache {
    fn default() -> Self {
        Self::with_capacity(HOT_FRN_CACHE_CAP)
    }
}

impl HotFrnSizeCache {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: BoundedFrnMap::with_capacity(capacity, 4096),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn get(&self, frn48: u64) -> Option<HotFrnEntry> {
        self.inner.get_copied(frn48)
    }

    pub fn insert(&mut self, frn48: u64, entry: HotFrnEntry) {
        self.inner.insert(frn48, entry);
    }

    pub fn remove(&mut self, frn48: u64) -> Option<HotFrnEntry> {
        self.inner.remove(frn48)
    }
}

/// Resident entry for files `>= 10 MiB` (`DEFAULT_PRUNE_MIN_FILE_BYTES`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LargeFileEntry {
    pub parent_frn48: u64,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub flags: u16,
}

/// Map of large files (`>= 10 MiB`) keyed by 48-bit FRN.
pub type LargeFilesMap = HashMap<u64, LargeFileEntry>;

/// Fixed `36`-byte cold FRN record persisted in `<VOL>_frn.idx`, sorted by `frn48` ascending.
/// P2-03: Persists independent `logical_bytes` so sparse/compressed files never drift on updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrnColdIndexEntry {
    pub frn48: u64,
    pub parent_frn48: u64,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub flags: u32,
}

impl FrnColdIndexEntry {
    pub fn to_le_bytes(self) -> [u8; FRN_COLD_ENTRY_BYTES] {
        let mut out = [0u8; FRN_COLD_ENTRY_BYTES];
        out[0..8].copy_from_slice(&self.frn48.to_le_bytes());
        out[8..16].copy_from_slice(&self.parent_frn48.to_le_bytes());
        out[16..24].copy_from_slice(&self.allocated_bytes.to_le_bytes());
        out[24..32].copy_from_slice(&self.logical_bytes.to_le_bytes());
        out[32..36].copy_from_slice(&self.flags.to_le_bytes());
        out
    }

    pub fn from_le_bytes(buf: &[u8; FRN_COLD_ENTRY_BYTES]) -> Self {
        Self {
            frn48: u64::from_le_bytes(buf[0..8].try_into().unwrap()),
            parent_frn48: u64::from_le_bytes(buf[8..16].try_into().unwrap()),
            allocated_bytes: u64::from_le_bytes(buf[16..24].try_into().unwrap()),
            logical_bytes: u64::from_le_bytes(buf[24..32].try_into().unwrap()),
            flags: u32::from_le_bytes(buf[32..36].try_into().unwrap()),
        }
    }
}

/// Persisted atomic manifest for a cached volume under `%ProgramData%\DiskPulse\cache\` (P1-05).
/// Written LAST after generation-versioned `frn.idx` and `tree.dpt1` finish flushing, ensuring
/// all three artifacts belong to the exact same generation and pass integrity checks on startup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CachedVolumeMeta {
    pub volume: String,
    pub journal_id: Option<u64>,
    pub next_usn: Option<i64>,
    pub summary: Option<VolumeSummary>,
    pub saved_at_ms: i64,
    /// Monotonically increasing cache generation (`>= 1` for transactional generation layout).
    pub generation: u64,
    /// Expected record byte width of `frn.idx` (must match [`FRN_COLD_ENTRY_BYTES`]).
    pub frn_cold_entry_bytes: usize,
    pub frn_idx_len: u64,
    pub frn_idx_hash: u64,
    pub tree_dpt1_len: u64,
    pub tree_dpt1_hash: u64,
}

impl Default for CachedVolumeMeta {
    fn default() -> Self {
        Self {
            volume: "C:".to_string(),
            journal_id: None,
            next_usn: None,
            summary: None,
            saved_at_ms: 0,
            generation: 0,
            frn_cold_entry_bytes: 0,
            frn_idx_len: 0,
            frn_idx_hash: 0,
            tree_dpt1_len: 0,
            tree_dpt1_hash: 0,
        }
    }
}

/// Integrity receipt returned after writing generation-scoped `frn.idx` and `tree.dpt1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColdCacheGenerationReceipt {
    pub generation: u64,
    pub frn_idx_path: PathBuf,
    pub tree_dpt1_path: PathBuf,
    pub frn_idx_len: u64,
    pub frn_idx_hash: u64,
    pub tree_dpt1_len: u64,
    pub tree_dpt1_hash: u64,
}

/// File paths under `%ProgramData%\DiskPulse\cache\` for a single volume (`<VOL>` e.g. `C`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeColdCachePaths {
    pub meta_json: PathBuf,
    pub frn_idx: PathBuf,
    pub tree_dpt1: PathBuf,
}

impl VolumeColdCachePaths {
    pub fn for_volume(cache_dir: &Path, volume: &str) -> Result<Self, IpcError> {
        let canonical = normalize_volume(volume).map_err(|_| {
            IpcError::new(
                IpcErrorCode::InvalidRequest,
                format!("invalid volume identifier: '{volume}'"),
            )
        })?;
        let drive_tag = canonical.trim_end_matches(':');
        Ok(Self {
            meta_json: cache_dir.join(format!("{drive_tag}_meta.json")),
            frn_idx: cache_dir.join(format!("{drive_tag}_frn.idx")),
            tree_dpt1: cache_dir.join(format!("{drive_tag}_tree.dpt1")),
        })
    }

    /// Returns the generation-scoped `(frn_idx, tree_dpt1)` paths for atomic manifest commits.
    pub fn paths_for_generation(&self, generation: u64) -> (PathBuf, PathBuf) {
        if generation == 0 {
            return (self.frn_idx.clone(), self.tree_dpt1.clone());
        }
        let cache_dir = self.meta_json.parent().unwrap_or_else(|| Path::new("."));
        let drive_tag = self
            .meta_json
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix("_meta.json"))
            .unwrap_or("C");
        (
            cache_dir.join(format!("{drive_tag}_g{generation}_frn.idx")),
            cache_dir.join(format!("{drive_tag}_g{generation}_tree.dpt1")),
        )
    }

    /// Best-effort cleanup of older generation files after a newer `meta.json` manifest commits.
    pub fn cleanup_obsolete_generations(&self, active_generation: u64) {
        let Some(cache_dir) = self.meta_json.parent() else {
            return;
        };
        let drive_tag = self
            .meta_json
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix("_meta.json"))
            .unwrap_or("C");
        let prefix = format!("{drive_tag}_g");
        let keep_frn = format!("{drive_tag}_g{active_generation}_frn.idx");
        let keep_tree = format!("{drive_tag}_g{active_generation}_tree.dpt1");
        if let Ok(entries) = fs::read_dir(cache_dir) {
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if name.starts_with(&prefix)
                    && (name.ends_with("_frn.idx") || name.ends_with("_tree.dpt1"))
                    && name != keep_frn
                    && name != keep_tree
                {
                    let _ = fs::remove_file(ent.path());
                }
            }
        }
    }
}

/// Fast deterministic 64-bit FNV-1a checksum for cold-cache generation integrity checks.
pub fn compute_fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn compute_file_len_and_hash(path: &Path) -> Option<(u64, u64)> {
    let mut file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        for &b in &buf[..n] {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    Some((len, hash))
}

/// Validates that all three cold-cache files for `meta.generation` exist, match the expected
/// record width, and match the recorded lengths & checksums (P1-05).
pub fn verify_cold_cache_generation(
    paths: &VolumeColdCachePaths,
    meta: &CachedVolumeMeta,
) -> Option<(PathBuf, PathBuf)> {
    if meta.generation == 0 || meta.frn_cold_entry_bytes != FRN_COLD_ENTRY_BYTES {
        return None;
    }
    let (frn_path, tree_path) = paths.paths_for_generation(meta.generation);
    if !frn_path.is_file() || !tree_path.is_file() {
        return None;
    }
    let (frn_len, frn_hash) = compute_file_len_and_hash(&frn_path)?;
    if frn_len != meta.frn_idx_len || frn_hash != meta.frn_idx_hash {
        return None;
    }
    let (tree_len, tree_hash) = compute_file_len_and_hash(&tree_path)?;
    if tree_len != meta.tree_dpt1_len || tree_hash != meta.tree_dpt1_hash {
        return None;
    }
    Some((frn_path, tree_path))
}

/// Extracts [`CompactDirTopology`] + [`LargeFilesMap`] from `tree` and optionally writes
/// `<VOL>_frn.idx` (28 B/file sorted binary index) and `<VOL>_tree.dpt1` atomically to disk.
pub fn build_compact_topology_and_cold_index(
    tree: &DirectoryTree,
    cold_paths: Option<&VolumeColdCachePaths>,
) -> Result<(CompactDirTopology, LargeFilesMap), IpcError> {
    let topology = CompactDirTopology::from_directory_tree(tree);
    let nodes = tree.nodes();

    let mut large_files = LargeFilesMap::new();
    let mut cold_entries = Vec::new();
    if cold_paths.is_some() {
        cold_entries.reserve(nodes.len().min(100_000));
    }

    for (idx, node) in nodes.iter().enumerate() {
        let frn48 = match node.frn {
            Some(raw) => raw & FRN48_MASK,
            None => (idx as u64) | (1u64 << 47),
        };
        let parent_frn48 = node
            .parent
            .and_then(|pid| nodes.get(pid.index()))
            .and_then(|p| p.frn)
            .map(|r| r & FRN48_MASK)
            .unwrap_or(FRN_ROOT_DIR);

        let mut flags = 0u16;
        if node.is_dir {
            flags |= COMPACT_FLAG_IS_DIR;
        }
        if node.is_meta {
            flags |= COMPACT_FLAG_IS_META;
        }
        if node.is_reparse_point {
            flags |= COMPACT_FLAG_IS_REPARSE;
        }
        if node.is_cloud_placeholder {
            flags |= COMPACT_FLAG_IS_CLOUD_PLACEHOLDER;
        }
        if node.is_compressed_or_sparse {
            flags |= COMPACT_FLAG_IS_COMPRESSED_OR_SPARSE;
        }

        if !node.is_dir
            && !node.is_hardlink_duplicate
            && node.allocated_bytes >= DEFAULT_PRUNE_MIN_FILE_BYTES
        {
            large_files.insert(
                frn48,
                LargeFileEntry {
                    parent_frn48,
                    allocated_bytes: node.allocated_bytes,
                    logical_bytes: node.logical_bytes,
                    flags,
                },
            );
        }

        if cold_paths.is_some() && !node.is_dir && !node.is_hardlink_duplicate {
            cold_entries.push(FrnColdIndexEntry {
                frn48,
                parent_frn48,
                allocated_bytes: node.own_allocated_bytes,
                logical_bytes: node.logical_bytes,
                flags: u32::from(flags),
            });
        }
    }

    if let Some(paths) = cold_paths {
        if let Some(parent) = paths.frn_idx.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                IpcError::with_detail(
                    IpcErrorCode::InternalError,
                    format!("failed to create cold cache dir '{}'", parent.display()),
                    err.to_string(),
                )
            })?;
        }

        cold_entries.sort_unstable_by_key(|e| e.frn48);
        let _ = write_cold_frn_index(&paths.frn_idx, &cold_entries)?;

        let dpt1_bytes = encode_tree_binary(tree).map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InternalError,
                "failed to encode BinaryTreeV1 cold baseline",
                err.to_string(),
            )
        })?;
        write_atomic_bytes(&paths.tree_dpt1, &dpt1_bytes)?;
    }

    Ok((topology, large_files))
}

/// Transactional generation writer (P1-05): writes `<VOL>_g<gen>_frn.idx` and
/// `<VOL>_g<gen>_tree.dpt1` without mutating the currently active generation, returning lengths
/// and checksums so the caller can atomically commit `<VOL>_meta.json` last.
pub fn build_compact_topology_and_generation_cold_index(
    tree: &DirectoryTree,
    cold_paths: &VolumeColdCachePaths,
    generation: u64,
) -> Result<
    (
        CompactDirTopology,
        LargeFilesMap,
        ColdCacheGenerationReceipt,
    ),
    IpcError,
> {
    let topology = CompactDirTopology::from_directory_tree(tree);
    let nodes = tree.nodes();

    let mut large_files = LargeFilesMap::new();
    let mut cold_entries = Vec::with_capacity(nodes.len().min(100_000));

    for (idx, node) in nodes.iter().enumerate() {
        let frn48 = match node.frn {
            Some(raw) => raw & FRN48_MASK,
            None => (idx as u64) | (1u64 << 47),
        };
        let parent_frn48 = node
            .parent
            .and_then(|pid| nodes.get(pid.index()))
            .and_then(|p| p.frn)
            .map(|r| r & FRN48_MASK)
            .unwrap_or(FRN_ROOT_DIR);

        let mut flags = 0u16;
        if node.is_dir {
            flags |= COMPACT_FLAG_IS_DIR;
        }
        if node.is_meta {
            flags |= COMPACT_FLAG_IS_META;
        }
        if node.is_reparse_point {
            flags |= COMPACT_FLAG_IS_REPARSE;
        }
        if node.is_cloud_placeholder {
            flags |= COMPACT_FLAG_IS_CLOUD_PLACEHOLDER;
        }
        if node.is_compressed_or_sparse {
            flags |= COMPACT_FLAG_IS_COMPRESSED_OR_SPARSE;
        }

        if !node.is_dir
            && !node.is_hardlink_duplicate
            && node.allocated_bytes >= DEFAULT_PRUNE_MIN_FILE_BYTES
        {
            large_files.insert(
                frn48,
                LargeFileEntry {
                    parent_frn48,
                    allocated_bytes: node.allocated_bytes,
                    logical_bytes: node.logical_bytes,
                    flags,
                },
            );
        }

        if !node.is_dir && !node.is_hardlink_duplicate {
            cold_entries.push(FrnColdIndexEntry {
                frn48,
                parent_frn48,
                allocated_bytes: node.own_allocated_bytes,
                logical_bytes: node.logical_bytes,
                flags: u32::from(flags),
            });
        }
    }

    let (frn_idx_path, tree_dpt1_path) = cold_paths.paths_for_generation(generation);
    if let Some(parent) = frn_idx_path.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InternalError,
                format!("failed to create cold cache dir '{}'", parent.display()),
                err.to_string(),
            )
        })?;
    }

    cold_entries.sort_unstable_by_key(|e| e.frn48);
    let (frn_idx_len, frn_idx_hash) = write_cold_frn_index(&frn_idx_path, &cold_entries)?;

    let dpt1_bytes = encode_tree_binary(tree).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InternalError,
            "failed to encode BinaryTreeV1 cold baseline",
            err.to_string(),
        )
    })?;
    let tree_dpt1_len = dpt1_bytes.len() as u64;
    let tree_dpt1_hash = compute_fnv1a64(&dpt1_bytes);
    write_atomic_bytes(&tree_dpt1_path, &dpt1_bytes)?;

    Ok((
        topology,
        large_files,
        ColdCacheGenerationReceipt {
            generation,
            frn_idx_path,
            tree_dpt1_path,
            frn_idx_len,
            frn_idx_hash,
            tree_dpt1_len,
            tree_dpt1_hash,
        },
    ))
}

fn write_cold_frn_index(
    path: &Path,
    sorted_entries: &[FrnColdIndexEntry],
) -> Result<(u64, u64), IpcError> {
    let tmp = temp_path_beside(path);
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut total_len = 0u64;
    {
        let file = File::create(&tmp).map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InternalError,
                format!("failed to create temp cold index '{}'", tmp.display()),
                err.to_string(),
            )
        })?;
        let mut writer = BufWriter::with_capacity(64 * 1024, file);
        for entry in sorted_entries {
            let bytes = entry.to_le_bytes();
            for &b in &bytes {
                hash ^= u64::from(b);
                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
            }
            total_len = total_len.saturating_add(bytes.len() as u64);
            writer.write_all(&bytes).map_err(|err| {
                IpcError::with_detail(
                    IpcErrorCode::InternalError,
                    "failed to write FrnColdIndexEntry",
                    err.to_string(),
                )
            })?;
        }
        writer.flush().map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InternalError,
                "failed to flush FrnColdIndexEntry writer",
                err.to_string(),
            )
        })?;
    }
    atomic_replace_file(&tmp, path)?;
    Ok((total_len, hash))
}

fn write_atomic_bytes(path: &Path, bytes: &[u8]) -> Result<(), IpcError> {
    let tmp = temp_path_beside(path);
    fs::write(&tmp, bytes).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InternalError,
            format!("failed to write temp cold file '{}'", tmp.display()),
            err.to_string(),
        )
    })?;
    atomic_replace_file(&tmp, path)
}

fn temp_path_beside(target: &Path) -> PathBuf {
    let file_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "cache".to_string());
    target.with_file_name(format!("{file_name}.{}.tmp", std::process::id()))
}

fn atomic_replace_file(tmp: &Path, target: &Path) -> Result<(), IpcError> {
    if let Err(err) = fs::rename(tmp, target) {
        let _ = fs::remove_file(tmp);
        return Err(IpcError::with_detail(
            IpcErrorCode::InternalError,
            format!("failed to atomically rename '{}'", target.display()),
            err.to_string(),
        ));
    }
    Ok(())
}

/// Performs an `O(log N)` binary search via `File::seek` on `<VOL>_frn.idx` without loading
/// the multi-megabyte file index into resident RAM (`0` locked pages).
pub fn read_cold_frn_entry(
    idx_path: &Path,
    frn48: u64,
) -> Result<Option<FrnColdIndexEntry>, IpcError> {
    let mut file = match File::open(idx_path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(IpcError::with_detail(
                IpcErrorCode::InternalError,
                format!("failed to open cold FRN index '{}'", idx_path.display()),
                err.to_string(),
            ))
        }
    };

    let len = file
        .metadata()
        .map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InternalError,
                "failed to stat cold FRN index",
                err.to_string(),
            )
        })?
        .len();
    let total_records = len / (FRN_COLD_ENTRY_BYTES as u64);
    if total_records == 0 {
        return Ok(None);
    }

    let target = frn48 & FRN48_MASK;
    let mut lo: u64 = 0;
    let mut hi: u64 = total_records;
    let mut buf = [0u8; FRN_COLD_ENTRY_BYTES];

    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        file.seek(SeekFrom::Start(mid * FRN_COLD_ENTRY_BYTES as u64))
            .map_err(|err| {
                IpcError::with_detail(
                    IpcErrorCode::InternalError,
                    "seek failed on cold FRN index",
                    err.to_string(),
                )
            })?;
        file.read_exact(&mut buf).map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InternalError,
                "read_exact failed on cold FRN index",
                err.to_string(),
            )
        })?;
        let entry = FrnColdIndexEntry::from_le_bytes(&buf);
        if entry.frn48 < target {
            lo = mid + 1;
        } else if entry.frn48 > target {
            hi = mid;
        } else {
            return Ok(Some(entry));
        }
    }

    Ok(None)
}

/// Loads `<VOL>_meta.json` if present and syntactically valid.
pub fn load_cached_volume_meta(meta_path: &Path) -> Option<CachedVolumeMeta> {
    let raw = fs::read_to_string(meta_path).ok()?;
    serde_json::from_str::<CachedVolumeMeta>(&raw).ok()
}

/// Atomically persists `<VOL>_meta.json`.
pub fn save_cached_volume_meta(meta_path: &Path, meta: &CachedVolumeMeta) -> Result<(), IpcError> {
    if let Some(parent) = meta_path.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InternalError,
                format!("failed to create meta cache dir '{}'", parent.display()),
                err.to_string(),
            )
        })?;
    }
    let json = serde_json::to_string_pretty(meta).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InternalError,
            "failed to serialize CachedVolumeMeta",
            err.to_string(),
        )
    })?;
    write_atomic_bytes(meta_path, json.as_bytes())
}

/// Lookup result from [`UsnOpLog::lookup_file_override`] preventing stale reads from `<VOL>_frn.idx`
/// when an uncompacted FRN was modified or deleted and evicted from `HotFrnSizeCache`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UncompactedFileState {
    Upserted(HotFrnEntry),
    Deleted,
}

/// Bounded uncompacted USN delta log (soft compaction at `MAX_USN_OP_LOG_LEN = 50_000`, hard
/// safety cap at `HARD_MAX_USN_OP_LOG_LEN` / `HARD_MAX_USN_OP_LOG_BYTES`, P1-04) used to patch
/// `<VOL>_tree.dpt1` on `GetLiveTreeSnapshot` and rewrite cold baselines during compaction.
#[derive(Debug, Clone, Default)]
pub struct UsnOpLog {
    ops: Vec<UsnTreePatchOp>,
    last_upsert_idx: HashMap<u64, usize>,
    file_overrides: HashMap<u64, UncompactedFileState>,
    total_events: usize,
    estimated_name_bytes: usize,
}

impl UsnOpLog {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.ops.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    #[inline]
    pub fn total_events(&self) -> usize {
        self.total_events
    }

    #[inline]
    pub fn ops(&self) -> &[UsnTreePatchOp] {
        &self.ops
    }

    /// Approximate resident heap footprint of this op log and its auxiliary indices (P1-04).
    #[inline]
    pub fn estimated_bytes(&self) -> usize {
        self.ops.len() * std::mem::size_of::<UsnTreePatchOp>()
            + self.estimated_name_bytes
            + self.last_upsert_idx.len() * 32
            + self.file_overrides.len() * 48
    }

    /// Returns `true` when the op log has breached hard memory or count safety caps.
    #[inline]
    pub fn exceeds_hard_cap(&self) -> bool {
        self.ops.len() >= HARD_MAX_USN_OP_LOG_LEN
            || self.estimated_bytes() >= HARD_MAX_USN_OP_LOG_BYTES
    }

    pub fn lookup_file_override(&self, frn48: u64) -> Option<UncompactedFileState> {
        self.file_overrides.get(&(frn48 & FRN48_MASK)).copied()
    }

    pub fn record_upsert(&mut self, op: UsnTreePatchOp) {
        self.total_events = self.total_events.saturating_add(1);
        if let UsnTreePatchOp::UpsertNode {
            frn48,
            parent_frn48,
            name,
            is_dir,
            is_meta,
            is_reparse_point,
            is_cloud_placeholder,
            is_compressed_or_sparse,
            is_hardlink_duplicate,
            allocated_bytes,
            logical_bytes,
            ..
        } = &op
        {
            let key = *frn48 & FRN48_MASK;
            let new_name_len = name.len();
            if !*is_dir && !*is_hardlink_duplicate {
                let mut flags = 0u16;
                if *is_meta {
                    flags |= COMPACT_FLAG_IS_META;
                }
                if *is_reparse_point {
                    flags |= COMPACT_FLAG_IS_REPARSE;
                }
                if *is_cloud_placeholder {
                    flags |= COMPACT_FLAG_IS_CLOUD_PLACEHOLDER;
                }
                if *is_compressed_or_sparse {
                    flags |= COMPACT_FLAG_IS_COMPRESSED_OR_SPARSE;
                }
                self.file_overrides.insert(
                    key,
                    UncompactedFileState::Upserted(HotFrnEntry {
                        parent_frn48: *parent_frn48 & FRN48_MASK,
                        allocated_bytes: if *is_cloud_placeholder {
                            0
                        } else {
                            *allocated_bytes
                        },
                        logical_bytes: *logical_bytes,
                        flags,
                    }),
                );
            }
            if let Some(&idx) = self.last_upsert_idx.get(&key) {
                if let Some(slot) = self.ops.get_mut(idx) {
                    if let UsnTreePatchOp::UpsertNode { name: old_name, .. } = slot {
                        self.estimated_name_bytes =
                            self.estimated_name_bytes.saturating_sub(old_name.len());
                    }
                    self.estimated_name_bytes =
                        self.estimated_name_bytes.saturating_add(new_name_len);
                    *slot = op;
                    return;
                }
            }
            let idx = self.ops.len();
            self.estimated_name_bytes = self.estimated_name_bytes.saturating_add(new_name_len);
            self.ops.push(op);
            self.last_upsert_idx.insert(key, idx);
        } else {
            self.ops.push(op);
        }
    }

    pub fn record_delete(&mut self, frn48: u64) {
        let key = frn48 & FRN48_MASK;
        self.total_events = self.total_events.saturating_add(1);
        self.last_upsert_idx.remove(&key);
        self.file_overrides
            .insert(key, UncompactedFileState::Deleted);
        self.ops.push(UsnTreePatchOp::DeleteNode { frn48: key });
    }

    pub fn record_rename_or_move(&mut self, frn48: u64, new_parent_frn48: u64, new_name: String) {
        let key = frn48 & FRN48_MASK;
        let new_p = new_parent_frn48 & FRN48_MASK;
        self.total_events = self.total_events.saturating_add(1);
        if let Some(UncompactedFileState::Upserted(entry)) = self.file_overrides.get_mut(&key) {
            entry.parent_frn48 = new_p;
        }
        self.last_upsert_idx.remove(&key);
        self.estimated_name_bytes = self.estimated_name_bytes.saturating_add(new_name.len());
        self.ops.push(UsnTreePatchOp::RenameOrMove {
            frn48: key,
            new_parent_frn48: new_p,
            new_name,
        });
    }

    pub fn clear(&mut self) {
        self.ops.clear();
        self.last_upsert_idx.clear();
        self.file_overrides.clear();
        self.total_events = 0;
        self.estimated_name_bytes = 0;
    }

    pub fn needs_compaction(&self, now_ms: i64, last_compacted_at_ms: i64) -> bool {
        if self.ops.len() >= MAX_USN_OP_LOG_LEN
            || self.total_events >= MAX_USN_OP_LOG_LEN
            || self.exceeds_hard_cap()
        {
            return true;
        }
        if !self.ops.is_empty()
            && now_ms.saturating_sub(last_compacted_at_ms) >= COMPACTION_INTERVAL_MS
        {
            return true;
        }
        false
    }
}

/// Entry for a file receiving `USN_REASON_DATA_EXTEND` / `DATA_TRUNCATION` prior to `CLOSE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingOpenExtend {
    pub frn48: u64,
    pub raw_frn64: u64,
    pub parent_frn48: u64,
}

/// Bounded (`MAX_PENDING_OPEN_EXTENDS = 1024`, FIFO eviction) queue of open-write file FRNs
/// sampled every 15 seconds (Spec 07 §4.2).
#[derive(Debug, Clone)]
pub struct PendingOpenExtends {
    inner: BoundedFrnMap<PendingOpenExtend>,
}

impl Default for PendingOpenExtends {
    fn default() -> Self {
        Self::with_capacity(MAX_PENDING_OPEN_EXTENDS)
    }
}

impl PendingOpenExtends {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: BoundedFrnMap::with_capacity(capacity, 256),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn insert(&mut self, item: PendingOpenExtend) {
        let key = item.frn48 & FRN48_MASK;
        self.inner
            .insert(key, PendingOpenExtend { frn48: key, ..item });
    }

    pub fn remove(&mut self, frn48: u64) -> Option<PendingOpenExtend> {
        self.inner.remove(frn48)
    }

    pub fn snapshot(&self) -> Vec<PendingOpenExtend> {
        self.inner.values_copied()
    }
}

#[cfg(test)]
mod tests {
    use core_mft::{
        build_tree_from_mft, DataStream, FileNameAttr, FileNameNamespace, FileReference, MftRecord,
        FILE_ATTR_DIRECTORY,
    };

    use super::*;

    fn make_synthetic_tree(num_dirs: usize, files_per_dir: usize) -> DirectoryTree {
        let mut records = Vec::with_capacity(1 + num_dirs * (1 + files_per_dir));
        records.push(MftRecord {
            frn: FRN_ROOT_DIR,
            sequence_number: 1,
            is_directory: true,
            is_meta: false,
            file_attributes: FILE_ATTR_DIRECTORY,
            created_time: 0,
            modified_time: 0,
            hard_link_count: 1,
            reparse_tag: None,
            names: vec![FileNameAttr {
                parent_ref: FileReference::from_parts(FRN_ROOT_DIR, 1),
                created_time: 0,
                modified_time: 0,
                mft_modified_time: 0,
                accessed_time: 0,
                allocated_size: 0,
                real_size: 0,
                flags: FILE_ATTR_DIRECTORY,
                reparse_value: 0,
                namespace: FileNameNamespace::Win32,
                name: ".".to_string(),
            }],
            streams: Vec::new(),
            allocated_size: 0,
            logical_size: 0,
            is_compressed_or_sparse: false,
            merged_extension_count: 0,
        });

        let mut next_frn: u64 = 100;
        for d in 0..num_dirs {
            let dir_frn = next_frn;
            next_frn += 1;
            records.push(MftRecord {
                frn: dir_frn,
                sequence_number: 1,
                is_directory: true,
                is_meta: false,
                file_attributes: FILE_ATTR_DIRECTORY,
                created_time: 0,
                modified_time: 0,
                hard_link_count: 1,
                reparse_tag: None,
                names: vec![FileNameAttr {
                    parent_ref: FileReference::from_parts(FRN_ROOT_DIR, 1),
                    created_time: 0,
                    modified_time: 0,
                    mft_modified_time: 0,
                    accessed_time: 0,
                    allocated_size: 0,
                    real_size: 0,
                    flags: FILE_ATTR_DIRECTORY,
                    reparse_value: 0,
                    namespace: FileNameNamespace::Win32,
                    name: format!("dir_{d:06}"),
                }],
                streams: Vec::new(),
                allocated_size: 0,
                logical_size: 0,
                is_compressed_or_sparse: false,
                merged_extension_count: 0,
            });

            for f in 0..files_per_dir {
                let file_frn = next_frn;
                next_frn += 1;
                let sz = if f == 0 && d % 100 == 0 {
                    12 * 1024 * 1024
                } else {
                    4096
                };
                records.push(MftRecord {
                    frn: file_frn,
                    sequence_number: 1,
                    is_directory: false,
                    is_meta: false,
                    file_attributes: 0x20,
                    created_time: 0,
                    modified_time: 0,
                    hard_link_count: 1,
                    reparse_tag: None,
                    names: vec![FileNameAttr {
                        parent_ref: FileReference::from_parts(dir_frn, 1),
                        created_time: 0,
                        modified_time: 0,
                        mft_modified_time: 0,
                        accessed_time: 0,
                        allocated_size: sz,
                        real_size: sz,
                        flags: 0x20,
                        reparse_value: 0,
                        namespace: FileNameNamespace::Win32,
                        name: format!("file_{d}_{f}.dat"),
                    }],
                    streams: vec![DataStream {
                        name: String::new(),
                        is_resident: false,
                        is_compressed: false,
                        is_sparse: false,
                        compression_unit: 0,
                        allocated_size: sz,
                        logical_size: sz,
                    }],
                    allocated_size: sz,
                    logical_size: sz,
                    is_compressed_or_sparse: false,
                    merged_extension_count: 0,
                });
            }
        }

        build_tree_from_mft("C:", &records).unwrap()
    }

    #[test]
    fn compact_topology_and_cold_index_roundtrip_and_bubble() {
        let tmp = std::env::temp_dir().join(format!(
            "diskpulse_mem_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let cold_paths = VolumeColdCachePaths::for_volume(&tmp, "C:").unwrap();

        let tree = make_synthetic_tree(200, 5); // 1,201 nodes
        let (mut topo, large) =
            build_compact_topology_and_cold_index(&tree, Some(&cold_paths)).unwrap();
        assert_eq!(topo.dir_count(), 201);
        assert_eq!(large.len(), 2); // d=0 and d=100 have 12 MiB file
        assert!(cold_paths.frn_idx.is_file());
        assert!(cold_paths.tree_dpt1.is_file());

        // Pick directory 0 (FRN 100) and its first file (FRN 101, 12 MiB)
        let entry = read_cold_frn_entry(&cold_paths.frn_idx, 101)
            .unwrap()
            .expect("FRN 101 must exist in cold index");
        assert_eq!(entry.parent_frn48, 100);
        assert_eq!(entry.allocated_bytes, 12 * 1024 * 1024);

        let before_root = topo.root().unwrap().allocated_bytes;
        assert!(topo.bubble_delta(100, 8192, 8192, 1, 0));
        assert_eq!(topo.root().unwrap().allocated_bytes, before_root + 8192);
        assert_eq!(topo.get_by_frn(100).unwrap().file_count, 6);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn hot_frn_cache_bounds_capacity_at_32768() {
        let mut cache = HotFrnSizeCache::with_capacity(4);
        for i in 1..=6u64 {
            cache.insert(
                i,
                HotFrnEntry {
                    parent_frn48: FRN_ROOT_DIR,
                    allocated_bytes: i * 1024,
                    logical_bytes: i * 1024,
                    flags: 0,
                },
            );
        }
        assert_eq!(cache.len(), 4);
        assert!(cache.get(1).is_none());
        assert!(cache.get(2).is_none());
        assert_eq!(cache.get(6).unwrap().allocated_bytes, 6 * 1024);
    }

    #[test]
    fn compact_topology_supports_insert_move_reparse_and_remove_subtree() {
        let tree = make_synthetic_tree(2, 2);
        let (mut topo, _) = build_compact_topology_and_cold_index(&tree, None).unwrap();
        let initial_dirs = topo.dir_count();
        assert_eq!(initial_dirs, 3); // root(5), dir0(100), dir1(103)

        // Insert new dir 200 under 100
        assert!(topo.insert_dir(200, 100, 0));
        assert_eq!(topo.dir_count(), 4);
        assert_eq!(topo.get_by_frn(100).unwrap().dir_count, 1);
        assert_eq!(topo.root().unwrap().dir_count, 3);

        // Add file bytes inside 200 and move 200 under 103
        assert!(topo.bubble_delta(200, 8192, 8192, 1, 0));
        assert!(topo.move_dir(200, 103));
        assert_eq!(topo.get_by_frn(100).unwrap().dir_count, 0);
        assert_eq!(topo.get_by_frn(103).unwrap().dir_count, 1);
        assert_eq!(topo.get_by_frn(103).unwrap().allocated_bytes, 16384);

        // Remove 200 subtree
        let removed = topo.remove_dir_subtree(200).unwrap();
        assert_eq!(removed, (8192, 8192, 1, 1));
        assert!(topo.get_by_frn(200).is_none());
        assert_eq!(topo.get_by_frn(103).unwrap().dir_count, 0);
        assert_eq!(topo.dir_count(), 3);
    }

    #[test]
    fn usn_op_log_coalesces_upserts_and_pending_open_extends_bounds_fifo() {
        let mut log = UsnOpLog::new();
        for sz in [4096u64, 8192, 16384] {
            log.record_upsert(UsnTreePatchOp::UpsertNode {
                frn48: 555,
                parent_frn48: FRN_ROOT_DIR,
                name: "big.bin".to_string(),
                is_dir: false,
                is_meta: false,
                is_reparse_point: false,
                reparse_tag: None,
                is_cloud_placeholder: false,
                is_compressed_or_sparse: false,
                is_hardlink_duplicate: false,
                hard_link_count: 1,
                file_attributes: 0x20,
                modified_time_ms: 100,
                allocated_bytes: sz,
                logical_bytes: sz,
            });
        }
        assert_eq!(log.len(), 1);
        assert_eq!(log.total_events(), 3);
        assert_eq!(
            log.lookup_file_override(555),
            Some(UncompactedFileState::Upserted(HotFrnEntry {
                parent_frn48: FRN_ROOT_DIR,
                allocated_bytes: 16384,
                logical_bytes: 16384,
                flags: 0,
            }))
        );
        log.record_delete(555);
        assert_eq!(
            log.lookup_file_override(555),
            Some(UncompactedFileState::Deleted)
        );

        let mut pending = PendingOpenExtends::with_capacity(2);
        pending.insert(PendingOpenExtend {
            frn48: 1,
            raw_frn64: 1,
            parent_frn48: FRN_ROOT_DIR,
        });
        pending.insert(PendingOpenExtend {
            frn48: 2,
            raw_frn64: 2,
            parent_frn48: FRN_ROOT_DIR,
        });
        pending.insert(PendingOpenExtend {
            frn48: 3,
            raw_frn64: 3,
            parent_frn48: FRN_ROOT_DIR,
        });
        assert_eq!(pending.len(), 2);
        assert!(pending.remove(1).is_none());
        assert!(pending.remove(2).is_some());
    }

    #[test]
    fn bounded_frn_queues_prevent_unbounded_order_growth_and_stale_eviction() {
        // 1. Repeated insert/remove churn below capacity must bound internal queue length.
        let mut pending = PendingOpenExtends::with_capacity(8);
        for i in 1..=2_000u64 {
            pending.insert(PendingOpenExtend {
                frn48: i,
                raw_frn64: i,
                parent_frn48: FRN_ROOT_DIR,
            });
            assert!(pending.remove(i).is_some());
        }
        assert!(pending.is_empty());
        assert_eq!(pending.inner.queue_len(), 0);

        // Keep 1 active item while churning others: queue_len must stay bounded <= 2 * cap.
        pending.insert(PendingOpenExtend {
            frn48: 9_999,
            raw_frn64: 9_999,
            parent_frn48: FRN_ROOT_DIR,
        });
        for i in 1..=2_000u64 {
            pending.insert(PendingOpenExtend {
                frn48: i,
                raw_frn64: i,
                parent_frn48: FRN_ROOT_DIR,
            });
            let _ = pending.remove(i);
        }
        assert_eq!(pending.len(), 1);
        assert!(pending.inner.queue_len() <= 64);

        // 2. Re-inserting a previously removed FRN must NOT be evicted early by its stale queue entry!
        let mut cache = HotFrnSizeCache::with_capacity(2);
        let mk = |sz: u64| HotFrnEntry {
            parent_frn48: FRN_ROOT_DIR,
            allocated_bytes: sz,
            logical_bytes: sz,
            flags: 0,
        };
        cache.insert(10, mk(100));
        cache.remove(10);
        cache.insert(20, mk(200));
        cache.insert(10, mk(300)); // re-inserted AFTER 20
        cache.insert(30, mk(400)); // triggers eviction -> must evict 20, keeping 10 and 30!
        assert_eq!(cache.get(10).map(|e| e.allocated_bytes), Some(300));
        assert!(cache.get(20).is_none());
        assert_eq!(cache.get(30).map(|e| e.allocated_bytes), Some(400));
    }

    #[test]
    fn rev_r3_001_remove_subtree_and_clear_reparse_collect_descendants_after_target_idx() {
        // Parent (index 1) has child (index 2) and grandchild (index 3) where descendant indices > target_idx.
        let mut topo = CompactDirTopology::from_directory_tree(&make_synthetic_tree(0, 0));
        topo.insert_dir(10, FRN_ROOT_DIR, 0); // target_idx = 1
        topo.insert_dir(11, 10, 0); // child_idx = 2 (> 1)
        topo.insert_dir(12, 11, 0); // grandchild_idx = 3 (> 1)
        topo.insert_dir(20, FRN_ROOT_DIR, 0); // unrelated sibling = 4
        topo.insert_dir(21, 20, 0); // sibling child = 5
        topo.bubble_delta(12, 4096, 4096, 2, 0);
        topo.bubble_delta(21, 8192, 8192, 1, 0);

        let removed = topo.remove_dir_subtree(10).expect("remove subtree 10");
        assert_eq!(removed.0, 4096);
        assert_eq!(removed.2, 2);
        assert_eq!(removed.3, 3); // 10, 11, 12
        assert!(topo.get_by_frn(10).is_none());
        assert!(
            topo.get_by_frn(11).is_none(),
            "child dir must be removed from frn_index"
        );
        assert!(
            topo.get_by_frn(12).is_none(),
            "grandchild dir must be removed from frn_index"
        );
        assert!(
            topo.get_by_frn(20).is_some(),
            "unrelated sibling must survive"
        );
        assert!(
            topo.get_by_frn(21).is_some(),
            "unrelated sibling child must survive"
        );
        assert_eq!(topo.root().unwrap().allocated_bytes, 8192);
        assert_eq!(topo.root().unwrap().file_count, 1);
        assert_eq!(topo.root().unwrap().dir_count, 2);

        // Also test clear_dir_children_and_mark_reparse when target_idx < descendant indices.
        let cleared = topo
            .clear_dir_children_and_mark_reparse(20)
            .expect("clear reparse 20");
        assert_eq!(cleared.0, 8192);
        assert_eq!(cleared.3, 1);
        assert!(topo.get_by_frn(20).is_some());
        assert!(
            topo.get_by_frn(21).is_none(),
            "descendant dir under reparse target must be removed"
        );
        assert_eq!(topo.root().unwrap().allocated_bytes, 0);
        assert_eq!(topo.root().unwrap().file_count, 0);
        assert_eq!(topo.root().unwrap().dir_count, 1);
    }

    #[test]
    fn p2_02_compact_topology_reuses_removed_slots_and_p1_05_p2_03_cold_cache_generation() {
        // 1. P2-02: Repeated directory create/delete churn reuses freed slots without growing `entries`.
        let mut topo = CompactDirTopology::from_directory_tree(&make_synthetic_tree(0, 0));
        assert!(topo.insert_dir(100, FRN_ROOT_DIR, 0));
        let cap_after_first = topo.entries.len();
        for round in 0..100u64 {
            let frn = 100 + round;
            assert!(topo.remove_dir_subtree(frn).is_some());
            assert_eq!(topo.free_slot_count(), 1);
            assert!(topo.insert_dir(frn + 1, FRN_ROOT_DIR, 0));
            assert_eq!(topo.free_slot_count(), 0);
            assert_eq!(
                topo.entries.len(),
                cap_after_first,
                "entries vector must reuse freed slot instead of growing unboundedly"
            );
        }

        // 2. P1-05 + P2-03: Generation cold cache stores independent logical_bytes and rejects
        //    corrupted/torn generation files on verification.
        let tmp = std::env::temp_dir().join(format!(
            "diskpulse_gen_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let cold_paths = VolumeColdCachePaths::for_volume(&tmp, "C:").unwrap();

        let mut records = vec![
            MftRecord {
                frn: FRN_ROOT_DIR,
                sequence_number: 1,
                is_directory: true,
                is_meta: false,
                file_attributes: 0x10,
                reparse_tag: None,
                created_time: 100,
                modified_time: 100,
                hard_link_count: 1,
                names: vec![FileNameAttr {
                    parent_ref: FileReference::from_parts(FRN_ROOT_DIR, 1),
                    created_time: 100,
                    modified_time: 100,
                    mft_modified_time: 100,
                    accessed_time: 100,
                    allocated_size: 0,
                    real_size: 0,
                    flags: 0x10,
                    reparse_value: 0,
                    name: ".".to_string(),
                    namespace: FileNameNamespace::Win32,
                }],
                streams: Vec::new(),
                allocated_size: 0,
                logical_size: 0,
                is_compressed_or_sparse: false,
                merged_extension_count: 0,
            },
            MftRecord {
                frn: 777,
                sequence_number: 1,
                is_directory: false,
                is_meta: false,
                file_attributes: 0x0220, // SPARSE
                reparse_tag: None,
                created_time: 100,
                modified_time: 100,
                hard_link_count: 1,
                names: vec![FileNameAttr {
                    parent_ref: FileReference::from_parts(FRN_ROOT_DIR, 1),
                    created_time: 100,
                    modified_time: 100,
                    mft_modified_time: 100,
                    accessed_time: 100,
                    allocated_size: 4 * 1024 * 1024,
                    real_size: 64 * 1024 * 1024,
                    flags: 0x0220,
                    reparse_value: 0,
                    name: "sparse.vhdx".to_string(),
                    namespace: FileNameNamespace::Win32,
                }],
                streams: vec![DataStream {
                    name: String::new(),
                    is_resident: false,
                    is_compressed: false,
                    is_sparse: true,
                    compression_unit: 0,
                    allocated_size: 4 * 1024 * 1024,
                    logical_size: 64 * 1024 * 1024,
                }],
                allocated_size: 4 * 1024 * 1024,
                logical_size: 64 * 1024 * 1024,
                is_compressed_or_sparse: true,
                merged_extension_count: 0,
            },
        ];
        let tree = build_tree_from_mft("C:", &records).unwrap();
        records.clear();

        let (_, _, receipt) =
            build_compact_topology_and_generation_cold_index(&tree, &cold_paths, 1).unwrap();
        let entry = read_cold_frn_entry(&receipt.frn_idx_path, 777)
            .unwrap()
            .expect("sparse FRN 777 must exist");
        assert_eq!(entry.allocated_bytes, 4 * 1024 * 1024);
        assert_eq!(
            entry.logical_bytes,
            64 * 1024 * 1024,
            "cold FRN index must preserve independent logical_bytes for sparse files"
        );

        let meta = CachedVolumeMeta {
            volume: "C:".to_string(),
            journal_id: Some(1),
            next_usn: Some(100),
            summary: None,
            saved_at_ms: 1000,
            generation: receipt.generation,
            frn_cold_entry_bytes: FRN_COLD_ENTRY_BYTES,
            frn_idx_len: receipt.frn_idx_len,
            frn_idx_hash: receipt.frn_idx_hash,
            tree_dpt1_len: receipt.tree_dpt1_len,
            tree_dpt1_hash: receipt.tree_dpt1_hash,
        };
        assert!(verify_cold_cache_generation(&cold_paths, &meta).is_some());

        // Simulate torn write / tampering on frn_idx -> verification MUST reject!
        let mut bad_bytes = fs::read(&receipt.frn_idx_path).unwrap();
        bad_bytes[0] ^= 0xFF;
        fs::write(&receipt.frn_idx_path, &bad_bytes).unwrap();
        assert!(
            verify_cold_cache_generation(&cold_paths, &meta).is_none(),
            "torn/corrupted generation file MUST be rejected"
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
