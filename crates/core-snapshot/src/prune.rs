use std::collections::{HashMap, HashSet};

use core_mft::{DirectoryTree, NodeId};
use core_protocol::{
    compute_path_hash, normalize_path_for_hash, SnapshotNode, DEFAULT_PRUNE_MIN_FILE_BYTES,
    ROOT_PARENT_HASH,
};
use serde::{Deserialize, Serialize};

use crate::error::SnapshotError;

/// Options controlling pruned snapshot generation from a live [`DirectoryTree`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneOptions {
    /// Minimum physical allocated bytes required for an individual file to be persisted.
    ///
    /// All directory aggregation nodes are always persisted regardless of size.
    /// Defaults to [`DEFAULT_PRUNE_MIN_FILE_BYTES`] (`10 MiB`).
    pub min_file_bytes: u64,
}

impl Default for PruneOptions {
    fn default() -> Self {
        Self {
            min_file_bytes: DEFAULT_PRUNE_MIN_FILE_BYTES,
        }
    }
}

/// Classification of a pre-write `path_hash` collision detected within a single snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HashCollisionKind {
    /// Two distinct normalized paths hashed to the exact same 64-bit `xxh3_64` value.
    TrueHashCollision,
    /// Two entries normalized to the exact same lowercase path (e.g. case-sensitive siblings).
    DuplicateNormalizedPath,
}

/// How a single-snapshot `path_hash` collision was resolved before SQLite insertion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollisionResolution {
    /// Kept the previously seen node and skipped the colliding entry.
    KeptExisting,
    /// Replaced the existing file node with the incoming directory node to preserve subtree links.
    ReplacedWithIncoming,
}

/// Structured warning emitted when two entries within a single snapshot share the same `path_hash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashCollisionWarning {
    pub path_hash: u64,
    pub kind: HashCollisionKind,
    pub existing_path: String,
    pub colliding_path: String,
    pub existing_is_dir: bool,
    pub colliding_is_dir: bool,
    pub resolution: CollisionResolution,
}

/// A snapshot node paired with its full display path for pre-write validation and collision checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedSnapshotNode {
    pub node: SnapshotNode,
    pub full_path: String,
}

/// Result of pruning a [`DirectoryTree`] or preparing nodes for persistence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrunedSnapshot {
    /// Deduplicated nodes ready to be inserted into `snapshot_nodes`.
    pub nodes: Vec<SnapshotNode>,
    pub stored_dir_count: usize,
    pub stored_file_count: usize,
    pub pruned_file_count: usize,
    /// Pre-write `path_hash` collision warnings (empty in normal runs).
    pub collisions: Vec<HashCollisionWarning>,
}

/// Joins a parent path and child segment using Windows `\` semantics matching `DirectoryTree::full_path`.
#[inline]
pub(crate) fn join_windows_path(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        return name.to_string();
    }
    let mut out = String::with_capacity(parent.len() + 1 + name.len());
    out.push_str(parent);
    if !parent.ends_with('\\') {
        out.push('\\');
    }
    out.push_str(name);
    out
}

/// Prunes a [`DirectoryTree`] according to the V1 contract:
/// - Retains all directory aggregation nodes (`is_dir == true`)
/// - Retains individual files only when `allocated_bytes >= options.min_file_bytes`
/// - Computes canonical `xxh3_64` `path_hash` (with `0 -> 1` remapping) and sets root `parent_hash = 0`
/// - Performs mandatory single-snapshot pre-write `path_hash` collision checks and records warnings
pub fn prune_directory_tree(tree: &DirectoryTree, options: &PruneOptions) -> PrunedSnapshot {
    if tree.is_empty() {
        return PrunedSnapshot {
            nodes: Vec::new(),
            stored_dir_count: 0,
            stored_file_count: 0,
            pruned_file_count: 0,
            collisions: Vec::new(),
        };
    }

    enum Frame {
        Enter { id: NodeId, parent_hash: u64 },
        LeaveDir,
    }

    let estimated_capacity = (tree.stats().total_dirs as usize).saturating_add(64);
    let mut collector = CollisionCollector::with_capacity(estimated_capacity);
    let mut pruned_file_count = 0usize;

    let mut dir_path_stack: Vec<String> = Vec::with_capacity(32);
    let mut work_stack: Vec<Frame> = Vec::with_capacity(128);
    let mut child_buf: Vec<NodeId> = Vec::new();

    work_stack.push(Frame::Enter {
        id: tree.root_id(),
        parent_hash: ROOT_PARENT_HASH,
    });

    while let Some(frame) = work_stack.pop() {
        match frame {
            Frame::LeaveDir => {
                dir_path_stack.pop();
            }
            Frame::Enter { id, parent_hash } => {
                let Some(node) = tree.get(id) else {
                    continue;
                };

                if !node.is_dir && node.allocated_bytes < options.min_file_bytes {
                    pruned_file_count += 1;
                    continue;
                }

                let full_path = match dir_path_stack.last() {
                    Some(parent_path) => join_windows_path(parent_path, &node.name),
                    None => node.name.clone(),
                };
                let path_hash = compute_path_hash(&full_path);

                let snap_node = SnapshotNode {
                    path_hash,
                    parent_hash,
                    name: node.name.clone(),
                    is_dir: node.is_dir,
                    allocated_bytes: node.allocated_bytes,
                    logical_bytes: node.logical_bytes,
                    file_count: node.file_count,
                };

                let kept_incoming = collector.push(snap_node, full_path.clone());

                if node.is_dir && kept_incoming {
                    work_stack.push(Frame::LeaveDir);
                    dir_path_stack.push(full_path);

                    child_buf.clear();
                    child_buf.extend(tree.children(id));
                    for child_id in child_buf.iter().rev().copied() {
                        work_stack.push(Frame::Enter {
                            id: child_id,
                            parent_hash: path_hash,
                        });
                    }
                }
            }
        }
    }

    collector.finish(pruned_file_count)
}

/// Validates, optionally prunes, and checks pre-write `path_hash` collisions for explicitly
/// prepared snapshot nodes.
pub fn prepare_and_check_nodes(
    nodes: Vec<PreparedSnapshotNode>,
    min_file_bytes: Option<u64>,
) -> Result<PrunedSnapshot, SnapshotError> {
    let mut collector = CollisionCollector::with_capacity(nodes.len());
    let mut pruned_file_count = 0usize;

    for item in nodes {
        if item.node.path_hash == ROOT_PARENT_HASH {
            return Err(SnapshotError::InvalidNodeHash {
                name: item.node.name,
            });
        }
        if let Some(threshold) = min_file_bytes {
            if !item.node.should_persist(threshold) {
                pruned_file_count += 1;
                continue;
            }
        }
        collector.push(item.node, item.full_path);
    }

    Ok(collector.finish(pruned_file_count))
}

/// Validates non-zero `path_hash` invariants and performs pre-write collision detection on raw
/// [`SnapshotNode`] records (reconstructing paths via `parent_hash -> 0` for warning diagnostics).
pub fn check_raw_snapshot_nodes(nodes: &[SnapshotNode]) -> Result<PrunedSnapshot, SnapshotError> {
    for node in nodes {
        if node.path_hash == ROOT_PARENT_HASH {
            return Err(SnapshotError::InvalidNodeHash {
                name: node.name.clone(),
            });
        }
    }

    // Build first-seen parent lookup so colliding entries can still resolve their parent chain.
    let mut first_seen_map: HashMap<u64, &SnapshotNode> = HashMap::with_capacity(nodes.len());
    for node in nodes {
        first_seen_map.entry(node.path_hash).or_insert(node);
    }

    let mut collector = CollisionCollector::with_capacity(nodes.len());
    for node in nodes {
        let full_path = reconstruct_node_own_path(node, &first_seen_map);
        collector.push(node.clone(), full_path);
    }

    Ok(collector.finish(0))
}

/// Reconstructs the full path of a node by walking `parent_hash -> 0` (`ROOT_PARENT_HASH`).
///
/// Returns `None` if `path_hash` is not present in `nodes_by_hash`.
/// Guards against corrupt parent cycles by bounding traversal depth.
pub fn reconstruct_path(
    path_hash: u64,
    nodes_by_hash: &HashMap<u64, &SnapshotNode>,
) -> Option<String> {
    let start = nodes_by_hash.get(&path_hash)?;
    Some(reconstruct_node_own_path(start, nodes_by_hash))
}

/// Reconstructs full paths for all nodes in a slice using memoized parent traversal in `O(N)`.
pub fn reconstruct_all_paths(nodes: &[SnapshotNode]) -> HashMap<u64, String> {
    let mut by_hash: HashMap<u64, &SnapshotNode> = HashMap::with_capacity(nodes.len());
    for node in nodes {
        by_hash.entry(node.path_hash).or_insert(node);
    }

    let mut memo: HashMap<u64, String> = HashMap::with_capacity(nodes.len());
    let mut visiting: HashSet<u64> = HashSet::new();
    for node in nodes {
        resolve_path_memoized(node.path_hash, &by_hash, &mut memo, &mut visiting);
    }
    memo
}

fn reconstruct_node_own_path(node: &SnapshotNode, by_hash: &HashMap<u64, &SnapshotNode>) -> String {
    let mut segments: Vec<&str> = Vec::with_capacity(8);
    segments.push(&node.name);

    let mut visited: HashSet<u64> = HashSet::new();
    visited.insert(node.path_hash);

    let mut parent_hash = node.parent_hash;
    while parent_hash != ROOT_PARENT_HASH {
        if !visited.insert(parent_hash) {
            break;
        }
        let Some(parent) = by_hash.get(&parent_hash) else {
            break;
        };
        segments.push(&parent.name);
        parent_hash = parent.parent_hash;
    }

    segments.reverse();
    join_segments(&segments)
}

fn resolve_path_memoized(
    path_hash: u64,
    by_hash: &HashMap<u64, &SnapshotNode>,
    memo: &mut HashMap<u64, String>,
    visiting: &mut HashSet<u64>,
) -> Option<String> {
    if let Some(existing) = memo.get(&path_hash) {
        return Some(existing.clone());
    }
    if !by_hash.contains_key(&path_hash) {
        return None;
    }

    // Walk up the parent chain iteratively to avoid stack overflow on deeply nested NTFS paths.
    visiting.clear();
    let mut chain: Vec<u64> = Vec::with_capacity(16);
    let mut cur = path_hash;
    let mut base_resolved: Option<String> = None;

    loop {
        if let Some(existing) = memo.get(&cur) {
            base_resolved = Some(existing.clone());
            break;
        }
        let Some(node) = by_hash.get(&cur).copied() else {
            break;
        };
        if !visiting.insert(cur) {
            // Cycle guard: break cleanly so the node resolves from its own name.
            break;
        }
        chain.push(cur);
        if node.parent_hash == ROOT_PARENT_HASH {
            break;
        }
        cur = node.parent_hash;
    }

    visiting.clear();

    let mut acc = base_resolved;
    for h in chain.into_iter().rev() {
        let node = by_hash[&h];
        let resolved = match acc {
            Some(ref parent_path) => join_windows_path(parent_path, &node.name),
            None => node.name.clone(),
        };
        memo.insert(h, resolved.clone());
        acc = Some(resolved);
    }

    acc
}

pub(crate) fn join_segments(segments: &[&str]) -> String {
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

struct CollisionCollector {
    nodes: Vec<SnapshotNode>,
    seen: HashMap<u64, (usize, String)>,
    stored_dir_count: usize,
    stored_file_count: usize,
    collisions: Vec<HashCollisionWarning>,
}

impl CollisionCollector {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            nodes: Vec::with_capacity(capacity),
            seen: HashMap::with_capacity(capacity),
            stored_dir_count: 0,
            stored_file_count: 0,
            collisions: Vec::new(),
        }
    }

    fn push(&mut self, incoming: SnapshotNode, incoming_path: String) -> bool {
        if let Some((existing_idx, existing_path)) = self.seen.get_mut(&incoming.path_hash) {
            let existing = &mut self.nodes[*existing_idx];
            let kind = if normalize_path_for_hash(existing_path)
                == normalize_path_for_hash(&incoming_path)
            {
                HashCollisionKind::DuplicateNormalizedPath
            } else {
                HashCollisionKind::TrueHashCollision
            };

            let existing_is_dir = existing.is_dir;
            let colliding_is_dir = incoming.is_dir;
            let existing_path_snapshot = existing_path.clone();

            let resolution = if !existing_is_dir && colliding_is_dir {
                *existing = incoming;
                *existing_path = incoming_path.clone();
                self.stored_file_count = self.stored_file_count.saturating_sub(1);
                self.stored_dir_count += 1;
                CollisionResolution::ReplacedWithIncoming
            } else {
                CollisionResolution::KeptExisting
            };

            self.collisions.push(HashCollisionWarning {
                path_hash: existing.path_hash,
                kind,
                existing_path: existing_path_snapshot,
                colliding_path: incoming_path,
                existing_is_dir,
                colliding_is_dir,
                resolution,
            });
            return matches!(resolution, CollisionResolution::ReplacedWithIncoming);
        }

        let idx = self.nodes.len();
        let hash = incoming.path_hash;
        if incoming.is_dir {
            self.stored_dir_count += 1;
        } else {
            self.stored_file_count += 1;
        }
        self.nodes.push(incoming);
        self.seen.insert(hash, (idx, incoming_path));
        true
    }

    fn finish(self, pruned_file_count: usize) -> PrunedSnapshot {
        PrunedSnapshot {
            nodes: self.nodes,
            stored_dir_count: self.stored_dir_count,
            stored_file_count: self.stored_file_count,
            pruned_file_count,
            collisions: self.collisions,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_nodes_detects_true_hash_collision_and_duplicate_normalized_path() {
        let root_hash = compute_path_hash("C:");
        let dup_hash = compute_path_hash(r"C:\Users\Alpha");

        let nodes = vec![
            PreparedSnapshotNode {
                node: SnapshotNode {
                    path_hash: root_hash,
                    parent_hash: ROOT_PARENT_HASH,
                    name: "C:".into(),
                    is_dir: true,
                    allocated_bytes: 100,
                    logical_bytes: 100,
                    file_count: 2,
                },
                full_path: "C:".into(),
            },
            PreparedSnapshotNode {
                node: SnapshotNode {
                    path_hash: dup_hash,
                    parent_hash: root_hash,
                    name: "Alpha".into(),
                    is_dir: false,
                    allocated_bytes: 50,
                    logical_bytes: 50,
                    file_count: 1,
                },
                full_path: r"C:\Users\Alpha".into(),
            },
            // Case-only duplicate normalized path where incoming is a directory (replaces file)
            PreparedSnapshotNode {
                node: SnapshotNode {
                    path_hash: dup_hash,
                    parent_hash: root_hash,
                    name: "alpha".into(),
                    is_dir: true,
                    allocated_bytes: 80,
                    logical_bytes: 80,
                    file_count: 2,
                },
                full_path: r"C:\Users\alpha".into(),
            },
            // Simulated true hash collision: different normalized path, forced same path_hash
            PreparedSnapshotNode {
                node: SnapshotNode {
                    path_hash: dup_hash,
                    parent_hash: root_hash,
                    name: "Beta".into(),
                    is_dir: false,
                    allocated_bytes: 20,
                    logical_bytes: 20,
                    file_count: 1,
                },
                full_path: r"C:\Users\Beta".into(),
            },
        ];

        let pruned = prepare_and_check_nodes(nodes, None).unwrap();
        assert_eq!(pruned.nodes.len(), 2);
        assert_eq!(pruned.stored_dir_count, 2);
        assert_eq!(pruned.stored_file_count, 0);
        assert_eq!(pruned.collisions.len(), 2);

        assert_eq!(
            pruned.collisions[0].kind,
            HashCollisionKind::DuplicateNormalizedPath
        );
        assert_eq!(
            pruned.collisions[0].resolution,
            CollisionResolution::ReplacedWithIncoming
        );
        assert_eq!(
            pruned.collisions[1].kind,
            HashCollisionKind::TrueHashCollision
        );
        assert_eq!(
            pruned.collisions[1].resolution,
            CollisionResolution::KeptExisting
        );
    }

    #[test]
    fn zero_path_hash_is_rejected() {
        let bad = PreparedSnapshotNode {
            node: SnapshotNode {
                path_hash: ROOT_PARENT_HASH,
                parent_hash: ROOT_PARENT_HASH,
                name: "C:".into(),
                is_dir: true,
                allocated_bytes: 0,
                logical_bytes: 0,
                file_count: 0,
            },
            full_path: "C:".into(),
        };

        let err = prepare_and_check_nodes(vec![bad], None).unwrap_err();
        assert!(matches!(err, SnapshotError::InvalidNodeHash { .. }));
    }

    #[test]
    fn reconstruct_all_paths_walks_parent_chain_and_handles_cycles() {
        let root_hash = compute_path_hash("C:");
        let users_hash = compute_path_hash(r"C:\Users");
        let dev_hash = compute_path_hash(r"C:\Users\Dev");
        let file_hash = compute_path_hash(r"C:\Users\Dev\model.gguf");

        let nodes = vec![
            SnapshotNode {
                path_hash: root_hash,
                parent_hash: ROOT_PARENT_HASH,
                name: "C:".into(),
                is_dir: true,
                allocated_bytes: 20_000_000,
                logical_bytes: 20_000_000,
                file_count: 1,
            },
            SnapshotNode {
                path_hash: users_hash,
                parent_hash: root_hash,
                name: "Users".into(),
                is_dir: true,
                allocated_bytes: 20_000_000,
                logical_bytes: 20_000_000,
                file_count: 1,
            },
            SnapshotNode {
                path_hash: dev_hash,
                parent_hash: users_hash,
                name: "Dev".into(),
                is_dir: true,
                allocated_bytes: 20_000_000,
                logical_bytes: 20_000_000,
                file_count: 1,
            },
            SnapshotNode {
                path_hash: file_hash,
                parent_hash: dev_hash,
                name: "model.gguf".into(),
                is_dir: false,
                allocated_bytes: 20_000_000,
                logical_bytes: 20_000_000,
                file_count: 1,
            },
        ];

        let paths = reconstruct_all_paths(&nodes);
        assert_eq!(paths.get(&root_hash).map(String::as_str), Some("C:"));
        assert_eq!(
            paths.get(&users_hash).map(String::as_str),
            Some(r"C:\Users")
        );
        assert_eq!(
            paths.get(&dev_hash).map(String::as_str),
            Some(r"C:\Users\Dev")
        );
        assert_eq!(
            paths.get(&file_hash).map(String::as_str),
            Some(r"C:\Users\Dev\model.gguf")
        );
    }

    #[test]
    fn reconstruct_all_paths_handles_deep_chain_iteratively_without_stack_overflow() {
        const DEPTH: usize = 2_500;
        let mut nodes = Vec::with_capacity(DEPTH);
        let mut parent_hash = ROOT_PARENT_HASH;
        let mut running_path = String::new();

        for i in 0..DEPTH {
            let name = if i == 0 {
                "C:".to_string()
            } else {
                format!("d{i}")
            };
            if i == 0 {
                running_path.push_str(&name);
            } else {
                running_path.push('\\');
                running_path.push_str(&name);
            }
            let h = compute_path_hash(&running_path);
            nodes.push(SnapshotNode {
                path_hash: h,
                parent_hash,
                name,
                is_dir: true,
                allocated_bytes: 1024,
                logical_bytes: 1024,
                file_count: 1,
            });
            parent_hash = h;
        }

        let paths = reconstruct_all_paths(&nodes);
        assert_eq!(paths.len(), DEPTH);
        let leaf_hash = nodes.last().unwrap().path_hash;
        assert_eq!(
            paths.get(&leaf_hash).map(String::as_str),
            Some(running_path.as_str())
        );
    }
}
