//! Compact little-endian `BinaryTreeV1` wire encoder and strictly validated decoder for
//! transporting million-node [`DirectoryTree`] arenas over the local Named Pipe IPC channel.

use core_protocol::ScanMode;

use crate::error::MftError;
use crate::tree::{DirectoryTree, NodeId, TreeNode, TreeStats};

/// 4-byte magic prefix for `BinaryTreeV1` payloads.
pub const BINARY_TREE_V1_MAGIC: [u8; 4] = *b"DPT1";
/// Wire format version for `BinaryTreeV1`.
pub const BINARY_TREE_V1_VERSION: u16 = 1;
/// Hard upper bound on decoded arena node count (prevents unbounded allocations).
pub const MAX_BINARY_TREE_NODES: u32 = 20_000_000;

const NONE_NODE_INDEX: u32 = u32::MAX;

const FLAG_IS_DIR: u8 = 1 << 0;
const FLAG_IS_META: u8 = 1 << 1;
const FLAG_IS_REPARSE_POINT: u8 = 1 << 2;
const FLAG_IS_CLOUD_PLACEHOLDER: u8 = 1 << 3;
const FLAG_IS_COMPRESSED_OR_SPARSE: u8 = 1 << 4;
const FLAG_IS_HARDLINK_DUPLICATE: u8 = 1 << 5;
const ALLOWED_FLAGS_MASK: u8 = FLAG_IS_DIR
    | FLAG_IS_META
    | FLAG_IS_REPARSE_POINT
    | FLAG_IS_CLOUD_PLACEHOLDER
    | FLAG_IS_COMPRESSED_OR_SPARSE
    | FLAG_IS_HARDLINK_DUPLICATE;

/// Fixed per-node byte size excluding the variable-length UTF-8 name payload:
/// `parent(4) + first_child(4) + next_sibling(4) + frn_present(1) + frn(8) + flags(1) +
/// reparse_tag_present(1) + reparse_tag(4) + hard_link_count(2) + file_attributes(4) +
/// modified_time_ms(8) + own_allocated_bytes(8) + allocated_bytes(8) + logical_bytes(8) +
/// file_count(8) + dir_count(8) + name_len(2) = 83`.
const MIN_NODE_WIRE_BYTES: usize = 83;

/// Encodes a [`DirectoryTree`] into the compact `BinaryTreeV1` byte stream.
///
/// Enforces explicit bounds checks (never silently truncating `volume` length, node `name` length,
/// or `nodes.len()`).
pub fn encode_tree_binary(tree: &DirectoryTree) -> Result<Vec<u8>, MftError> {
    let nodes = tree.nodes();
    if nodes.is_empty() {
        return Err(MftError::InvalidBinaryTree {
            reason: "cannot encode an empty DirectoryTree (missing root node)".to_string(),
        });
    }
    let node_count = u32::try_from(nodes.len()).map_err(|_| MftError::InvalidBinaryTree {
        reason: format!("node count {} exceeds u32::MAX", nodes.len()),
    })?;
    if node_count > MAX_BINARY_TREE_NODES {
        return Err(MftError::InvalidBinaryTree {
            reason: format!(
                "node count {node_count} exceeds MAX_BINARY_TREE_NODES ({MAX_BINARY_TREE_NODES})"
            ),
        });
    }

    let volume_bytes = tree.volume().as_bytes();
    let volume_len =
        u16::try_from(volume_bytes.len()).map_err(|_| MftError::InvalidBinaryTree {
            reason: format!(
                "volume label length {} exceeds u16::MAX",
                volume_bytes.len()
            ),
        })?;

    let mut total_name_bytes: usize = 0;
    for (idx, node) in nodes.iter().enumerate() {
        let len = node.name.len();
        if len > u16::MAX as usize {
            return Err(MftError::InvalidBinaryTree {
                reason: format!("node {idx} name length {len} exceeds u16::MAX"),
            });
        }
        total_name_bytes = total_name_bytes.saturating_add(len);
    }

    // Header: 4 (magic) + 2 (ver) + 1 (scan_mode) + 1 (reserved) + 2 (vol_len) + vol + 15*8 (stats) + 4 (node_count)
    let estimated_size =
        10 + volume_bytes.len() + 120 + 4 + nodes.len() * MIN_NODE_WIRE_BYTES + total_name_bytes;
    let mut out = Vec::with_capacity(estimated_size);

    out.extend_from_slice(&BINARY_TREE_V1_MAGIC);
    out.extend_from_slice(&BINARY_TREE_V1_VERSION.to_le_bytes());
    out.push(encode_scan_mode(tree.scan_mode()));
    out.push(0u8); // reserved
    out.extend_from_slice(&volume_len.to_le_bytes());
    out.extend_from_slice(volume_bytes);

    let stats = tree.stats();
    for val in [
        stats.file_allocated,
        stats.total_logical_bytes,
        stats.meta_file_bytes,
        stats.total_files,
        stats.total_dirs,
        stats.total_nodes,
        stats.hardlink_duplicate_entries,
        stats.hardlink_deduped_bytes,
        stats.cloud_placeholder_files,
        stats.cloud_placeholder_logical_bytes,
        stats.reparse_point_nodes,
        stats.skipped_reparse_dirs,
        stats.orphan_nodes,
        stats.cycles_broken,
        stats.walk_errors,
    ] {
        out.extend_from_slice(&val.to_le_bytes());
    }

    out.extend_from_slice(&node_count.to_le_bytes());

    for node in nodes {
        let parent_raw = node.parent.map_or(NONE_NODE_INDEX, |id| id.0);
        let first_child_raw = node.first_child.map_or(NONE_NODE_INDEX, |id| id.0);
        let next_sibling_raw = node.next_sibling.map_or(NONE_NODE_INDEX, |id| id.0);

        out.extend_from_slice(&parent_raw.to_le_bytes());
        out.extend_from_slice(&first_child_raw.to_le_bytes());
        out.extend_from_slice(&next_sibling_raw.to_le_bytes());

        match node.frn {
            Some(frn) => {
                out.push(1);
                out.extend_from_slice(&frn.to_le_bytes());
            }
            None => {
                out.push(0);
                out.extend_from_slice(&0u64.to_le_bytes());
            }
        }

        let mut flags = 0u8;
        if node.is_dir {
            flags |= FLAG_IS_DIR;
        }
        if node.is_meta {
            flags |= FLAG_IS_META;
        }
        if node.is_reparse_point {
            flags |= FLAG_IS_REPARSE_POINT;
        }
        if node.is_cloud_placeholder {
            flags |= FLAG_IS_CLOUD_PLACEHOLDER;
        }
        if node.is_compressed_or_sparse {
            flags |= FLAG_IS_COMPRESSED_OR_SPARSE;
        }
        if node.is_hardlink_duplicate {
            flags |= FLAG_IS_HARDLINK_DUPLICATE;
        }
        out.push(flags);

        match node.reparse_tag {
            Some(tag) => {
                out.push(1);
                out.extend_from_slice(&tag.to_le_bytes());
            }
            None => {
                out.push(0);
                out.extend_from_slice(&0u32.to_le_bytes());
            }
        }

        out.extend_from_slice(&node.hard_link_count.to_le_bytes());
        out.extend_from_slice(&node.file_attributes.to_le_bytes());
        out.extend_from_slice(&node.modified_time_ms.to_le_bytes());
        out.extend_from_slice(&node.own_allocated_bytes.to_le_bytes());
        out.extend_from_slice(&node.allocated_bytes.to_le_bytes());
        out.extend_from_slice(&node.logical_bytes.to_le_bytes());
        out.extend_from_slice(&node.file_count.to_le_bytes());
        out.extend_from_slice(&node.dir_count.to_le_bytes());

        let name_bytes = node.name.as_bytes();
        let name_len = name_bytes.len() as u16;
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(name_bytes);
    }

    Ok(out)
}

/// Strictly decodes and validates a `BinaryTreeV1` byte buffer into a [`DirectoryTree`].
///
/// Validation invariants enforced before returning:
/// - Valid magic (`"DPT1"`), version (`1`), reserved byte (`0`), and `ScanMode`.
/// - `1 <= node_count <= 20_000_000`, and remaining payload length is sufficient to hold
///   `node_count` records (guarding against OOM amplification attacks).
/// - Root node `nodes[0].parent == None`.
/// - All non-`u32::MAX` `parent`, `first_child`, and `next_sibling` indices are `< node_count`
///   with no direct self-loops (`parent != idx`, `first_child != idx`, `next_sibling != idx`).
/// - Strict UTF-8 validation on `volume` and every `TreeNode::name`.
/// - Zero trailing unread bytes at the end of the buffer.
pub fn decode_tree_binary(bytes: &[u8]) -> Result<DirectoryTree, MftError> {
    let mut reader = ByteCursor::new(bytes);

    let magic = reader.read_fixed::<4>("magic")?;
    if magic != BINARY_TREE_V1_MAGIC {
        return Err(MftError::InvalidBinaryTree {
            reason: format!("unexpected magic bytes: {magic:02X?}"),
        });
    }

    let version = reader.read_u16("version")?;
    if version != BINARY_TREE_V1_VERSION {
        return Err(MftError::InvalidBinaryTree {
            reason: format!("unsupported BinaryTreeV1 version: {version}"),
        });
    }

    let scan_mode = decode_scan_mode(reader.read_u8("scan_mode")?)?;
    let reserved = reader.read_u8("reserved")?;
    if reserved != 0 {
        return Err(MftError::InvalidBinaryTree {
            reason: format!("non-zero reserved header byte: 0x{reserved:02X}"),
        });
    }

    let volume_len = reader.read_u16("volume_len")? as usize;
    let volume_slice = reader.read_slice(volume_len, "volume_utf8")?;
    let volume = std::str::from_utf8(volume_slice)
        .map_err(|err| MftError::InvalidBinaryTree {
            reason: format!("invalid UTF-8 in volume field: {err}"),
        })?
        .to_string();

    let stats = TreeStats {
        file_allocated: reader.read_u64("stats.file_allocated")?,
        total_logical_bytes: reader.read_u64("stats.total_logical_bytes")?,
        meta_file_bytes: reader.read_u64("stats.meta_file_bytes")?,
        total_files: reader.read_u64("stats.total_files")?,
        total_dirs: reader.read_u64("stats.total_dirs")?,
        total_nodes: reader.read_u64("stats.total_nodes")?,
        hardlink_duplicate_entries: reader.read_u64("stats.hardlink_duplicate_entries")?,
        hardlink_deduped_bytes: reader.read_u64("stats.hardlink_deduped_bytes")?,
        cloud_placeholder_files: reader.read_u64("stats.cloud_placeholder_files")?,
        cloud_placeholder_logical_bytes: reader
            .read_u64("stats.cloud_placeholder_logical_bytes")?,
        reparse_point_nodes: reader.read_u64("stats.reparse_point_nodes")?,
        skipped_reparse_dirs: reader.read_u64("stats.skipped_reparse_dirs")?,
        orphan_nodes: reader.read_u64("stats.orphan_nodes")?,
        cycles_broken: reader.read_u64("stats.cycles_broken")?,
        walk_errors: reader.read_u64("stats.walk_errors")?,
    };

    let node_count = reader.read_u32("node_count")?;
    if node_count == 0 || node_count > MAX_BINARY_TREE_NODES {
        return Err(MftError::InvalidBinaryTree {
            reason: format!(
                "node_count {node_count} out of allowed bounds 1..={MAX_BINARY_TREE_NODES}"
            ),
        });
    }

    let min_required_bytes = (node_count as usize)
        .checked_mul(MIN_NODE_WIRE_BYTES)
        .ok_or_else(|| MftError::InvalidBinaryTree {
            reason: "node_count byte size overflow".to_string(),
        })?;
    if reader.remaining() < min_required_bytes {
        return Err(MftError::InvalidBinaryTree {
            reason: format!(
                "truncated BinaryTreeV1 payload: need at least {min_required_bytes} bytes for {node_count} nodes, only {} remaining",
                reader.remaining()
            ),
        });
    }

    let mut nodes = Vec::with_capacity(node_count as usize);
    for idx in 0..node_count {
        let parent_raw = reader.read_u32("node.parent")?;
        let first_child_raw = reader.read_u32("node.first_child")?;
        let next_sibling_raw = reader.read_u32("node.next_sibling")?;

        let parent = decode_node_ref(parent_raw, idx, node_count, "parent")?;
        let first_child = decode_node_ref(first_child_raw, idx, node_count, "first_child")?;
        let next_sibling = decode_node_ref(next_sibling_raw, idx, node_count, "next_sibling")?;

        if idx == 0 && parent.is_some() {
            return Err(MftError::InvalidBinaryTree {
                reason: "root node (index 0) must have parent == None".to_string(),
            });
        }

        let frn_present = decode_bool_byte(reader.read_u8("node.frn_present")?, "frn_present")?;
        let frn_val = reader.read_u64("node.frn")?;
        let frn = if frn_present { Some(frn_val) } else { None };

        let flags = reader.read_u8("node.flags")?;
        if flags & !ALLOWED_FLAGS_MASK != 0 {
            return Err(MftError::InvalidBinaryTree {
                reason: format!("node {idx} has reserved flag bits set: 0x{flags:02X}"),
            });
        }

        let reparse_present = decode_bool_byte(
            reader.read_u8("node.reparse_tag_present")?,
            "reparse_tag_present",
        )?;
        let reparse_val = reader.read_u32("node.reparse_tag")?;
        let reparse_tag = if reparse_present {
            Some(reparse_val)
        } else {
            None
        };

        let hard_link_count = reader.read_u16("node.hard_link_count")?;
        let file_attributes = reader.read_u32("node.file_attributes")?;
        let modified_time_ms = reader.read_i64("node.modified_time_ms")?;
        let own_allocated_bytes = reader.read_u64("node.own_allocated_bytes")?;
        let allocated_bytes = reader.read_u64("node.allocated_bytes")?;
        let logical_bytes = reader.read_u64("node.logical_bytes")?;
        let file_count = reader.read_u64("node.file_count")?;
        let dir_count = reader.read_u64("node.dir_count")?;

        let name_len = reader.read_u16("node.name_len")? as usize;
        let name_slice = reader.read_slice(name_len, "node.name_utf8")?;
        let name = std::str::from_utf8(name_slice)
            .map_err(|err| MftError::InvalidBinaryTree {
                reason: format!("node {idx} contains invalid UTF-8 name: {err}"),
            })?
            .to_string();

        nodes.push(TreeNode {
            parent,
            first_child,
            next_sibling,
            frn,
            name,
            is_dir: (flags & FLAG_IS_DIR) != 0,
            is_meta: (flags & FLAG_IS_META) != 0,
            is_reparse_point: (flags & FLAG_IS_REPARSE_POINT) != 0,
            reparse_tag,
            is_cloud_placeholder: (flags & FLAG_IS_CLOUD_PLACEHOLDER) != 0,
            is_compressed_or_sparse: (flags & FLAG_IS_COMPRESSED_OR_SPARSE) != 0,
            is_hardlink_duplicate: (flags & FLAG_IS_HARDLINK_DUPLICATE) != 0,
            hard_link_count,
            file_attributes,
            modified_time_ms,
            own_allocated_bytes,
            allocated_bytes,
            logical_bytes,
            file_count,
            dir_count,
        });
    }

    if reader.remaining() != 0 {
        return Err(MftError::InvalidBinaryTree {
            reason: format!(
                "trailing unexpected bytes after decoding {node_count} nodes: {} byte(s)",
                reader.remaining()
            ),
        });
    }

    validate_decoded_tree_acyclic(&nodes)?;

    Ok(DirectoryTree::from_validated_parts(
        volume, scan_mode, nodes, stats,
    ))
}

/// Validates in O(N) that decoded `parent`, `first_child`, and `next_sibling` indices form a
/// cycle-free tree with no multi-hop loops or shared child links.
fn validate_decoded_tree_acyclic(nodes: &[TreeNode]) -> Result<(), MftError> {
    let n = nodes.len();
    if n == 0 {
        return Ok(());
    }

    // 0. Root node must have no parent and no sibling.
    if nodes[0].next_sibling.is_some() {
        return Err(MftError::InvalidBinaryTree {
            reason: "root node 0 must not have a next_sibling".to_string(),
        });
    }

    // 1. Validate `parent` pointers are acyclic using 3-state coloring (0=unvisited, 1=visiting, 2=done).
    let mut parent_state = vec![0u8; n];
    let mut trail: Vec<usize> = Vec::new();
    for start in 0..n {
        if parent_state[start] != 0 {
            continue;
        }
        trail.clear();
        let mut cur = Some(start);
        while let Some(idx) = cur {
            match parent_state[idx] {
                2 => break,
                1 => {
                    return Err(MftError::InvalidBinaryTree {
                        reason: format!("cycle detected in node.parent chain involving node {idx}"),
                    });
                }
                _ => {
                    parent_state[idx] = 1;
                    trail.push(idx);
                    cur = nodes[idx].parent.map(|p| p.index());
                }
            }
        }
        for idx in trail.drain(..) {
            parent_state[idx] = 2;
        }
    }

    // 2. Validate `first_child` / `next_sibling` matches `parent` bidirectionally and every node
    //    is reachable exactly once from root `NodeId(0)` (eliminates disconnected cycles/orphans).
    let mut visited = vec![false; n];
    visited[0] = true;
    let mut visited_count = 1usize;
    let mut stack = vec![0usize];
    while let Some(parent_idx) = stack.pop() {
        let mut cur = nodes[parent_idx].first_child;
        while let Some(cid) = cur {
            let cidx = cid.index();
            if nodes[cidx].parent != Some(NodeId(parent_idx as u32)) {
                return Err(MftError::InvalidBinaryTree {
                    reason: format!(
                        "node {cidx} parent pointer {:?} disagrees with child list under parent {parent_idx}",
                        nodes[cidx].parent
                    ),
                });
            }
            if visited[cidx] {
                return Err(MftError::InvalidBinaryTree {
                    reason: format!(
                        "cycle or duplicate child reference detected at node {cidx} under parent {parent_idx}"
                    ),
                });
            }
            visited[cidx] = true;
            visited_count += 1;
            stack.push(cidx);
            cur = nodes[cidx].next_sibling;
        }
    }

    if visited_count != n {
        return Err(MftError::InvalidBinaryTree {
            reason: format!(
                "binary tree has {} unreachable/disconnected node(s) outside root traversal",
                n - visited_count
            ),
        });
    }

    Ok(())
}

#[inline]
const fn encode_scan_mode(mode: ScanMode) -> u8 {
    match mode {
        ScanMode::MftRaw => 0,
        ScanMode::WalkFallback => 1,
    }
}

#[inline]
fn decode_scan_mode(raw: u8) -> Result<ScanMode, MftError> {
    match raw {
        0 => Ok(ScanMode::MftRaw),
        1 => Ok(ScanMode::WalkFallback),
        _ => Err(MftError::InvalidBinaryTree {
            reason: format!("invalid scan_mode tag: {raw}"),
        }),
    }
}

#[inline]
fn decode_bool_byte(raw: u8, field: &'static str) -> Result<bool, MftError> {
    match raw {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(MftError::InvalidBinaryTree {
            reason: format!("invalid boolean tag {raw} for field '{field}'"),
        }),
    }
}

#[inline]
fn decode_node_ref(
    raw: u32,
    current_idx: u32,
    node_count: u32,
    field: &'static str,
) -> Result<Option<NodeId>, MftError> {
    if raw == NONE_NODE_INDEX {
        return Ok(None);
    }
    if raw >= node_count {
        return Err(MftError::InvalidBinaryTree {
            reason: format!(
                "node {current_idx} {field} index {raw} out of bounds (node_count={node_count})"
            ),
        });
    }
    if raw == current_idx {
        return Err(MftError::InvalidBinaryTree {
            reason: format!("node {current_idx} has self-referencing {field} index"),
        });
    }
    Ok(Some(NodeId(raw)))
}

struct ByteCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    #[inline]
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    #[inline]
    const fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    #[inline]
    fn read_slice(&mut self, len: usize, field: &'static str) -> Result<&'a [u8], MftError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| MftError::InvalidBinaryTree {
                reason: format!("cursor overflow reading '{field}'"),
            })?;
        if end > self.bytes.len() {
            return Err(MftError::InvalidBinaryTree {
                reason: format!(
                    "unexpected EOF reading '{field}': need {len} byte(s), {} remaining",
                    self.remaining()
                ),
            });
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    #[inline]
    fn read_fixed<const N: usize>(&mut self, field: &'static str) -> Result<[u8; N], MftError> {
        let slice = self.read_slice(N, field)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    #[inline]
    fn read_u8(&mut self, field: &'static str) -> Result<u8, MftError> {
        Ok(self.read_fixed::<1>(field)?[0])
    }

    #[inline]
    fn read_u16(&mut self, field: &'static str) -> Result<u16, MftError> {
        Ok(u16::from_le_bytes(self.read_fixed::<2>(field)?))
    }

    #[inline]
    fn read_u32(&mut self, field: &'static str) -> Result<u32, MftError> {
        Ok(u32::from_le_bytes(self.read_fixed::<4>(field)?))
    }

    #[inline]
    fn read_u64(&mut self, field: &'static str) -> Result<u64, MftError> {
        Ok(u64::from_le_bytes(self.read_fixed::<8>(field)?))
    }

    #[inline]
    fn read_i64(&mut self, field: &'static str) -> Result<i64, MftError> {
        Ok(i64::from_le_bytes(self.read_fixed::<8>(field)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attributes::{
        FILE_ATTR_DIRECTORY, FILE_ATTR_SPARSE_FILE, IO_REPARSE_TAG_MOUNT_POINT,
    };

    fn sample_tree() -> DirectoryTree {
        let nodes = vec![
            TreeNode {
                parent: None,
                first_child: Some(NodeId(1)),
                next_sibling: None,
                frn: Some(5),
                name: "C:".to_string(),
                is_dir: true,
                is_meta: false,
                is_reparse_point: false,
                reparse_tag: None,
                is_cloud_placeholder: false,
                is_compressed_or_sparse: false,
                is_hardlink_duplicate: false,
                hard_link_count: 1,
                file_attributes: FILE_ATTR_DIRECTORY,
                modified_time_ms: 1_765_000_000_000,
                own_allocated_bytes: 0,
                allocated_bytes: 2048,
                logical_bytes: 8192,
                file_count: 1,
                dir_count: 1,
            },
            TreeNode {
                parent: Some(NodeId(0)),
                first_child: Some(NodeId(2)),
                next_sibling: None,
                frn: Some(42),
                name: "Users".to_string(),
                is_dir: true,
                is_meta: false,
                is_reparse_point: true,
                reparse_tag: Some(IO_REPARSE_TAG_MOUNT_POINT),
                is_cloud_placeholder: false,
                is_compressed_or_sparse: false,
                is_hardlink_duplicate: false,
                hard_link_count: 1,
                file_attributes: FILE_ATTR_DIRECTORY,
                modified_time_ms: 1_765_000_001_000,
                own_allocated_bytes: 0,
                allocated_bytes: 2048,
                logical_bytes: 8192,
                file_count: 1,
                dir_count: 0,
            },
            TreeNode {
                parent: Some(NodeId(1)),
                first_child: None,
                next_sibling: None,
                frn: Some(99),
                name: "ext4.vhdx".to_string(),
                is_dir: false,
                is_meta: false,
                is_reparse_point: false,
                reparse_tag: None,
                is_cloud_placeholder: false,
                is_compressed_or_sparse: true,
                is_hardlink_duplicate: false,
                hard_link_count: 2,
                file_attributes: FILE_ATTR_SPARSE_FILE,
                modified_time_ms: 1_765_000_002_000,
                own_allocated_bytes: 2048,
                allocated_bytes: 2048,
                logical_bytes: 8192,
                file_count: 1,
                dir_count: 0,
            },
        ];

        let stats = TreeStats {
            file_allocated: 2048,
            total_logical_bytes: 8192,
            meta_file_bytes: 0,
            total_files: 1,
            total_dirs: 1,
            total_nodes: 3,
            hardlink_duplicate_entries: 0,
            hardlink_deduped_bytes: 0,
            cloud_placeholder_files: 0,
            cloud_placeholder_logical_bytes: 0,
            reparse_point_nodes: 1,
            skipped_reparse_dirs: 0,
            orphan_nodes: 0,
            cycles_broken: 0,
            walk_errors: 0,
        };

        DirectoryTree::from_validated_parts("C:".to_string(), ScanMode::MftRaw, nodes, stats)
    }

    #[test]
    fn binary_tree_v1_lossless_roundtrip() {
        let tree = sample_tree();
        let encoded = encode_tree_binary(&tree).unwrap();
        assert_eq!(&encoded[0..4], b"DPT1");

        let decoded = decode_tree_binary(&encoded).unwrap();
        assert_eq!(decoded, tree);
        assert_eq!(decoded.full_path(NodeId(2)), r"C:\Users\ext4.vhdx");
    }

    #[test]
    fn binary_tree_v1_rejects_malformed_and_hostile_inputs() {
        let tree = sample_tree();
        let valid = encode_tree_binary(&tree).unwrap();

        // 1. Bad magic
        let mut bad_magic = valid.clone();
        bad_magic[0] = b'X';
        assert!(matches!(
            decode_tree_binary(&bad_magic),
            Err(MftError::InvalidBinaryTree { .. })
        ));

        // 2. Trailing garbage bytes
        let mut trailing = valid.clone();
        trailing.push(0x00);
        assert!(matches!(
            decode_tree_binary(&trailing),
            Err(MftError::InvalidBinaryTree { .. })
        ));

        // 3. Truncated stream
        let truncated = &valid[..valid.len() - 3];
        assert!(matches!(
            decode_tree_binary(truncated),
            Err(MftError::InvalidBinaryTree { .. })
        ));

        // 4. Out-of-bounds node index in root.first_child
        let header_len = 10 + 2 + 120 + 4; // magic..node_count
        let mut bad_idx = valid.clone();
        bad_idx[header_len + 4..header_len + 8].copy_from_slice(&999u32.to_le_bytes());
        assert!(matches!(
            decode_tree_binary(&bad_idx),
            Err(MftError::InvalidBinaryTree { .. })
        ));

        // 5. Self-loop on root.first_child == 0
        let mut self_loop = valid.clone();
        self_loop[header_len + 4..header_len + 8].copy_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            decode_tree_binary(&self_loop),
            Err(MftError::InvalidBinaryTree { .. })
        ));

        // 6. Root node with non-None parent
        let mut root_parent = valid.clone();
        root_parent[header_len..header_len + 4].copy_from_slice(&1u32.to_le_bytes());
        assert!(matches!(
            decode_tree_binary(&root_parent),
            Err(MftError::InvalidBinaryTree { .. })
        ));

        // 7. Huge node_count claim on tiny buffer (OOM guard)
        let mut oom_claim = valid[..header_len].to_vec();
        oom_claim[header_len - 4..header_len].copy_from_slice(&10_000_000u32.to_le_bytes());
        assert!(matches!(
            decode_tree_binary(&oom_claim),
            Err(MftError::InvalidBinaryTree { .. })
        ));

        // 8. Invalid UTF-8 in volume
        let mut bad_utf8 = valid.clone();
        bad_utf8[10] = 0xFF;
        bad_utf8[11] = 0xFE;
        assert!(matches!(
            decode_tree_binary(&bad_utf8),
            Err(MftError::InvalidBinaryTree { .. })
        ));

        // 9. Encoder rejects oversized node name > u16::MAX
        let mut huge_name_tree = tree.clone();
        let mut nodes = huge_name_tree.nodes().to_vec();
        nodes[2].name = "a".repeat(u16::MAX as usize + 1);
        huge_name_tree = DirectoryTree::from_validated_parts(
            "C:".to_string(),
            ScanMode::MftRaw,
            nodes,
            *tree.stats(),
        );
        assert!(matches!(
            encode_tree_binary(&huge_name_tree),
            Err(MftError::InvalidBinaryTree { .. })
        ));
    }
}
