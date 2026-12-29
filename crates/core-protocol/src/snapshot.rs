use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::ProtocolError;
use crate::volume::VolumeSummary;

/// Default single-file threshold (`10 MiB`) for pruned snapshot persistence:
/// all directory aggregation nodes are stored, while files are stored only when
/// `allocated_bytes >= DEFAULT_PRUNE_MIN_FILE_BYTES`.
pub const DEFAULT_PRUNE_MIN_FILE_BYTES: u64 = 10 * 1024 * 1024;

/// Default noise filter threshold (`1 MiB`) when producing snapshot Diff results.
pub const DEFAULT_DIFF_NOISE_THRESHOLD_BYTES: u64 = 1024 * 1024;

/// Computes `after - before` as a signed `i64` without overflow panic.
#[inline]
pub fn signed_delta(after: u64, before: u64) -> i64 {
    let diff = i128::from(after) - i128::from(before);
    diff.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

/// How a snapshot was created (mirrors `snapshots.trigger_type` in SQLite).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotTrigger {
    Manual,
    AutoScan,
    Scheduled,
}

impl SnapshotTrigger {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::AutoScan => "auto_scan",
            Self::Scheduled => "scheduled",
        }
    }
}

impl fmt::Display for SnapshotTrigger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SnapshotTrigger {
    type Err = ProtocolError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "manual" => Ok(Self::Manual),
            "auto_scan" => Ok(Self::AutoScan),
            "scheduled" => Ok(Self::Scheduled),
            other => Err(ProtocolError::InvalidSnapshotTrigger {
                input: other.to_string(),
            }),
        }
    }
}

/// Snapshot metadata record (mirrors the `snapshots` SQLite table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMeta {
    pub id: String,
    /// Canonical single-volume identifier, e.g. `"C:"`.
    pub volume: String,
    /// Unix epoch timestamp in milliseconds.
    pub created_at: i64,
    pub trigger_type: SnapshotTrigger,
    pub label: String,
    pub total_used: u64,
    pub file_allocated: u64,
    pub ghost_bytes: u64,
    pub is_pinned: bool,
}

impl SnapshotMeta {
    /// Builds `SnapshotMeta` directly from a reconciled [`VolumeSummary`].
    pub fn from_volume_summary(
        id: impl Into<String>,
        trigger_type: SnapshotTrigger,
        label: impl Into<String>,
        summary: &VolumeSummary,
    ) -> Self {
        Self {
            id: id.into(),
            volume: summary.volume.clone(),
            created_at: summary.scanned_at,
            trigger_type,
            label: label.into(),
            total_used: summary.total_used,
            file_allocated: summary.file_allocated,
            ghost_bytes: VolumeSummary::compute_ghost_bytes(
                summary.total_used,
                summary.file_allocated,
            ),
            is_pinned: false,
        }
    }

    /// Checks `ghost_bytes == total_used.saturating_sub(file_allocated)`.
    #[inline]
    pub const fn is_accounting_consistent(&self) -> bool {
        self.ghost_bytes == VolumeSummary::compute_ghost_bytes(self.total_used, self.file_allocated)
    }
}

/// Pruned directory-tree node persisted in `snapshot_nodes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotNode {
    /// `xxh3_64` over normalized lowercase path (remapped `0 -> 1`).
    pub path_hash: u64,
    /// Parent node's `path_hash`; `0` (`ROOT_PARENT_HASH`) for the volume root.
    pub parent_hash: u64,
    /// Base segment name (e.g. `"C:"` for root, `"AppData"` for a child).
    pub name: String,
    pub is_dir: bool,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
}

impl SnapshotNode {
    /// Returns `true` if this node should be retained under the V1 pruning rule:
    /// all directories are retained, plus individual files at or above `min_file_bytes`.
    #[inline]
    pub const fn should_persist(&self, min_file_bytes: u64) -> bool {
        self.is_dir || self.allocated_bytes >= min_file_bytes
    }
}

/// Classification of a node change between two snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffKind {
    Added,
    Removed,
    Grown,
    Shrunk,
    Unchanged,
}

/// Single node delta produced by comparing a base snapshot against a target snapshot or live scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffNode {
    pub path_hash: u64,
    pub parent_hash: u64,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_path: Option<String>,
    pub is_dir: bool,
    pub before_bytes: u64,
    pub after_bytes: u64,
    pub delta_bytes: i64,
    pub before_file_count: u64,
    pub after_file_count: u64,
    pub delta_file_count: i64,
    pub kind: DiffKind,
}

impl DiffNode {
    /// Constructs a `DiffNode` from an optional baseline node and optional target node.
    ///
    /// Returns `None` if both `before` and `after` are `None`.
    pub fn from_nodes(
        before: Option<&SnapshotNode>,
        after: Option<&SnapshotNode>,
        full_path: Option<String>,
    ) -> Option<Self> {
        let (meta_node, kind) = match (before, after) {
            (None, None) => return None,
            (None, Some(a)) => (a, DiffKind::Added),
            (Some(b), None) => (b, DiffKind::Removed),
            (Some(b), Some(a)) => {
                let kind = match a.allocated_bytes.cmp(&b.allocated_bytes) {
                    std::cmp::Ordering::Greater => DiffKind::Grown,
                    std::cmp::Ordering::Less => DiffKind::Shrunk,
                    std::cmp::Ordering::Equal => DiffKind::Unchanged,
                };
                (a, kind)
            }
        };

        let before_bytes = before.map_or(0, |n| n.allocated_bytes);
        let after_bytes = after.map_or(0, |n| n.allocated_bytes);
        let before_file_count = before.map_or(0, |n| n.file_count);
        let after_file_count = after.map_or(0, |n| n.file_count);

        Some(Self {
            path_hash: meta_node.path_hash,
            parent_hash: meta_node.parent_hash,
            name: meta_node.name.clone(),
            full_path,
            is_dir: meta_node.is_dir,
            before_bytes,
            after_bytes,
            delta_bytes: signed_delta(after_bytes, before_bytes),
            before_file_count,
            after_file_count,
            delta_file_count: signed_delta(after_file_count, before_file_count),
            kind,
        })
    }

    /// Returns `true` when `|delta_bytes| >= noise_threshold_bytes`.
    #[inline]
    pub const fn meets_noise_threshold(&self, noise_threshold_bytes: u64) -> bool {
        self.delta_bytes.unsigned_abs() >= noise_threshold_bytes
    }
}

/// Top-level Diff summary comparing a baseline snapshot against a target snapshot or live scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffSummary {
    pub volume: String,
    pub base_snapshot_id: String,
    /// `None` when comparing a stored baseline snapshot against an unsaved live scan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_snapshot_id: Option<String>,
    pub base_created_at: i64,
    pub target_created_at: i64,
    pub base_total_used: u64,
    pub target_total_used: u64,
    pub delta_total_used: i64,
    pub base_file_allocated: u64,
    pub target_file_allocated: u64,
    pub delta_file_allocated: i64,
    pub base_ghost_bytes: u64,
    pub target_ghost_bytes: u64,
    pub delta_ghost_bytes: i64,
    pub noise_threshold_bytes: u64,
    pub nodes: Vec<DiffNode>,
}

impl DiffSummary {
    /// Creates a `DiffSummary` between two persisted snapshots.
    pub fn from_snapshots(
        base: &SnapshotMeta,
        target: &SnapshotMeta,
        noise_threshold_bytes: u64,
        nodes: Vec<DiffNode>,
    ) -> Self {
        Self {
            volume: target.volume.clone(),
            base_snapshot_id: base.id.clone(),
            target_snapshot_id: Some(target.id.clone()),
            base_created_at: base.created_at,
            target_created_at: target.created_at,
            base_total_used: base.total_used,
            target_total_used: target.total_used,
            delta_total_used: signed_delta(target.total_used, base.total_used),
            base_file_allocated: base.file_allocated,
            target_file_allocated: target.file_allocated,
            delta_file_allocated: signed_delta(target.file_allocated, base.file_allocated),
            base_ghost_bytes: base.ghost_bytes,
            target_ghost_bytes: target.ghost_bytes,
            delta_ghost_bytes: signed_delta(target.ghost_bytes, base.ghost_bytes),
            noise_threshold_bytes,
            nodes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path_hash::{compute_path_hash, ROOT_PARENT_HASH};

    fn sample_node(
        path: &str,
        parent: u64,
        name: &str,
        is_dir: bool,
        bytes: u64,
        files: u64,
    ) -> SnapshotNode {
        SnapshotNode {
            path_hash: compute_path_hash(path),
            parent_hash: parent,
            name: name.to_string(),
            is_dir,
            allocated_bytes: bytes,
            logical_bytes: bytes,
            file_count: files,
        }
    }

    #[test]
    fn snapshot_trigger_roundtrips_str_and_json() {
        for (trigger, raw) in [
            (SnapshotTrigger::Manual, "manual"),
            (SnapshotTrigger::AutoScan, "auto_scan"),
            (SnapshotTrigger::Scheduled, "scheduled"),
        ] {
            assert_eq!(trigger.as_str(), raw);
            assert_eq!(SnapshotTrigger::from_str(raw).unwrap(), trigger);
            let encoded = serde_json::to_string(&trigger).unwrap();
            assert_eq!(encoded, format!("\"{raw}\""));
            let decoded: SnapshotTrigger = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, trigger);
        }

        assert!(SnapshotTrigger::from_str("unknown").is_err());
    }

    #[test]
    fn snapshot_node_pruning_matches_v1_threshold() {
        let dir = sample_node(r"C:\Users", compute_path_hash("C:"), "Users", true, 0, 0);
        let small_file = sample_node(
            r"C:\Users\small.txt",
            dir.path_hash,
            "small.txt",
            false,
            DEFAULT_PRUNE_MIN_FILE_BYTES - 1,
            1,
        );
        let large_file = sample_node(
            r"C:\Users\model.gguf",
            dir.path_hash,
            "model.gguf",
            false,
            DEFAULT_PRUNE_MIN_FILE_BYTES,
            1,
        );

        assert!(dir.should_persist(DEFAULT_PRUNE_MIN_FILE_BYTES));
        assert!(!small_file.should_persist(DEFAULT_PRUNE_MIN_FILE_BYTES));
        assert!(large_file.should_persist(DEFAULT_PRUNE_MIN_FILE_BYTES));
    }

    #[test]
    fn diff_node_and_summary_compute_signed_deltas_and_kinds() {
        let root_hash = compute_path_hash("C:");
        let before = sample_node(r"C:\Cache", root_hash, "Cache", true, 2_000_000, 10);
        let after = sample_node(r"C:\Cache", root_hash, "Cache", true, 5_500_000, 25);

        let grown =
            DiffNode::from_nodes(Some(&before), Some(&after), Some(r"C:\Cache".into())).unwrap();
        assert_eq!(grown.kind, DiffKind::Grown);
        assert_eq!(grown.delta_bytes, 3_500_000);
        assert_eq!(grown.delta_file_count, 15);
        assert!(grown.meets_noise_threshold(DEFAULT_DIFF_NOISE_THRESHOLD_BYTES));

        let shrunk = DiffNode::from_nodes(Some(&after), Some(&before), None).unwrap();
        assert_eq!(shrunk.kind, DiffKind::Shrunk);
        assert_eq!(shrunk.delta_bytes, -3_500_000);
        assert!(shrunk.meets_noise_threshold(DEFAULT_DIFF_NOISE_THRESHOLD_BYTES));

        let added = DiffNode::from_nodes(None, Some(&after), None).unwrap();
        assert_eq!(added.kind, DiffKind::Added);
        assert_eq!(added.before_bytes, 0);
        assert_eq!(added.delta_bytes, 5_500_000);

        let removed = DiffNode::from_nodes(Some(&before), None, None).unwrap();
        assert_eq!(removed.kind, DiffKind::Removed);
        assert_eq!(removed.after_bytes, 0);
        assert_eq!(removed.delta_bytes, -2_000_000);

        let unchanged = DiffNode::from_nodes(Some(&before), Some(&before), None).unwrap();
        assert_eq!(unchanged.kind, DiffKind::Unchanged);
        assert_eq!(unchanged.delta_bytes, 0);
        assert!(!unchanged.meets_noise_threshold(DEFAULT_DIFF_NOISE_THRESHOLD_BYTES));
        assert!(DiffNode::from_nodes(None, None, None).is_none());

        let base_meta = SnapshotMeta {
            id: "snap-1".into(),
            volume: "C:".into(),
            created_at: 1000,
            trigger_type: SnapshotTrigger::Manual,
            label: "Baseline".into(),
            total_used: 100_000_000,
            file_allocated: 90_000_000,
            ghost_bytes: 10_000_000,
            is_pinned: true,
        };
        let target_meta = SnapshotMeta {
            id: "snap-2".into(),
            volume: "C:".into(),
            created_at: 2000,
            trigger_type: SnapshotTrigger::AutoScan,
            label: "After update".into(),
            total_used: 105_000_000,
            file_allocated: 93_500_000,
            ghost_bytes: 11_500_000,
            is_pinned: false,
        };
        assert!(base_meta.is_accounting_consistent());
        assert!(target_meta.is_accounting_consistent());

        let root_node = sample_node("C:", ROOT_PARENT_HASH, "C:", true, 93_500_000, 100);
        let root_diff =
            DiffNode::from_nodes(Some(&root_node), Some(&root_node), Some("C:".into())).unwrap();

        let summary = DiffSummary::from_snapshots(
            &base_meta,
            &target_meta,
            DEFAULT_DIFF_NOISE_THRESHOLD_BYTES,
            vec![root_diff, grown],
        );
        assert_eq!(summary.delta_total_used, 5_000_000);
        assert_eq!(summary.delta_file_allocated, 3_500_000);
        assert_eq!(summary.delta_ghost_bytes, 1_500_000);

        let json = serde_json::to_string(&summary).unwrap();
        let decoded: DiffSummary = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, summary);
    }

    #[test]
    fn signed_delta_clamps_extreme_u64_values_safely() {
        assert_eq!(signed_delta(u64::MAX, 0), i64::MAX);
        assert_eq!(signed_delta(0, u64::MAX), i64::MIN);
    }
}
