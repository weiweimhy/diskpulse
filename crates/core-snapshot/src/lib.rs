//! SQLite pruned snapshot storage and linear dual-snapshot Diff engine for DiskPulse.
//!
//! Implements the V1 persistence & diff contract:
//! 1. Exact SQLite schema for `snapshots` and `snapshot_nodes` (+ `idx_snap_parent`) via bundled
//!    `rusqlite` with zero external DLL dependencies.
//! 2. Pruned snapshot generation retaining all directory aggregation nodes plus individual files
//!    `>= 10 MiB` (`DEFAULT_PRUNE_MIN_FILE_BYTES`).
//! 3. Canonical `xxh3_64` `path_hash` with bit-preserving `i64`/`u64` SQLite round-trip, `0`
//!    reserved strictly for `ROOT_PARENT_HASH`, `parent_hash -> 0` full-path reconstruction, and
//!    mandatory single-snapshot pre-write `path_hash` collision checks with structured warnings.
//! 4. Custom snapshot labels, pin protection against deletion/retention cleanup, and single-pass
//!    `O(|A| + |B|)` linear Diff merging (snapshot-to-snapshot and snapshot-to-live `DirectoryTree`)
//!    with `< 1 MiB` noise filtering and optional ancestor-chain preservation.

pub mod diff;
pub mod error;
pub mod policy;
pub mod prune;
pub mod store;

pub use diff::{
    diff_nodes, diff_snapshot_against_live_tree, diff_snapshots_data, DiffOptions, DiffSortMode,
};
pub use error::SnapshotError;
pub use policy::{
    evaluate_auto_baseline, format_auto_baseline_label, format_epoch_ms_utc_hm,
    AutoBaselineDecision, AutoBaselinePolicy, DEFAULT_AUTO_SNAPSHOT_INTERVAL_HOURS,
    DEFAULT_AUTO_SNAPSHOT_MAX_UNPINNED, MAX_AUTO_SNAPSHOT_INTERVAL_HOURS,
    MAX_AUTO_SNAPSHOT_MAX_UNPINNED, MIN_AUTO_SNAPSHOT_INTERVAL_HOURS,
    MIN_AUTO_SNAPSHOT_MAX_UNPINNED,
};
pub use prune::{
    check_raw_snapshot_nodes, prepare_and_check_nodes, prune_directory_tree, reconstruct_all_paths,
    reconstruct_path, CollisionResolution, HashCollisionKind, HashCollisionWarning,
    PreparedSnapshotNode, PruneOptions, PrunedSnapshot,
};
pub use store::{
    generate_snapshot_id, CreateSnapshotOptions, RetentionReport, SaveSnapshotReport,
    SnapshotListFilter, SnapshotStore,
};
