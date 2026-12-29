//! Standalone P1 CLI POC (`diskpulse-poc`) wiring together `core-protocol`, `core-mft`, and
//! `core-snapshot` for volume scanning, ghost-space reconciliation, pruned SQLite snapshot
//! persistence, linear Diff reporting, and offline fallback directory self-testing.

pub mod cli;
pub mod report;
pub mod runner;

pub use cli::{
    help_text, parse_args, CliError, Command, DiffArgs, ScanArgs, SelfTestArgs, SnapshotsArgs,
    WalkArgs,
};
pub use report::{
    format_bytes, format_signed_bytes, DiffReport, SavedSnapshotSection, ScanReport, SelfTestCheck,
    SelfTestReport, SnapshotListEntry, SnapshotsReport, TopEntry,
};
pub use runner::{
    execute_args, execute_command, run_diff, run_scan, run_self_test, run_snapshots, run_walk,
    PocError,
};
