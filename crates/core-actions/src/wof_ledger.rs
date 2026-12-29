//! WOF (Windows Overlay Filter) SQLite ledger, crash recovery, retention policy, and idempotent
//! "undo only this compression batch" orchestration (`E4.4d`, Spec 08 §6.4).
//!
//! Safety & durability invariants:
//! - Persisted exclusively inside `<data_dir>/diskpulse.db` by the normal-privilege UI process
//!   (Helper/Service never write SQLite directly).
//! - Persists a `status = 'running'` batch intent together with an immutable `audit_logs` row via
//!   [`append_audit_log_on_conn`] in the same SQLite transaction BEFORE dispatching any sub-batch.
//! - Commits every bounded sub-batch (`<= 256` files) atomically into `wof_compression_entries`
//!   and updates `wof_compression_batches` counts/bytes so cancellation or crash at any point
//!   preserves an exact, undoable ledger of every already-compressed file.
//! - On startup or `list_wof_batches`, any stale `running` batch without an active in-process
//!   task is automatically transitioned to `interrupted` (all committed `compressed` entries remain
//!   undoable).
//! - Idempotent `undo_wof_batch`:
//!   1. Prechecks free space on the target volume (`sum(before_logical - after_physical) + 64 MiB`).
//!   2. Selects strictly `before_provider = 0 AND status IN ('compressed', 'undo_failed')` entries (never touches
//!      pre-existing WOF files or already-undone entries).
//!   3. Re-verifies `(volume_serial, file_id, before_logical_bytes, after_provider == WOF_PROVIDER_FILE,
//!      after_algorithm)` per file; any mismatch (e.g. app upgrade replaced the file) is skipped
//!      and recorded as `undo_skipped_changed` without modifying the new file.
//! - Retention pruning only ever removes `status = 'undone'` batches older than 90 days; batches
//!   with remaining undoable records are protected by default.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use core_protocol::{CancelToken, DataDirResolution};
use rusqlite::{params, types::Value, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::audit::{
    append_audit_log_on_conn, init_audit_schema, AuditActionType, AuditLogEntry, NewAuditLog,
};
use crate::error::ActionError;
use crate::guardrails::{
    is_anti_cheat_dir_name, is_metadata_reparse_point, PathGuard, ReparsePointKind,
    WOF_PROVIDER_FILE,
};
use crate::quarantine::{
    current_epoch_ms, extract_drive_upper_str, normalize_drive_upper, sqlite_nonneg_to_u64,
    u64_to_sqlite_nonneg, MILLIS_PER_DAY,
};
use crate::wof::{
    classify_cheap_file_exclusion, is_ai_weight_fingerprint_file, WofAlgorithm,
    WOF_AI_WEIGHT_MIN_DIR_BYTES, WOF_AI_WEIGHT_MIN_RATIO_PCT, WOF_MAX_WALK_DEPTH,
};
use crate::wof_exec::{
    split_wof_target_batches, validate_wof_relative_path, validate_wof_target_root,
    WindowsWofBatchBackend, WofBatchBackend, WofBatchExecutionReport, WofCompactBatchRequest,
    WofCompactMode, WofExpectedBeforeState, WofFileOutcome, WofFileOutcomeStatus, WofTargetEntry,
};
use crate::ActionProgress;

/// Safety free-space buffer required on top of worst-case decompression expansion before running
/// `undo_wof_batch` (`64 MiB`, Spec 08 §6.4).
pub const WOF_UNDO_SPACE_HEADROOM_BYTES: u64 = 64 * 1024 * 1024;
/// Retention threshold in days for pruning fully `undone` historical WOF batches (Spec 08 §6.4).
pub const WOF_UNDONE_RETENTION_DAYS: i64 = 90;
/// Retention threshold in milliseconds (`90` days) for pruning fully `undone` WOF batches.
pub const WOF_UNDONE_RETENTION_MS: i64 = WOF_UNDONE_RETENTION_DAYS * MILLIS_PER_DAY;

static WOF_BATCH_ID_SEQ: AtomicU64 = AtomicU64::new(1);

/// Exact V1.6 SQLite schema for `wof_compression_batches` and `wof_compression_entries`
/// (`docs/specs/08-V1.6空间回收与软件治理规格.md §6.4`).
pub const WOF_LEDGER_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS wof_compression_batches (
    batch_id TEXT PRIMARY KEY,
    volume TEXT NOT NULL,
    volume_serial INTEGER NOT NULL,
    root_path TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    status TEXT NOT NULL,
    total_candidates INTEGER NOT NULL,
    files_compressed INTEGER NOT NULL,
    files_skipped INTEGER NOT NULL,
    files_failed INTEGER NOT NULL,
    before_physical_bytes INTEGER NOT NULL,
    after_physical_bytes INTEGER NOT NULL,
    undone_at_ms INTEGER
);

CREATE TABLE IF NOT EXISTS wof_compression_entries (
    batch_id TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    file_id INTEGER NOT NULL,
    before_provider INTEGER NOT NULL,
    before_logical_bytes INTEGER NOT NULL,
    before_physical_bytes INTEGER NOT NULL,
    before_mtime_ms INTEGER NOT NULL,
    after_provider INTEGER,
    after_algorithm TEXT,
    after_physical_bytes INTEGER,
    status TEXT NOT NULL,
    error_note TEXT,
    PRIMARY KEY (batch_id, rel_path),
    FOREIGN KEY (batch_id) REFERENCES wof_compression_batches(batch_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_wof_batches_created ON wof_compression_batches(created_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_wof_entries_status ON wof_compression_entries(batch_id, status);
"#;

/// Generates a unique `wof_compression_batches.batch_id`.
pub fn generate_wof_batch_id() -> String {
    let seq = WOF_BATCH_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("wof-{}-{}-{seq}", current_epoch_ms(), std::process::id())
}

/// Persisted batch lifecycle status in `wof_compression_batches.status` (Spec 08 §6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WofBatchStatus {
    Running,
    Completed,
    Partial,
    Interrupted,
    Cancelled,
    Undone,
    PartialUndone,
}

impl WofBatchStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Partial => "partial",
            Self::Interrupted => "interrupted",
            Self::Cancelled => "cancelled",
            Self::Undone => "undone",
            Self::PartialUndone => "partial_undone",
        }
    }

    /// Returns `true` when this batch status permits running `undo_wof_batch`.
    #[inline]
    pub const fn is_undoable_status(self) -> bool {
        matches!(
            self,
            Self::Completed
                | Self::Partial
                | Self::Interrupted
                | Self::Cancelled
                | Self::PartialUndone
        )
    }

    /// Returns `true` strictly for `status = 'undone'` (the only status eligible for 90-day pruning).
    #[inline]
    pub const fn is_prunable(self) -> bool {
        matches!(self, Self::Undone)
    }
}

impl fmt::Display for WofBatchStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for WofBatchStatus {
    type Err = ActionError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "running" => Ok(Self::Running),
            "completed" => Ok(Self::Completed),
            "partial" => Ok(Self::Partial),
            "interrupted" => Ok(Self::Interrupted),
            "cancelled" => Ok(Self::Cancelled),
            "undone" => Ok(Self::Undone),
            "partial_undone" => Ok(Self::PartialUndone),
            other => Err(ActionError::CorruptedData {
                message: format!("unknown wof_compression_batches status '{other}'"),
            }),
        }
    }
}

/// Persisted per-file entry status in `wof_compression_entries.status` (Spec 08 §6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WofEntryStatus {
    Compressed,
    Skipped,
    Failed,
    Undone,
    UndoSkippedChanged,
    UndoFailed,
}

impl WofEntryStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compressed => "compressed",
            Self::Skipped => "skipped",
            Self::Failed => "failed",
            Self::Undone => "undone",
            Self::UndoSkippedChanged => "undo_skipped_changed",
            Self::UndoFailed => "undo_failed",
        }
    }
}

impl fmt::Display for WofEntryStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for WofEntryStatus {
    type Err = ActionError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "compressed" => Ok(Self::Compressed),
            "skipped" => Ok(Self::Skipped),
            "failed" => Ok(Self::Failed),
            "undone" => Ok(Self::Undone),
            "undo_skipped_changed" => Ok(Self::UndoSkippedChanged),
            "undo_failed" => Ok(Self::UndoFailed),
            other => Err(ActionError::CorruptedData {
                message: format!("unknown wof_compression_entries status '{other}'"),
            }),
        }
    }
}

/// Persisted row in `wof_compression_batches`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WofBatchRecord {
    pub batch_id: String,
    pub volume: String,
    pub volume_serial: u32,
    pub root_path: String,
    pub algorithm: WofAlgorithm,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub status: WofBatchStatus,
    pub total_candidates: u64,
    pub files_compressed: u64,
    pub files_skipped: u64,
    pub files_failed: u64,
    pub before_physical_bytes: u64,
    pub after_physical_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undone_at_ms: Option<i64>,
}

impl WofBatchRecord {
    /// Physical bytes saved by the compressed files in this batch.
    #[inline]
    pub const fn saved_bytes(&self) -> u64 {
        self.before_physical_bytes
            .saturating_sub(self.after_physical_bytes)
    }
}

/// Persisted row in `wof_compression_entries`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WofEntryRecord {
    pub batch_id: String,
    pub rel_path: String,
    /// 64-bit NTFS FRN / file index (bit-preserved across SQLite `INTEGER`).
    pub file_id: u64,
    /// Pre-compression WOF provider (`0` = non-WOF; only `0` is eligible for undo).
    pub before_provider: u32,
    pub before_logical_bytes: u64,
    pub before_physical_bytes: u64,
    pub before_mtime_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_provider: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_algorithm: Option<WofAlgorithm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_physical_bytes: Option<u64>,
    pub status: WofEntryStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_note: Option<String>,
}

/// Input payload for persisting a new `running` WOF batch intent before dispatching sub-batches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewWofBatch {
    pub batch_id: String,
    pub volume: String,
    pub volume_serial: u32,
    pub root_path: String,
    pub algorithm: WofAlgorithm,
    pub total_candidates: u64,
    pub created_at_ms: Option<i64>,
}

/// Per-batch entry status breakdown computed from `wof_compression_entries`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WofBatchEntryCounts {
    /// Remaining files eligible for undo (`before_provider = 0 AND status IN ('compressed', 'undo_failed')`).
    pub undoable_compressed: u64,
    pub undone: u64,
    pub undo_skipped_changed: u64,
    pub undo_failed: u64,
    pub skipped: u64,
    pub failed: u64,
    /// Worst-case expansion bytes `sum(before_logical_bytes - after_physical_bytes)` for remaining
    /// undoable entries (excluding the `64 MiB` headroom buffer).
    pub undo_expansion_bytes: u64,
}

impl WofBatchEntryCounts {
    /// Total free space required on the target volume to safely undo all remaining entries
    /// (`undo_expansion_bytes + 64 MiB`, or `0` when no undoable entries remain).
    #[inline]
    pub const fn undo_required_space_bytes(&self) -> u64 {
        if self.undoable_compressed == 0 {
            0
        } else {
            self.undo_expansion_bytes
                .saturating_add(WOF_UNDO_SPACE_HEADROOM_BYTES)
        }
    }
}

/// Query filter for `wof_compression_batches` (ordered `created_at_ms DESC, batch_id DESC`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WofBatchFilter {
    pub volume: Option<String>,
    pub status: Option<WofBatchStatus>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

/// Aggregate ledger summary for governance views.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WofLedgerSummary {
    pub total_batches: u64,
    pub active_undoable_batches: u64,
    pub interrupted_batches: u64,
    pub undone_batches: u64,
    pub total_compressed_files: u64,
    pub total_saved_bytes: u64,
}

/// Per-file status update written during `commit_undo_sub_batch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WofUndoUpdate {
    pub rel_path: String,
    pub status: WofEntryStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_note: Option<String>,
}

/// Result returned by [`run_wof_compression_session`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WofCompressRunReport {
    pub batch: WofBatchRecord,
    pub counts: WofBatchEntryCounts,
    pub cancelled: bool,
    pub sub_batches_executed: usize,
    pub audit_log_id: i64,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Result returned by [`run_wof_undo_session`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WofUndoBatchReport {
    pub batch: WofBatchRecord,
    pub counts: WofBatchEntryCounts,
    pub already_undone: bool,
    pub cancelled: bool,
    pub decompressed_count: u64,
    pub skipped_changed_count: u64,
    pub failed_count: u64,
    pub remaining_undoable_count: u64,
    pub physical_bytes_before: u64,
    pub physical_bytes_after: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_log_id: Option<i64>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Collected candidate file list for starting a WOF compression run over a directory or file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectedWofTargets {
    pub canonical_root: String,
    pub volume: String,
    pub volume_serial: u32,
    pub targets: Vec<WofTargetEntry>,
    pub total_logical_bytes: u64,
    pub total_physical_bytes: u64,
    pub skipped_count: u64,
    pub warnings: Vec<String>,
}

/// Initializes `wof_compression_batches`, `wof_compression_entries`, and their indexes on an
/// existing SQLite connection.
pub fn init_wof_ledger_schema(conn: &Connection) -> Result<(), ActionError> {
    conn.execute_batch(WOF_LEDGER_SCHEMA_SQL)?;
    Ok(())
}

/// Computes the minimum volume free space required before running `undo_wof_batch`
/// (`sum(before_logical_bytes - after_physical_bytes) + 64 MiB`, Spec 08 §6.4).
///
/// Returns `0` when `entries` is empty.
pub fn compute_undo_required_space_bytes(entries: &[WofEntryRecord]) -> u64 {
    if entries.is_empty() {
        return 0;
    }
    let expansion = entries.iter().fold(0u64, |acc, e| {
        let after_phys = e.after_physical_bytes.unwrap_or(0);
        acc.saturating_add(e.before_logical_bytes.saturating_sub(after_phys))
    });
    expansion.saturating_add(WOF_UNDO_SPACE_HEADROOM_BYTES)
}

/// Builds a strict [`WofTargetEntry`] for `WofCompactMode::Decompress` from a persisted
/// [`WofEntryRecord`], carrying `(file_id, volume_serial, after_algorithm, before_logical_bytes)`.
pub fn undo_entry_to_target_entry(entry: &WofEntryRecord, volume_serial: u32) -> WofTargetEntry {
    WofTargetEntry {
        rel_path: entry.rel_path.clone(),
        file_id: entry.file_id,
        volume_serial,
        expected_before_state: WofExpectedBeforeState::WofFileCompressed {
            algorithm: entry.after_algorithm,
            logical_bytes: Some(entry.before_logical_bytes),
        },
    }
}

/// Converts a single compress-mode [`WofFileOutcome`] into a persisted [`WofEntryRecord`].
pub fn wof_outcome_to_compress_entry(
    batch_id: &str,
    outcome: &WofFileOutcome,
    target: Option<&WofTargetEntry>,
) -> WofEntryRecord {
    let fallback_logical = target
        .and_then(|t| match t.expected_before_state {
            WofExpectedBeforeState::Uncompressed { logical_bytes }
            | WofExpectedBeforeState::WofFileCompressed { logical_bytes, .. } => logical_bytes,
        })
        .unwrap_or(0);
    let before_logical = outcome.logical_bytes.unwrap_or(fallback_logical);
    let before_physical = outcome.before_physical_bytes.unwrap_or(before_logical);
    let before_provider = outcome.before_provider.unwrap_or(0);
    let before_mtime_ms = outcome.before_mtime_ms.unwrap_or(0);

    match outcome.status {
        WofFileOutcomeStatus::Compressed => WofEntryRecord {
            batch_id: batch_id.to_string(),
            rel_path: outcome.rel_path.clone(),
            file_id: outcome.file_id,
            before_provider,
            before_logical_bytes: before_logical,
            before_physical_bytes: before_physical,
            before_mtime_ms,
            after_provider: outcome.after_provider.or(Some(WOF_PROVIDER_FILE)),
            after_algorithm: outcome.after_algorithm,
            after_physical_bytes: outcome.after_physical_bytes,
            status: WofEntryStatus::Compressed,
            error_note: outcome.note.clone(),
        },
        WofFileOutcomeStatus::NotBeneficial
        | WofFileOutcomeStatus::SkippedIdentityMismatch
        | WofFileOutcomeStatus::SkippedStateMismatch
        | WofFileOutcomeStatus::SkippedExcluded
        | WofFileOutcomeStatus::SkippedLocked
        | WofFileOutcomeStatus::SkippedNotFound => WofEntryRecord {
            batch_id: batch_id.to_string(),
            rel_path: outcome.rel_path.clone(),
            file_id: outcome.file_id,
            before_provider,
            before_logical_bytes: before_logical,
            before_physical_bytes: before_physical,
            before_mtime_ms,
            after_provider: outcome.after_provider,
            after_algorithm: outcome.after_algorithm,
            after_physical_bytes: outcome.after_physical_bytes,
            status: WofEntryStatus::Skipped,
            error_note: outcome
                .note
                .clone()
                .or_else(|| Some(format!("{:?}", outcome.status))),
        },
        WofFileOutcomeStatus::Failed | WofFileOutcomeStatus::Decompressed => WofEntryRecord {
            batch_id: batch_id.to_string(),
            rel_path: outcome.rel_path.clone(),
            file_id: outcome.file_id,
            before_provider,
            before_logical_bytes: before_logical,
            before_physical_bytes: before_physical,
            before_mtime_ms,
            after_provider: outcome.after_provider,
            after_algorithm: outcome.after_algorithm,
            after_physical_bytes: outcome.after_physical_bytes,
            status: WofEntryStatus::Failed,
            error_note: outcome
                .note
                .clone()
                .or_else(|| Some(format!("{:?}", outcome.status))),
        },
    }
}

/// Converts a single decompress-mode [`WofFileOutcome`] into a [`WofUndoUpdate`].
///
/// Any identity/state mismatch, missing file, or object type change (e.g. replaced during app
/// upgrade) is mapped to [`WofEntryStatus::UndoSkippedChanged`] so the new file is untouched.
pub fn wof_outcome_to_undo_update(outcome: &WofFileOutcome) -> WofUndoUpdate {
    match outcome.status {
        WofFileOutcomeStatus::Decompressed => WofUndoUpdate {
            rel_path: outcome.rel_path.clone(),
            status: WofEntryStatus::Undone,
            error_note: None,
        },
        WofFileOutcomeStatus::SkippedIdentityMismatch
        | WofFileOutcomeStatus::SkippedStateMismatch
        | WofFileOutcomeStatus::SkippedNotFound
        | WofFileOutcomeStatus::SkippedExcluded => WofUndoUpdate {
            rel_path: outcome.rel_path.clone(),
            status: WofEntryStatus::UndoSkippedChanged,
            error_note: outcome
                .note
                .clone()
                .or_else(|| Some(format!("skipped_changed: {:?}", outcome.status))),
        },
        WofFileOutcomeStatus::SkippedLocked
        | WofFileOutcomeStatus::Failed
        | WofFileOutcomeStatus::NotBeneficial
        | WofFileOutcomeStatus::Compressed => WofUndoUpdate {
            rel_path: outcome.rel_path.clone(),
            status: WofEntryStatus::UndoFailed,
            error_note: outcome
                .note
                .clone()
                .or_else(|| Some(format!("undo_failed: {:?}", outcome.status))),
        },
    }
}

/// SQLite-backed store for `wof_compression_batches` and `wof_compression_entries`.
///
/// Shares `<data_dir>/diskpulse.db` with `audit_logs`, `quarantine_items`, `junction_ledger`, and
/// `snapshots`, and writes audit records in the same SQLite transaction via
/// [`append_audit_log_on_conn`].
pub struct WofLedgerStore {
    conn: Connection,
}

impl WofLedgerStore {
    /// Opens (or creates) a file-backed SQLite database at `db_path` and initializes WOF + audit schemas.
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self, ActionError> {
        let path = db_path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        let store = Self { conn };
        store.configure_and_init(false)?;
        Ok(store)
    }

    /// Opens `diskpulse.db` inside a resolved portable/fallback [`DataDirResolution`].
    pub fn open_in_data_dir(data_dir: &DataDirResolution) -> Result<Self, ActionError> {
        Self::open(data_dir.db_path())
    }

    /// Opens an ephemeral in-memory SQLite database initialized with WOF + audit schemas.
    pub fn open_in_memory() -> Result<Self, ActionError> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.configure_and_init(true)?;
        Ok(store)
    }

    /// Exposes the underlying `rusqlite::Connection` for diagnostics and integration tests.
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    fn configure_and_init(&self, in_memory: bool) -> Result<(), ActionError> {
        self.conn.busy_timeout(std::time::Duration::from_secs(5))?;
        if !in_memory {
            let _ = self.conn.pragma_update(None, "journal_mode", "WAL");
            self.conn.pragma_update(None, "synchronous", "NORMAL")?;
        }
        self.conn.pragma_update(None, "temp_store", "MEMORY")?;
        self.conn.pragma_update(None, "foreign_keys", "ON")?;
        init_audit_schema(&self.conn)?;
        init_wof_ledger_schema(&self.conn)?;
        Ok(())
    }

    /// Persists a new `status = 'running'` WOF compression batch intent and appends an immutable
    /// `wof_compress` start audit log in the same SQLite transaction (Spec 08 §6.4).
    pub fn begin_batch(
        &mut self,
        new_batch: &NewWofBatch,
    ) -> Result<(WofBatchRecord, AuditLogEntry), ActionError> {
        let batch_id = new_batch.batch_id.trim();
        let root_path = new_batch.root_path.trim();
        let volume =
            normalize_drive_upper(&new_batch.volume).ok_or_else(|| ActionError::InvalidPath {
                path: new_batch.volume.clone(),
                reason: "WOF batch volume must be a drive letter such as 'C:'".to_string(),
            })?;
        if batch_id.is_empty() || root_path.is_empty() {
            return Err(ActionError::InvalidPath {
                path: root_path.to_string(),
                reason: "WOF batch_id and root_path must not be empty".to_string(),
            });
        }

        let now_ms = new_batch.created_at_ms.unwrap_or_else(current_epoch_ms);
        let record = WofBatchRecord {
            batch_id: batch_id.to_string(),
            volume: volume.clone(),
            volume_serial: new_batch.volume_serial,
            root_path: root_path.to_string(),
            algorithm: new_batch.algorithm,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            status: WofBatchStatus::Running,
            total_candidates: new_batch.total_candidates,
            files_compressed: 0,
            files_skipped: 0,
            files_failed: 0,
            before_physical_bytes: 0,
            after_physical_bytes: 0,
            undone_at_ms: None,
        };

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO wof_compression_batches (
                batch_id, volume, volume_serial, root_path, algorithm,
                created_at_ms, updated_at_ms, status,
                total_candidates, files_compressed, files_skipped, files_failed,
                before_physical_bytes, after_physical_bytes, undone_at_ms
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, 0, 0, 0, 0, NULL)",
            params![
                &record.batch_id,
                &record.volume,
                i64::from(record.volume_serial),
                &record.root_path,
                record.algorithm.as_str(),
                record.created_at_ms,
                record.updated_at_ms,
                record.status.as_str(),
                u64_to_sqlite_nonneg(record.total_candidates),
            ],
        )?;

        let detail = serde_json::json!({
            "phase": "started",
            "batch_id": record.batch_id,
            "volume": record.volume,
            "volume_serial": record.volume_serial,
            "algorithm": record.algorithm.as_str(),
            "total_candidates": record.total_candidates,
        })
        .to_string();
        let audit = append_audit_log_on_conn(
            &tx,
            &NewAuditLog::success(AuditActionType::WofCompress, &record.root_path, detail, 0)
                .with_created_at(now_ms),
        )?;

        tx.commit()?;
        Ok((record, audit))
    }

    /// Atomically commits one bounded compression sub-batch into `wof_compression_entries` and
    /// updates `wof_compression_batches` counters and physical byte totals.
    pub fn commit_compress_sub_batch(
        &mut self,
        batch_id: &str,
        entries: &[WofEntryRecord],
        updated_at_ms: Option<i64>,
    ) -> Result<WofBatchRecord, ActionError> {
        let now_ms = updated_at_ms.unwrap_or_else(current_epoch_ms);
        let tx = self.conn.transaction()?;

        let existing =
            get_batch_on_conn(&tx, batch_id)?.ok_or_else(|| ActionError::WofBatchNotFound {
                batch_id: batch_id.to_string(),
            })?;
        if existing.status != WofBatchStatus::Running {
            return Err(ActionError::InvalidWofBatchState {
                batch_id: batch_id.to_string(),
                current_status: existing.status.as_str().to_string(),
                expected: "running",
            });
        }

        if !entries.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO wof_compression_entries (
                    batch_id, rel_path, file_id, before_provider,
                    before_logical_bytes, before_physical_bytes, before_mtime_ms,
                    after_provider, after_algorithm, after_physical_bytes,
                    status, error_note
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                ON CONFLICT(batch_id, rel_path) DO UPDATE SET
                    file_id = excluded.file_id,
                    before_provider = excluded.before_provider,
                    before_logical_bytes = excluded.before_logical_bytes,
                    before_physical_bytes = excluded.before_physical_bytes,
                    before_mtime_ms = excluded.before_mtime_ms,
                    after_provider = excluded.after_provider,
                    after_algorithm = excluded.after_algorithm,
                    after_physical_bytes = excluded.after_physical_bytes,
                    status = excluded.status,
                    error_note = excluded.error_note",
            )?;

            for entry in entries {
                stmt.execute(params![
                    batch_id,
                    &entry.rel_path,
                    entry.file_id as i64,
                    i64::from(entry.before_provider),
                    u64_to_sqlite_nonneg(entry.before_logical_bytes),
                    u64_to_sqlite_nonneg(entry.before_physical_bytes),
                    entry.before_mtime_ms,
                    entry.after_provider.map(i64::from),
                    entry.after_algorithm.map(|a| a.as_str()),
                    entry.after_physical_bytes.map(u64_to_sqlite_nonneg),
                    entry.status.as_str(),
                    entry.error_note.as_deref(),
                ])?;
            }
        }

        let updated = recompute_and_update_batch_totals_on_conn(
            &tx,
            batch_id,
            WofBatchStatus::Running,
            now_ms,
            None,
        )?;
        tx.commit()?;
        Ok(updated)
    }

    /// Transitions a `running` compression batch into its terminal post-compression status
    /// (`completed` / `partial` / `cancelled`) and writes an immutable `wof_compress` audit row
    /// in the same transaction.
    pub fn finish_batch(
        &mut self,
        batch_id: &str,
        cancelled: bool,
        updated_at_ms: Option<i64>,
    ) -> Result<(WofBatchRecord, AuditLogEntry), ActionError> {
        let now_ms = updated_at_ms.unwrap_or_else(current_epoch_ms);
        let tx = self.conn.transaction()?;

        let existing =
            get_batch_on_conn(&tx, batch_id)?.ok_or_else(|| ActionError::WofBatchNotFound {
                batch_id: batch_id.to_string(),
            })?;
        if existing.status != WofBatchStatus::Running {
            return Err(ActionError::InvalidWofBatchState {
                batch_id: batch_id.to_string(),
                current_status: existing.status.as_str().to_string(),
                expected: "running",
            });
        }

        let agg = query_compression_aggregates_on_conn(&tx, batch_id)?;
        let final_status = if cancelled {
            WofBatchStatus::Cancelled
        } else if agg.files_failed > 0 {
            WofBatchStatus::Partial
        } else {
            WofBatchStatus::Completed
        };

        let updated =
            recompute_and_update_batch_totals_on_conn(&tx, batch_id, final_status, now_ms, None)?;
        let saved = updated.saved_bytes();
        let detail = serde_json::json!({
            "phase": "finished",
            "batch_id": updated.batch_id,
            "status": updated.status.as_str(),
            "algorithm": updated.algorithm.as_str(),
            "total_candidates": updated.total_candidates,
            "files_compressed": updated.files_compressed,
            "files_skipped": updated.files_skipped,
            "files_failed": updated.files_failed,
            "before_physical_bytes": updated.before_physical_bytes,
            "after_physical_bytes": updated.after_physical_bytes,
            "saved_bytes": saved,
        })
        .to_string();
        let success = matches!(final_status, WofBatchStatus::Completed)
            || (!cancelled && updated.files_compressed > 0);
        let audit_entry = if success {
            NewAuditLog::success(
                AuditActionType::WofCompress,
                &updated.root_path,
                detail,
                saved,
            )
            .with_created_at(now_ms)
        } else {
            NewAuditLog::failure(AuditActionType::WofCompress, &updated.root_path, detail)
                .with_created_at(now_ms)
                .with_reclaimed_bytes(saved)
        };
        let audit = append_audit_log_on_conn(&tx, &audit_entry)?;
        tx.commit()?;
        Ok((updated, audit))
    }

    /// Marks a specific `running` batch as `interrupted` (for example after an unrecoverable
    /// mid-run transport/IPC error) and records an immutable audit row in the same transaction.
    pub fn mark_batch_interrupted(
        &mut self,
        batch_id: &str,
        reason: &str,
        updated_at_ms: Option<i64>,
    ) -> Result<(WofBatchRecord, AuditLogEntry), ActionError> {
        let now_ms = updated_at_ms.unwrap_or_else(current_epoch_ms);
        let tx = self.conn.transaction()?;
        let existing =
            get_batch_on_conn(&tx, batch_id)?.ok_or_else(|| ActionError::WofBatchNotFound {
                batch_id: batch_id.to_string(),
            })?;
        if existing.status != WofBatchStatus::Running {
            return Err(ActionError::InvalidWofBatchState {
                batch_id: batch_id.to_string(),
                current_status: existing.status.as_str().to_string(),
                expected: "running",
            });
        }
        let updated = recompute_and_update_batch_totals_on_conn(
            &tx,
            batch_id,
            WofBatchStatus::Interrupted,
            now_ms,
            None,
        )?;
        let saved = updated.saved_bytes();
        let detail = serde_json::json!({
            "phase": "interrupted",
            "batch_id": updated.batch_id,
            "reason": reason,
            "files_compressed": updated.files_compressed,
            "saved_bytes": saved,
        })
        .to_string();
        let audit = append_audit_log_on_conn(
            &tx,
            &NewAuditLog::failure(AuditActionType::WofCompress, &updated.root_path, detail)
                .with_created_at(now_ms)
                .with_reclaimed_bytes(saved),
        )?;
        tx.commit()?;
        Ok((updated, audit))
    }

    /// Crash recovery (Spec 08 §6.4): finds every residual `status = 'running'` batch whose
    /// `batch_id` is NOT in `active_batch_ids`, transitions it to `status = 'interrupted'`,
    /// reconciles its persisted entry totals, and appends an immutable `audit_logs` entry in the
    /// same transaction. Already-committed `compressed` entries remain undoable.
    pub fn mark_stale_running_as_interrupted(
        &mut self,
        active_batch_ids: &HashSet<String>,
        now_ms: Option<i64>,
    ) -> Result<Vec<WofBatchRecord>, ActionError> {
        let now = now_ms.unwrap_or_else(current_epoch_ms);
        let tx = self.conn.transaction()?;

        let running_ids: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT batch_id FROM wof_compression_batches
                 WHERE status = 'running'
                 ORDER BY created_at_ms ASC, batch_id ASC",
            )?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            let mut ids = Vec::new();
            for row in rows {
                ids.push(row?);
            }
            ids
        };

        let mut recovered = Vec::new();
        for batch_id in running_ids {
            if active_batch_ids.contains(&batch_id) {
                continue;
            }
            let updated = recompute_and_update_batch_totals_on_conn(
                &tx,
                &batch_id,
                WofBatchStatus::Interrupted,
                now,
                None,
            )?;
            let detail = serde_json::json!({
                "phase": "startup_interrupted_recovery",
                "batch_id": updated.batch_id,
                "files_compressed": updated.files_compressed,
                "saved_bytes": updated.saved_bytes(),
            })
            .to_string();
            append_audit_log_on_conn(
                &tx,
                &NewAuditLog::failure(AuditActionType::WofCompress, &updated.root_path, detail)
                    .with_created_at(now)
                    .with_reclaimed_bytes(updated.saved_bytes()),
            )?;
            recovered.push(updated);
        }

        tx.commit()?;
        Ok(recovered)
    }

    /// Atomically commits per-file undo transitions for one sub-batch (`compressed` | `undo_failed`
    /// -> `undone` | `undo_skipped_changed` | `undo_failed`), strictly guarded by `before_provider = 0
    /// AND status IN ('compressed', 'undo_failed')`.
    pub fn commit_undo_sub_batch(
        &mut self,
        batch_id: &str,
        updates: &[WofUndoUpdate],
        updated_at_ms: Option<i64>,
    ) -> Result<WofBatchEntryCounts, ActionError> {
        let now = updated_at_ms.unwrap_or_else(current_epoch_ms);
        let tx = self.conn.transaction()?;

        let _existing =
            get_batch_on_conn(&tx, batch_id)?.ok_or_else(|| ActionError::WofBatchNotFound {
                batch_id: batch_id.to_string(),
            })?;

        if !updates.is_empty() {
            let mut stmt = tx.prepare_cached(
                "UPDATE wof_compression_entries
                 SET status = ?1, error_note = ?2
                 WHERE batch_id = ?3
                   AND rel_path = ?4
                   AND before_provider = 0
                   AND status IN ('compressed', 'undo_failed')",
            )?;
            for u in updates {
                stmt.execute(params![
                    u.status.as_str(),
                    u.error_note.as_deref(),
                    batch_id,
                    &u.rel_path,
                ])?;
            }
        }

        tx.execute(
            "UPDATE wof_compression_batches SET updated_at_ms = ?1 WHERE batch_id = ?2",
            params![now, batch_id],
        )?;
        let counts = query_entry_counts_on_conn(&tx, batch_id)?;
        tx.commit()?;
        Ok(counts)
    }

    /// Finalizes a WOF undo pass, transitioning the batch to `undone` (when zero undoable,
    /// zero `undo_skipped_changed`, and zero `undo_failed` entries remain) or `partial_undone`,
    /// and appending an immutable `wof_undo` audit record in the same transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn finalize_undo_batch(
        &mut self,
        batch_id: &str,
        cancelled: bool,
        decompressed_this_run: u64,
        skipped_changed_this_run: u64,
        failed_this_run: u64,
        physical_bytes_before: u64,
        physical_bytes_after: u64,
        now_ms: Option<i64>,
    ) -> Result<(WofBatchRecord, WofBatchEntryCounts, AuditLogEntry), ActionError> {
        let now = now_ms.unwrap_or_else(current_epoch_ms);
        let tx = self.conn.transaction()?;

        let existing =
            get_batch_on_conn(&tx, batch_id)?.ok_or_else(|| ActionError::WofBatchNotFound {
                batch_id: batch_id.to_string(),
            })?;
        let counts = query_entry_counts_on_conn(&tx, batch_id)?;

        let (new_status, undone_at) = if counts.undoable_compressed == 0
            && counts.undo_failed == 0
            && counts.undo_skipped_changed == 0
        {
            (WofBatchStatus::Undone, Some(now))
        } else if counts.undone > 0 || counts.undo_skipped_changed > 0 || counts.undo_failed > 0 {
            (WofBatchStatus::PartialUndone, None)
        } else {
            (existing.status, existing.undone_at_ms)
        };

        tx.execute(
            "UPDATE wof_compression_batches
             SET status = ?1, updated_at_ms = ?2, undone_at_ms = ?3
             WHERE batch_id = ?4",
            params![new_status.as_str(), now, undone_at, batch_id],
        )?;

        let updated =
            get_batch_on_conn(&tx, batch_id)?.ok_or_else(|| ActionError::WofBatchNotFound {
                batch_id: batch_id.to_string(),
            })?;

        let detail = serde_json::json!({
            "phase": "undo",
            "batch_id": updated.batch_id,
            "status": updated.status.as_str(),
            "cancelled": cancelled,
            "decompressed_this_run": decompressed_this_run,
            "skipped_changed_this_run": skipped_changed_this_run,
            "failed_this_run": failed_this_run,
            "remaining_undoable": counts.undoable_compressed,
            "physical_bytes_before": physical_bytes_before,
            "physical_bytes_after": physical_bytes_after,
        })
        .to_string();
        let success = !cancelled && failed_this_run == 0;
        let audit_entry = if success {
            // Undo restores uncompressed data; it never reports reclaimed bytes.
            NewAuditLog::success(AuditActionType::WofUndo, &updated.root_path, detail, 0)
                .with_created_at(now)
        } else {
            NewAuditLog::failure(AuditActionType::WofUndo, &updated.root_path, detail)
                .with_created_at(now)
        };
        let audit = append_audit_log_on_conn(&tx, &audit_entry)?;
        tx.commit()?;
        Ok((updated, counts, audit))
    }

    /// Retention policy (Spec 08 §6.4): prunes ONLY `status = 'undone'` batches older than
    /// `retention_ms` (default 90 days). Batches in any other status (including `completed`,
    /// `partial`, `interrupted`, `cancelled`, `partial_undone`, `running`) are strictly protected.
    ///
    /// `ON DELETE CASCADE` (with `PRAGMA foreign_keys = ON`) removes child rows automatically.
    pub fn prune_expired_undone_batches(
        &mut self,
        now_ms: Option<i64>,
        retention_ms: Option<i64>,
    ) -> Result<u64, ActionError> {
        let now = now_ms.unwrap_or_else(current_epoch_ms);
        let retention = retention_ms.unwrap_or(WOF_UNDONE_RETENTION_MS).max(0);
        let cutoff = now.saturating_sub(retention);

        let tx = self.conn.transaction()?;
        let deleted = tx.execute(
            "DELETE FROM wof_compression_batches
             WHERE status = 'undone'
               AND COALESCE(undone_at_ms, updated_at_ms) <= ?1",
            params![cutoff],
        )? as u64;

        if deleted > 0 {
            let detail = serde_json::json!({
                "phase": "prune_expired_undone",
                "deleted_batches": deleted,
                "cutoff_ms": cutoff,
            })
            .to_string();
            append_audit_log_on_conn(
                &tx,
                &NewAuditLog::success(AuditActionType::WofUndo, "wof_ledger", detail, 0)
                    .with_created_at(now),
            )?;
        }

        tx.commit()?;
        Ok(deleted)
    }

    /// Fetches a single batch along with its per-entry status breakdown.
    pub fn get_batch(
        &self,
        batch_id: &str,
    ) -> Result<Option<(WofBatchRecord, WofBatchEntryCounts)>, ActionError> {
        let Some(batch) = get_batch_on_conn(&self.conn, batch_id)? else {
            return Ok(None);
        };
        let counts = query_entry_counts_on_conn(&self.conn, batch_id)?;
        Ok(Some((batch, counts)))
    }

    /// Lists WOF compression batches matching `filter`, ordered newest-first
    /// (`created_at_ms DESC, batch_id DESC`), paired with per-batch entry counts.
    pub fn list_batches(
        &self,
        filter: &WofBatchFilter,
    ) -> Result<Vec<(WofBatchRecord, WofBatchEntryCounts)>, ActionError> {
        let mut sql = String::from(
            "SELECT batch_id, volume, volume_serial, root_path, algorithm,
                    created_at_ms, updated_at_ms, status,
                    total_candidates, files_compressed, files_skipped, files_failed,
                    before_physical_bytes, after_physical_bytes, undone_at_ms
             FROM wof_compression_batches",
        );
        let (where_sql, mut bind_values) = build_batch_filter_where(filter);
        sql.push_str(&where_sql);
        sql.push_str(" ORDER BY created_at_ms DESC, batch_id DESC");

        match (filter.limit, filter.offset) {
            (Some(limit), Some(offset)) => {
                bind_values.push(Value::Integer(i64::try_from(limit).unwrap_or(i64::MAX)));
                let lim_idx = bind_values.len();
                bind_values.push(Value::Integer(i64::try_from(offset).unwrap_or(i64::MAX)));
                let off_idx = bind_values.len();
                sql.push_str(&format!(" LIMIT ?{lim_idx} OFFSET ?{off_idx}"));
            }
            (Some(limit), None) => {
                bind_values.push(Value::Integer(i64::try_from(limit).unwrap_or(i64::MAX)));
                sql.push_str(&format!(" LIMIT ?{}", bind_values.len()));
            }
            (None, Some(offset)) => {
                bind_values.push(Value::Integer(i64::try_from(offset).unwrap_or(i64::MAX)));
                sql.push_str(&format!(" LIMIT -1 OFFSET ?{}", bind_values.len()));
            }
            (None, None) => {}
        }

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(
            rusqlite::params_from_iter(bind_values.iter()),
            row_to_wof_batch,
        )?;
        let mut batches = Vec::new();
        for item in rows {
            let batch = item??;
            let counts = query_entry_counts_on_conn(&self.conn, &batch.batch_id)?;
            batches.push((batch, counts));
        }
        Ok(batches)
    }

    /// Counts batches matching `filter` (ignoring `limit`/`offset`).
    pub fn count_batches(&self, filter: &WofBatchFilter) -> Result<u64, ActionError> {
        let mut sql = String::from("SELECT COUNT(*) FROM wof_compression_batches");
        let (where_sql, bind_values) = build_batch_filter_where(filter);
        sql.push_str(&where_sql);
        let raw: i64 =
            self.conn
                .query_row(&sql, rusqlite::params_from_iter(bind_values.iter()), |r| {
                    r.get(0)
                })?;
        sqlite_nonneg_to_u64(raw, "count_batches")
    }

    /// Returns total batch count across the entire WOF ledger.
    pub fn total_batch_count(&self) -> Result<u64, ActionError> {
        self.count_batches(&WofBatchFilter::default())
    }

    /// Lists ONLY entries strictly eligible for undo (`before_provider = 0 AND status IN ('compressed', 'undo_failed')`),
    /// ordered deterministically by `rel_path ASC` (Spec 08 §6.4, hardened by P1-3 so transient locks can retry).
    pub fn list_undoable_entries(
        &self,
        batch_id: &str,
    ) -> Result<Vec<WofEntryRecord>, ActionError> {
        let mut stmt = self.conn.prepare(
            "SELECT batch_id, rel_path, file_id, before_provider,
                    before_logical_bytes, before_physical_bytes, before_mtime_ms,
                    after_provider, after_algorithm, after_physical_bytes,
                    status, error_note
             FROM wof_compression_entries
             WHERE batch_id = ?1
               AND before_provider = 0
               AND status IN ('compressed', 'undo_failed')
             ORDER BY rel_path ASC",
        )?;
        let rows = stmt.query_map(params![batch_id], row_to_wof_entry)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    /// Lists entries for a batch with optional status filter and pagination.
    pub fn list_batch_entries(
        &self,
        batch_id: &str,
        status: Option<WofEntryStatus>,
        limit: Option<usize>,
        offset: Option<usize>,
    ) -> Result<Vec<WofEntryRecord>, ActionError> {
        let mut sql = String::from(
            "SELECT batch_id, rel_path, file_id, before_provider,
                    before_logical_bytes, before_physical_bytes, before_mtime_ms,
                    after_provider, after_algorithm, after_physical_bytes,
                    status, error_note
             FROM wof_compression_entries
             WHERE batch_id = ?1",
        );
        let mut bind_values: Vec<Value> = vec![Value::Text(batch_id.to_string())];
        if let Some(st) = status {
            bind_values.push(Value::Text(st.as_str().to_string()));
            sql.push_str(&format!(" AND status = ?{}", bind_values.len()));
        }
        sql.push_str(" ORDER BY rel_path ASC");

        match (limit, offset) {
            (Some(lim), Some(off)) => {
                bind_values.push(Value::Integer(i64::try_from(lim).unwrap_or(i64::MAX)));
                let lim_idx = bind_values.len();
                bind_values.push(Value::Integer(i64::try_from(off).unwrap_or(i64::MAX)));
                let off_idx = bind_values.len();
                sql.push_str(&format!(" LIMIT ?{lim_idx} OFFSET ?{off_idx}"));
            }
            (Some(lim), None) => {
                bind_values.push(Value::Integer(i64::try_from(lim).unwrap_or(i64::MAX)));
                sql.push_str(&format!(" LIMIT ?{}", bind_values.len()));
            }
            (None, Some(off)) => {
                bind_values.push(Value::Integer(i64::try_from(off).unwrap_or(i64::MAX)));
                sql.push_str(&format!(" LIMIT -1 OFFSET ?{}", bind_values.len()));
            }
            (None, None) => {}
        }

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(
            rusqlite::params_from_iter(bind_values.iter()),
            row_to_wof_entry,
        )?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    /// Computes aggregate ledger statistics across all WOF compression batches.
    pub fn summary(&self) -> Result<WofLedgerSummary, ActionError> {
        let (total, interrupted, undone, compressed_files, saved): (i64, i64, i64, i64, i64) =
            self.conn.query_row(
                "SELECT
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN status = 'interrupted' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN status = 'undone' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN status != 'undone' THEN files_compressed ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN status != 'undone' AND before_physical_bytes > after_physical_bytes
                        THEN before_physical_bytes - after_physical_bytes ELSE 0 END), 0)
                 FROM wof_compression_batches",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )?;

        let active_undoable: i64 = self.conn.query_row(
            "SELECT COUNT(DISTINCT b.batch_id)
             FROM wof_compression_batches b
             INNER JOIN wof_compression_entries e
               ON e.batch_id = b.batch_id
             WHERE b.status IN ('completed', 'partial', 'interrupted', 'cancelled', 'partial_undone')
               AND e.before_provider = 0
               AND e.status IN ('compressed', 'undo_failed')",
            [],
            |r| r.get(0),
        )?;

        Ok(WofLedgerSummary {
            total_batches: sqlite_nonneg_to_u64(total, "total_batches")?,
            active_undoable_batches: sqlite_nonneg_to_u64(
                active_undoable,
                "active_undoable_batches",
            )?,
            interrupted_batches: sqlite_nonneg_to_u64(interrupted, "interrupted_batches")?,
            undone_batches: sqlite_nonneg_to_u64(undone, "undone_batches")?,
            total_compressed_files: sqlite_nonneg_to_u64(
                compressed_files,
                "total_compressed_files",
            )?,
            total_saved_bytes: sqlite_nonneg_to_u64(saved, "total_saved_bytes")?,
        })
    }
}

/// Orchestrates a complete multi-sub-batch WOF compression run over an arbitrarily large list of
/// validated [`WofTargetEntry`] items (including 10,000+ files):
/// 1. Splits `targets` into bounded sub-batches (`<= 256` files, `< 32,000` UTF-16 chars, `<= 8 MiB`).
/// 2. Persists `status = 'running'` intent + `audit_logs` row atomically BEFORE dispatching any work.
/// 3. Dispatches each sub-batch through `dispatch_sub_batch` and commits every completed sub-batch
///    immediately to SQLite so cancellation or crashes preserve an exact undoable ledger.
/// 4. Finalizes batch status (`completed` / `partial` / `cancelled`) + `audit_logs` atomically.
#[allow(clippy::too_many_arguments)]
pub fn run_wof_compression_session<D, F>(
    store: &mut WofLedgerStore,
    batch_id: String,
    volume: &str,
    volume_serial: u32,
    target_root: &str,
    algorithm: WofAlgorithm,
    targets: &[WofTargetEntry],
    allow_compact_fallback: bool,
    cancel: Option<&CancelToken>,
    mut dispatch_sub_batch: D,
    mut on_progress: F,
) -> Result<WofCompressRunReport, ActionError>
where
    D: FnMut(
        &WofCompactBatchRequest,
        Option<&CancelToken>,
        &mut dyn FnMut(ActionProgress),
    ) -> Result<WofBatchExecutionReport, ActionError>,
    F: FnMut(ActionProgress),
{
    let norm_root = validate_wof_target_root(target_root, "wof_compact_user")?;
    let sub_batches = split_wof_target_batches(
        WofCompactMode::Compress,
        algorithm,
        &norm_root,
        targets,
        None,
    )?;

    let total_candidates = targets.len() as u64;
    let new_batch = NewWofBatch {
        batch_id: batch_id.clone(),
        volume: volume.to_string(),
        volume_serial,
        root_path: norm_root.clone(),
        algorithm,
        total_candidates,
        created_at_ms: None,
    };
    store.begin_batch(&new_batch)?;

    let mut warnings = Vec::new();
    let mut was_cancelled = false;
    let mut sub_batches_executed = 0usize;
    let mut files_done = 0u64;
    let mut bytes_done = 0u64;

    for (batch_idx, sub_entries) in sub_batches.into_iter().enumerate() {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            was_cancelled = true;
            break;
        }

        let target_map: HashMap<String, &WofTargetEntry> = sub_entries
            .iter()
            .map(|e| (e.rel_path.to_ascii_lowercase(), e))
            .collect();
        let req = WofCompactBatchRequest {
            mode: WofCompactMode::Compress,
            algorithm,
            target_root: norm_root.clone(),
            relative_paths: sub_entries.clone(),
            allow_compact_fallback,
        };

        let mut inner_progress = |ev: ActionProgress| {
            on_progress(ActionProgress {
                phase: ev.phase,
                phase_label: ev.phase_label,
                files_done: files_done.saturating_add(ev.files_done),
                files_total: Some(total_candidates),
                bytes_done: bytes_done.saturating_add(ev.bytes_done),
                bytes_total: None,
                percent: compute_percent(
                    files_done.saturating_add(ev.files_done),
                    total_candidates,
                ),
                cancellable: true,
                current_item: ev.current_item,
            });
        };

        match dispatch_sub_batch(&req, cancel, &mut inner_progress) {
            Ok(report) => {
                sub_batches_executed += 1;
                warnings.extend(report.warnings);
                let ledger_entries: Vec<WofEntryRecord> = report
                    .entries
                    .iter()
                    .map(|outcome| {
                        let key = outcome.rel_path.to_ascii_lowercase();
                        wof_outcome_to_compress_entry(
                            &batch_id,
                            outcome,
                            target_map.get(&key).copied(),
                        )
                    })
                    .collect();
                store.commit_compress_sub_batch(&batch_id, &ledger_entries, None)?;
                files_done = files_done.saturating_add(report.total_entries as u64);
                bytes_done = bytes_done.saturating_add(report.before_physical_bytes);
                on_progress(ActionProgress {
                    phase: "compressing".to_string(),
                    phase_label: format!(
                        "已完成第 {} 批 WOF 压缩（{files_done}/{total_candidates}）",
                        batch_idx + 1
                    ),
                    files_done,
                    files_total: Some(total_candidates),
                    bytes_done,
                    bytes_total: None,
                    percent: compute_percent(files_done, total_candidates),
                    cancellable: true,
                    current_item: None,
                });
            }
            Err(ActionError::Cancelled { .. }) => {
                was_cancelled = true;
                break;
            }
            Err(err) => {
                let _ = store.mark_batch_interrupted(
                    &batch_id,
                    &format!("sub-batch {} failed: {err}", batch_idx + 1),
                    None,
                );
                return Err(err);
            }
        }
    }

    let (batch, audit) = store.finish_batch(&batch_id, was_cancelled, None)?;
    let counts = store
        .get_batch(&batch_id)?
        .map(|(_, c)| c)
        .unwrap_or_default();
    Ok(WofCompressRunReport {
        batch,
        counts,
        cancelled: was_cancelled,
        sub_batches_executed,
        audit_log_id: audit.id,
        warnings,
    })
}

/// Orchestrates idempotent, space-prechecked, identity-verified undo of a single WOF batch
/// (`undo_wof_batch`, Spec 08 §6.4):
/// - Rejects `running` batches (`InvalidWofBatchState`).
/// - Returns an idempotent no-op report for already-`undone` batches (or batches with 0 undoable
///   entries) without touching disk or dispatching any sub-batch.
/// - Prechecks free space (`sum(before_logical_bytes - after_physical_bytes) + 64 MiB`).
/// - Dispatches only `before_provider = 0 AND status IN ('compressed', 'undo_failed')` entries in bounded sub-batches
///   and commits each sub-batch atomically to SQLite.
/// - Any file whose `(volume_serial, file_id, before_logical_bytes, after_provider == WOF_PROVIDER_FILE,
///   after_algorithm)` no longer matches is skipped and marked `undo_skipped_changed`.
#[allow(clippy::too_many_arguments)]
pub fn run_wof_undo_session<Q, D, F>(
    store: &mut WofLedgerStore,
    batch_id: &str,
    allow_compact_fallback: bool,
    cancel: Option<&CancelToken>,
    query_free_bytes: Q,
    mut dispatch_sub_batch: D,
    mut on_progress: F,
) -> Result<WofUndoBatchReport, ActionError>
where
    Q: Fn(&str) -> Option<u64>,
    D: FnMut(
        &WofCompactBatchRequest,
        Option<&CancelToken>,
        &mut dyn FnMut(ActionProgress),
    ) -> Result<WofBatchExecutionReport, ActionError>,
    F: FnMut(ActionProgress),
{
    let (batch, initial_counts) =
        store
            .get_batch(batch_id)?
            .ok_or_else(|| ActionError::WofBatchNotFound {
                batch_id: batch_id.to_string(),
            })?;

    if batch.status == WofBatchStatus::Running {
        return Err(ActionError::InvalidWofBatchState {
            batch_id: batch_id.to_string(),
            current_status: batch.status.as_str().to_string(),
            expected: "completed | partial | interrupted | cancelled | partial_undone",
        });
    }

    if batch.status == WofBatchStatus::Undone {
        return Ok(WofUndoBatchReport {
            batch,
            counts: initial_counts,
            already_undone: true,
            cancelled: false,
            decompressed_count: 0,
            skipped_changed_count: 0,
            failed_count: 0,
            remaining_undoable_count: 0,
            physical_bytes_before: 0,
            physical_bytes_after: 0,
            audit_log_id: None,
            warnings: Vec::new(),
        });
    }

    let undoable = store.list_undoable_entries(batch_id)?;
    if undoable.is_empty() {
        let (final_batch, final_counts, audit) =
            store.finalize_undo_batch(batch_id, false, 0, 0, 0, 0, 0, None)?;
        return Ok(WofUndoBatchReport {
            batch: final_batch,
            counts: final_counts,
            already_undone: true,
            cancelled: false,
            decompressed_count: 0,
            skipped_changed_count: 0,
            failed_count: 0,
            remaining_undoable_count: final_counts.undoable_compressed,
            physical_bytes_before: 0,
            physical_bytes_after: 0,
            audit_log_id: Some(audit.id),
            warnings: Vec::new(),
        });
    }

    // Separate any entries whose recorded post-compression metadata is incomplete or non-WOF_FILE.
    let mut valid_undoable: Vec<WofEntryRecord> = Vec::with_capacity(undoable.len());
    let mut pre_skipped_updates: Vec<WofUndoUpdate> = Vec::new();
    for entry in undoable {
        if entry.after_provider != Some(WOF_PROVIDER_FILE) || entry.after_algorithm.is_none() {
            pre_skipped_updates.push(WofUndoUpdate {
                rel_path: entry.rel_path,
                status: WofEntryStatus::UndoSkippedChanged,
                error_note: Some(format!(
                    "recorded after_provider={:?}/after_algorithm={:?} is not WOF_PROVIDER_FILE",
                    entry.after_provider, entry.after_algorithm
                )),
            });
        } else {
            valid_undoable.push(entry);
        }
    }

    // Free-space precheck BEFORE mutating any file or ledger row (Spec 08 §6.4).
    if !valid_undoable.is_empty() {
        let required_bytes = compute_undo_required_space_bytes(&valid_undoable);
        let available_bytes = query_free_bytes(&batch.volume).ok_or_else(|| {
            ActionError::Io(io::Error::other(format!(
                "unable to query free space on volume '{}' before WOF undo",
                batch.volume
            )))
        })?;
        if available_bytes < required_bytes {
            return Err(ActionError::InsufficientSpace {
                path: PathBuf::from(&batch.root_path),
                required_bytes,
                available_bytes,
            });
        }
    }

    let mut decompressed_count = 0u64;
    let mut skipped_changed_count = 0u64;
    let mut failed_count = 0u64;
    let mut physical_bytes_before = 0u64;
    let mut physical_bytes_after = 0u64;
    let mut warnings = Vec::new();
    let mut was_cancelled = false;

    if !pre_skipped_updates.is_empty() {
        skipped_changed_count =
            skipped_changed_count.saturating_add(pre_skipped_updates.len() as u64);
        store.commit_undo_sub_batch(batch_id, &pre_skipped_updates, None)?;
    }

    let targets: Vec<WofTargetEntry> = valid_undoable
        .iter()
        .map(|e| undo_entry_to_target_entry(e, batch.volume_serial))
        .collect();
    let total_targets = targets.len() as u64;
    let sub_batches = split_wof_target_batches(
        WofCompactMode::Decompress,
        batch.algorithm,
        &batch.root_path,
        &targets,
        None,
    )?;

    let mut files_done = 0u64;

    for (batch_idx, sub_entries) in sub_batches.into_iter().enumerate() {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            was_cancelled = true;
            break;
        }

        let req = WofCompactBatchRequest {
            mode: WofCompactMode::Decompress,
            algorithm: batch.algorithm,
            target_root: batch.root_path.clone(),
            relative_paths: sub_entries,
            allow_compact_fallback,
        };

        let mut inner_progress = |ev: ActionProgress| {
            on_progress(ActionProgress {
                phase: ev.phase,
                phase_label: ev.phase_label,
                files_done: files_done.saturating_add(ev.files_done),
                files_total: Some(total_targets),
                bytes_done: ev.bytes_done,
                bytes_total: ev.bytes_total,
                percent: compute_percent(files_done.saturating_add(ev.files_done), total_targets),
                cancellable: true,
                current_item: ev.current_item,
            });
        };

        match dispatch_sub_batch(&req, cancel, &mut inner_progress) {
            Ok(report) => {
                warnings.extend(report.warnings);
                let mut updates = Vec::with_capacity(report.entries.len());
                for outcome in &report.entries {
                    let u = wof_outcome_to_undo_update(outcome);
                    match u.status {
                        WofEntryStatus::Undone => {
                            decompressed_count = decompressed_count.saturating_add(1);
                            physical_bytes_before = physical_bytes_before
                                .saturating_add(outcome.before_physical_bytes.unwrap_or(0));
                            physical_bytes_after = physical_bytes_after
                                .saturating_add(outcome.after_physical_bytes.unwrap_or(0));
                        }
                        WofEntryStatus::UndoSkippedChanged => {
                            skipped_changed_count = skipped_changed_count.saturating_add(1);
                        }
                        WofEntryStatus::UndoFailed => {
                            failed_count = failed_count.saturating_add(1);
                        }
                        _ => {}
                    }
                    updates.push(u);
                }
                store.commit_undo_sub_batch(batch_id, &updates, None)?;
                files_done = files_done.saturating_add(report.total_entries as u64);
                on_progress(ActionProgress {
                    phase: "decompressing".to_string(),
                    phase_label: format!(
                        "已完成第 {} 批 WOF 撤销（{files_done}/{total_targets}）",
                        batch_idx + 1
                    ),
                    files_done,
                    files_total: Some(total_targets),
                    bytes_done: physical_bytes_after,
                    bytes_total: None,
                    percent: compute_percent(files_done, total_targets),
                    cancellable: true,
                    current_item: None,
                });
            }
            Err(ActionError::Cancelled { .. }) => {
                was_cancelled = true;
                break;
            }
            Err(err) => {
                // Persist partial undo progress before surfacing the transport/backend error.
                let _ = store.finalize_undo_batch(
                    batch_id,
                    false,
                    decompressed_count,
                    skipped_changed_count,
                    failed_count.saturating_add(1),
                    physical_bytes_before,
                    physical_bytes_after,
                    None,
                );
                return Err(err);
            }
        }
    }

    let (final_batch, final_counts, audit) = store.finalize_undo_batch(
        batch_id,
        was_cancelled,
        decompressed_count,
        skipped_changed_count,
        failed_count,
        physical_bytes_before,
        physical_bytes_after,
        None,
    )?;

    Ok(WofUndoBatchReport {
        batch: final_batch,
        counts: final_counts,
        already_undone: false,
        cancelled: was_cancelled,
        decompressed_count,
        skipped_changed_count,
        failed_count,
        remaining_undoable_count: final_counts.undoable_compressed,
        physical_bytes_before,
        physical_bytes_after,
        audit_log_id: Some(audit.id),
        warnings,
    })
}

/// Collects live, eligible, identity-pinned [`WofTargetEntry`] candidates beneath `target_root`
/// for `WofInPlaceCompress`, honoring all Spec 08 §6.2 hard exclusions and `PathGuard` compress
/// rules.
pub fn collect_wof_compress_targets(
    target_root: &Path,
    guard: &PathGuard,
    known_ai_weight_dirs: &[String],
    cancel: Option<&CancelToken>,
) -> Result<CollectedWofTargets, ActionError> {
    let raw_root = target_root.to_string_lossy().to_string();
    let norm_root = validate_wof_target_root(&raw_root, "wof_compact_user")?;
    let canonical_root = guard.ensure_compress_allowed_on_disk(Path::new(&norm_root))?;
    let volume =
        extract_drive_upper_str(&canonical_root).ok_or_else(|| ActionError::InvalidPath {
            path: canonical_root.clone(),
            reason: "WOF target root must have a Windows drive prefix".to_string(),
        })?;

    let root_snap = WindowsWofBatchBackend.inspect_target_root(Path::new(&norm_root))?;
    let known_ai_lower: Vec<String> = known_ai_weight_dirs
        .iter()
        .map(|d| {
            d.trim()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_ascii_lowercase()
        })
        .filter(|d| !d.is_empty())
        .collect();

    struct PendingCandidate {
        rel_path: String,
        full_path: PathBuf,
        dir_idx: usize,
        is_bin: bool,
    }
    struct DirStats {
        path_lower: String,
        total_bytes: u64,
        ai_weight_bytes: u64,
    }

    let mut dirs: Vec<DirStats> = Vec::new();
    let mut pending: Vec<PendingCandidate> = Vec::new();
    let mut queue: VecDeque<(PathBuf, String, usize)> = VecDeque::new();
    let mut skipped_count = 0u64;
    let mut warnings = Vec::new();

    queue.push_back((PathBuf::from(&norm_root), String::new(), 0));

    while let Some((dir_path, rel_prefix, depth)) = queue.pop_front() {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "collect_targets".to_string(),
                message: "WOF 候选收集已取消".to_string(),
            });
        }
        if depth > WOF_MAX_WALK_DEPTH {
            warnings.push(format!(
                "已跳过超过最大遍历深度 ({WOF_MAX_WALK_DEPTH}) 的目录: {}",
                dir_path.display()
            ));
            continue;
        }

        let dir_idx = dirs.len();
        dirs.push(DirStats {
            path_lower: dir_path
                .to_string_lossy()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_ascii_lowercase(),
            total_bytes: 0,
            ai_weight_bytes: 0,
        });

        let read_dir = match fs::read_dir(&dir_path) {
            Ok(rd) => rd,
            Err(err) => {
                skipped_count = skipped_count.saturating_add(1);
                warnings.push(format!("无法读取目录 '{}': {err}", dir_path.display()));
                continue;
            }
        };

        let mut entries: Vec<fs::DirEntry> = Vec::new();
        for item in read_dir {
            if let Ok(de) = item {
                entries.push(de);
            } else {
                skipped_count = skipped_count.saturating_add(1);
            }
        }
        entries.sort_by_key(|e| e.file_name());

        for de in entries {
            if cancel.is_some_and(CancelToken::is_cancelled) {
                return Err(ActionError::Cancelled {
                    phase: "collect_targets".to_string(),
                    message: "WOF 候选收集已取消".to_string(),
                });
            }
            let name_os = de.file_name();
            let Some(name_str) = name_os.to_str() else {
                skipped_count = skipped_count.saturating_add(1);
                continue;
            };
            let child_path = de.path();
            let meta = match fs::symlink_metadata(&child_path) {
                Ok(m) => m,
                Err(_) => {
                    skipped_count = skipped_count.saturating_add(1);
                    continue;
                }
            };
            let rel = if rel_prefix.is_empty() {
                name_str.to_string()
            } else {
                format!(r"{rel_prefix}\{name_str}")
            };

            if meta.is_dir() {
                if is_metadata_reparse_point(&meta)
                    || is_anti_cheat_dir_name(name_str)
                    || guard
                        .ensure_compress_allowed(&child_path.to_string_lossy())
                        .is_err()
                {
                    skipped_count = skipped_count.saturating_add(1);
                    continue;
                }
                queue.push_back((child_path, rel, depth + 1));
                continue;
            }

            if !meta.is_file() {
                skipped_count = skipped_count.saturating_add(1);
                continue;
            }

            let logical_bytes = meta.len();
            dirs[dir_idx].total_bytes = dirs[dir_idx].total_bytes.saturating_add(logical_bytes);
            if is_ai_weight_fingerprint_file(name_str) {
                dirs[dir_idx].ai_weight_bytes =
                    dirs[dir_idx].ai_weight_bytes.saturating_add(logical_bytes);
            }

            let win_attrs = metadata_win_attrs(&meta);
            if classify_cheap_file_exclusion(name_str, logical_bytes, win_attrs).is_some() {
                skipped_count = skipped_count.saturating_add(1);
                continue;
            }

            let norm_rel = match validate_wof_relative_path(&rel, "wof_compact_user") {
                Ok(r) => r,
                Err(_) => {
                    skipped_count = skipped_count.saturating_add(1);
                    continue;
                }
            };

            let is_bin = name_str
                .rsplit_once('.')
                .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("bin"));
            pending.push(PendingCandidate {
                rel_path: norm_rel,
                full_path: child_path,
                dir_idx,
                is_bin,
            });
        }
    }

    let ai_dir_mask: Vec<bool> = dirs
        .iter()
        .map(|d| {
            let matches_known = known_ai_lower.iter().any(|k| {
                d.path_lower == *k
                    || (d.path_lower.len() > k.len()
                        && d.path_lower.starts_with(k)
                        && d.path_lower.as_bytes()[k.len()] == b'\\')
            });
            let matches_inline = d.total_bytes >= WOF_AI_WEIGHT_MIN_DIR_BYTES
                && d.ai_weight_bytes.saturating_mul(100)
                    > d.total_bytes.saturating_mul(WOF_AI_WEIGHT_MIN_RATIO_PCT);
            matches_known || matches_inline
        })
        .collect();

    let mut targets = Vec::with_capacity(pending.len());
    let mut total_logical_bytes = 0u64;
    let mut total_physical_bytes = 0u64;

    for cand in pending {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "collect_targets".to_string(),
                message: "WOF 候选收集已取消".to_string(),
            });
        }
        if cand.is_bin && ai_dir_mask.get(cand.dir_idx).copied().unwrap_or(false) {
            skipped_count = skipped_count.saturating_add(1);
            continue;
        }
        let snap = match WindowsWofBatchBackend.inspect_file_identity(&cand.full_path) {
            Ok(s) => s,
            Err(_) => {
                skipped_count = skipped_count.saturating_add(1);
                continue;
            }
        };
        if snap.is_dir
            || snap.volume_serial != root_snap.volume_serial
            || snap.hard_link_count != 1
            || snap.reparse_kind != ReparsePointKind::None
            || snap.backing_provider != 0
            || snap.file_id == 0
        {
            skipped_count = skipped_count.saturating_add(1);
            continue;
        }
        total_logical_bytes = total_logical_bytes.saturating_add(snap.logical_bytes);
        total_physical_bytes = total_physical_bytes.saturating_add(snap.physical_bytes);
        targets.push(WofTargetEntry {
            rel_path: cand.rel_path,
            file_id: snap.file_id,
            volume_serial: snap.volume_serial,
            expected_before_state: WofExpectedBeforeState::Uncompressed {
                logical_bytes: Some(snap.logical_bytes),
            },
        });
    }

    Ok(CollectedWofTargets {
        canonical_root,
        volume,
        volume_serial: root_snap.volume_serial,
        targets,
        total_logical_bytes,
        total_physical_bytes,
        skipped_count,
        warnings,
    })
}

fn compute_percent(done: u64, total: u64) -> Option<u8> {
    Some(
        done.saturating_mul(100)
            .checked_div(total)
            .map_or(100, |p| p.min(100)) as u8,
    )
}

fn metadata_win_attrs(meta: &fs::Metadata) -> u32 {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes()
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        0
    }
}

struct CompressionAggregates {
    files_compressed: u64,
    files_skipped: u64,
    files_failed: u64,
    before_physical_bytes: u64,
    after_physical_bytes: u64,
}

fn query_compression_aggregates_on_conn(
    conn: &Connection,
    batch_id: &str,
) -> Result<CompressionAggregates, ActionError> {
    let (comp, skip, fail, before_b, after_b): (i64, i64, i64, i64, i64) = conn.query_row(
        "SELECT
            COALESCE(SUM(CASE WHEN status IN ('compressed', 'undone', 'undo_skipped_changed', 'undo_failed') THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN status = 'skipped' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN status IN ('compressed', 'undone', 'undo_skipped_changed', 'undo_failed') THEN before_physical_bytes ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN status IN ('compressed', 'undone', 'undo_skipped_changed', 'undo_failed') THEN COALESCE(after_physical_bytes, before_physical_bytes) ELSE 0 END), 0)
         FROM wof_compression_entries
         WHERE batch_id = ?1",
        params![batch_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
    )?;
    Ok(CompressionAggregates {
        files_compressed: sqlite_nonneg_to_u64(comp, "files_compressed")?,
        files_skipped: sqlite_nonneg_to_u64(skip, "files_skipped")?,
        files_failed: sqlite_nonneg_to_u64(fail, "files_failed")?,
        before_physical_bytes: sqlite_nonneg_to_u64(before_b, "before_physical_bytes")?,
        after_physical_bytes: sqlite_nonneg_to_u64(after_b, "after_physical_bytes")?,
    })
}

fn recompute_and_update_batch_totals_on_conn(
    conn: &Connection,
    batch_id: &str,
    status: WofBatchStatus,
    updated_at_ms: i64,
    undone_at_ms: Option<i64>,
) -> Result<WofBatchRecord, ActionError> {
    let agg = query_compression_aggregates_on_conn(conn, batch_id)?;
    let changed = conn.execute(
        "UPDATE wof_compression_batches
         SET status = ?1,
             updated_at_ms = ?2,
             files_compressed = ?3,
             files_skipped = ?4,
             files_failed = ?5,
             before_physical_bytes = ?6,
             after_physical_bytes = ?7,
             undone_at_ms = COALESCE(?8, undone_at_ms)
         WHERE batch_id = ?9",
        params![
            status.as_str(),
            updated_at_ms,
            u64_to_sqlite_nonneg(agg.files_compressed),
            u64_to_sqlite_nonneg(agg.files_skipped),
            u64_to_sqlite_nonneg(agg.files_failed),
            u64_to_sqlite_nonneg(agg.before_physical_bytes),
            u64_to_sqlite_nonneg(agg.after_physical_bytes),
            undone_at_ms,
            batch_id,
        ],
    )?;
    if changed == 0 {
        return Err(ActionError::WofBatchNotFound {
            batch_id: batch_id.to_string(),
        });
    }
    get_batch_on_conn(conn, batch_id)?.ok_or_else(|| ActionError::WofBatchNotFound {
        batch_id: batch_id.to_string(),
    })
}

fn query_entry_counts_on_conn(
    conn: &Connection,
    batch_id: &str,
) -> Result<WofBatchEntryCounts, ActionError> {
    let (undoable, undone, skipped_changed, undo_failed, skipped, failed, expansion): (
        i64,
        i64,
        i64,
        i64,
        i64,
        i64,
        i64,
    ) = conn.query_row(
        "SELECT
            COALESCE(SUM(CASE WHEN before_provider = 0 AND status IN ('compressed', 'undo_failed') THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN status = 'undone' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN status = 'undo_skipped_changed' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN status = 'undo_failed' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN status = 'skipped' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE
                WHEN before_provider = 0 AND status IN ('compressed', 'undo_failed')
                     AND before_logical_bytes > COALESCE(after_physical_bytes, 0)
                THEN before_logical_bytes - COALESCE(after_physical_bytes, 0)
                ELSE 0
            END), 0)
         FROM wof_compression_entries
         WHERE batch_id = ?1",
        params![batch_id],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            ))
        },
    )?;

    Ok(WofBatchEntryCounts {
        undoable_compressed: sqlite_nonneg_to_u64(undoable, "undoable_compressed")?,
        undone: sqlite_nonneg_to_u64(undone, "undone")?,
        undo_skipped_changed: sqlite_nonneg_to_u64(skipped_changed, "undo_skipped_changed")?,
        undo_failed: sqlite_nonneg_to_u64(undo_failed, "undo_failed")?,
        skipped: sqlite_nonneg_to_u64(skipped, "skipped")?,
        failed: sqlite_nonneg_to_u64(failed, "failed")?,
        undo_expansion_bytes: sqlite_nonneg_to_u64(expansion, "undo_expansion_bytes")?,
    })
}

fn get_batch_on_conn(
    conn: &Connection,
    batch_id: &str,
) -> Result<Option<WofBatchRecord>, ActionError> {
    let row = conn
        .query_row(
            "SELECT batch_id, volume, volume_serial, root_path, algorithm,
                    created_at_ms, updated_at_ms, status,
                    total_candidates, files_compressed, files_skipped, files_failed,
                    before_physical_bytes, after_physical_bytes, undone_at_ms
             FROM wof_compression_batches
             WHERE batch_id = ?1",
            params![batch_id],
            row_to_wof_batch,
        )
        .optional()?;
    row.transpose()
}

fn build_batch_filter_where(filter: &WofBatchFilter) -> (String, Vec<Value>) {
    let mut clauses = Vec::new();
    let mut bind_values = Vec::new();

    if let Some(ref vol) = filter.volume {
        if let Some(norm) = normalize_drive_upper(vol) {
            bind_values.push(Value::Text(norm));
            clauses.push(format!("UPPER(volume) = ?{}", bind_values.len()));
        }
    }
    if let Some(status) = filter.status {
        bind_values.push(Value::Text(status.as_str().to_string()));
        clauses.push(format!("status = ?{}", bind_values.len()));
    }

    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", clauses.join(" AND "))
    };
    (where_sql, bind_values)
}

fn sqlite_nonneg_to_u32(raw: i64, col: &str) -> Result<u32, ActionError> {
    u32::try_from(raw).map_err(|_| ActionError::CorruptedData {
        message: format!("column '{col}' out of u32 range: {raw}"),
    })
}

fn row_to_wof_batch(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<WofBatchRecord, ActionError>> {
    let batch_id: String = row.get(0)?;
    let volume: String = row.get(1)?;
    let volume_serial_raw: i64 = row.get(2)?;
    let root_path: String = row.get(3)?;
    let algorithm_raw: String = row.get(4)?;
    let created_at_ms: i64 = row.get(5)?;
    let updated_at_ms: i64 = row.get(6)?;
    let status_raw: String = row.get(7)?;
    let total_candidates_raw: i64 = row.get(8)?;
    let files_compressed_raw: i64 = row.get(9)?;
    let files_skipped_raw: i64 = row.get(10)?;
    let files_failed_raw: i64 = row.get(11)?;
    let before_physical_raw: i64 = row.get(12)?;
    let after_physical_raw: i64 = row.get(13)?;
    let undone_at_ms: Option<i64> = row.get(14)?;

    Ok((|| {
        Ok(WofBatchRecord {
            batch_id,
            volume,
            volume_serial: sqlite_nonneg_to_u32(volume_serial_raw, "volume_serial")?,
            root_path,
            algorithm: WofAlgorithm::from_str(&algorithm_raw)?,
            created_at_ms,
            updated_at_ms,
            status: WofBatchStatus::from_str(&status_raw)?,
            total_candidates: sqlite_nonneg_to_u64(total_candidates_raw, "total_candidates")?,
            files_compressed: sqlite_nonneg_to_u64(files_compressed_raw, "files_compressed")?,
            files_skipped: sqlite_nonneg_to_u64(files_skipped_raw, "files_skipped")?,
            files_failed: sqlite_nonneg_to_u64(files_failed_raw, "files_failed")?,
            before_physical_bytes: sqlite_nonneg_to_u64(
                before_physical_raw,
                "before_physical_bytes",
            )?,
            after_physical_bytes: sqlite_nonneg_to_u64(after_physical_raw, "after_physical_bytes")?,
            undone_at_ms,
        })
    })())
}

fn row_to_wof_entry(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<WofEntryRecord, ActionError>> {
    let batch_id: String = row.get(0)?;
    let rel_path: String = row.get(1)?;
    let file_id_raw: i64 = row.get(2)?;
    let before_provider_raw: i64 = row.get(3)?;
    let before_logical_raw: i64 = row.get(4)?;
    let before_physical_raw: i64 = row.get(5)?;
    let before_mtime_ms: i64 = row.get(6)?;
    let after_provider_raw: Option<i64> = row.get(7)?;
    let after_algorithm_raw: Option<String> = row.get(8)?;
    let after_physical_raw: Option<i64> = row.get(9)?;
    let status_raw: String = row.get(10)?;
    let error_note: Option<String> = row.get(11)?;

    Ok((|| {
        let after_provider = match after_provider_raw {
            Some(v) => Some(sqlite_nonneg_to_u32(v, "after_provider")?),
            None => None,
        };
        let after_algorithm = match after_algorithm_raw {
            Some(ref s) if !s.trim().is_empty() => Some(WofAlgorithm::from_str(s)?),
            _ => None,
        };
        let after_physical_bytes = match after_physical_raw {
            Some(v) => Some(sqlite_nonneg_to_u64(v, "after_physical_bytes")?),
            None => None,
        };
        Ok(WofEntryRecord {
            batch_id,
            rel_path,
            file_id: file_id_raw as u64,
            before_provider: sqlite_nonneg_to_u32(before_provider_raw, "before_provider")?,
            before_logical_bytes: sqlite_nonneg_to_u64(before_logical_raw, "before_logical_bytes")?,
            before_physical_bytes: sqlite_nonneg_to_u64(
                before_physical_raw,
                "before_physical_bytes",
            )?,
            before_mtime_ms,
            after_provider,
            after_algorithm,
            after_physical_bytes,
            status: WofEntryStatus::from_str(&status_raw)?,
            error_note,
        })
    })())
}
