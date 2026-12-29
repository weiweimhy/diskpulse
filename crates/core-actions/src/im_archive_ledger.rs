//! V1.7 SQLite ledger for WeChat / QQ cold media cross-drive archiving and exact per-file
//! restoration (`im_archive_batches`, `im_archive_entries`, `E5.1a`, Spec 09 §3.2 & §7.2).
//!
//! Safety & durability invariants:
//! - Persisted exclusively inside `<data_dir>/diskpulse.db` by the normal-privilege UI process
//!   (Helper / Service never write UI SQLite directly).
//! - Persists a `status = 'running'` batch intent together with an immutable `im_cold_archive`
//!   `audit_logs` row via [`append_audit_log_on_conn`] in the same SQLite transaction BEFORE
//!   copying or removing any media file.
//! - Commits bounded sub-batches (`<= 128` files) atomically into `im_archive_entries` and
//!   recomputes `im_archive_batches` counters/bytes so cancellation or crash preserves an exact,
//!   SHA-256 verified restore index for every already-archived file.
//! - On startup or ledger query, any residual `status = 'running'` batch without an active
//!   in-process task is automatically transitioned to `status = 'interrupted'` in the same
//!   transaction as an immutable `audit_logs` row; all already-committed `archived` entries remain
//!   restorable.

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::path::Path;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use core_protocol::DataDirResolution;
use rusqlite::{params, types::Value, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::audit::{
    append_audit_log_on_conn, init_audit_schema, AuditActionType, AuditLogEntry, NewAuditLog,
};
use crate::error::ActionError;
use crate::quarantine::{current_epoch_ms, sqlite_nonneg_to_u64, u64_to_sqlite_nonneg};
use crate::relocation_ledger::append_limit_offset;

/// Maximum per-transaction sub-batch size for IM cold media archive commits (Spec 09 §7.2).
pub const IM_ARCHIVE_COMMIT_CHUNK_SIZE: usize = 128;

static IM_ARCHIVE_BATCH_ID_SEQ: AtomicU64 = AtomicU64::new(1);

/// Exact V1.7 SQLite schema for `im_archive_batches` and `im_archive_entries`
/// (`docs/specs/09-V1.7原生迁移与源头改道规格.md §3.2`).
pub const IM_ARCHIVE_LEDGER_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS im_archive_batches (
    batch_id           TEXT PRIMARY KEY,
    app_kind           TEXT NOT NULL,
    account_label      TEXT NOT NULL,
    source_root        TEXT NOT NULL,
    archive_root       TEXT NOT NULL,
    min_age_days       INTEGER NOT NULL,
    status             TEXT NOT NULL,
    total_files        INTEGER NOT NULL DEFAULT 0,
    archived_files     INTEGER NOT NULL DEFAULT 0,
    restored_files     INTEGER NOT NULL DEFAULT 0,
    failed_files       INTEGER NOT NULL DEFAULT 0,
    archived_bytes     INTEGER NOT NULL DEFAULT 0,
    manifest_path      TEXT NOT NULL,
    created_at_ms      INTEGER NOT NULL,
    updated_at_ms      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_im_archive_batches_created
    ON im_archive_batches (created_at_ms DESC);

CREATE TABLE IF NOT EXISTS im_archive_entries (
    batch_id           TEXT NOT NULL,
    rel_path           TEXT NOT NULL,
    media_category     TEXT NOT NULL,
    orig_full_path     TEXT NOT NULL,
    archive_full_path  TEXT NOT NULL,
    file_size          INTEGER NOT NULL,
    physical_bytes     INTEGER NOT NULL,
    mtime_ms           INTEGER NOT NULL,
    sha256             TEXT NOT NULL,
    status             TEXT NOT NULL,
    error_note         TEXT,
    PRIMARY KEY (batch_id, rel_path),
    FOREIGN KEY (batch_id) REFERENCES im_archive_batches(batch_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_im_archive_entries_status
    ON im_archive_entries (batch_id, status);
"#;

/// Generates a unique `im_archive_batches.batch_id`.
pub fn generate_im_archive_batch_id() -> String {
    let seq = IM_ARCHIVE_BATCH_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("imarc-{}-{}-{seq}", current_epoch_ms(), std::process::id())
}

/// Initializes `im_archive_batches`, `im_archive_entries`, and their indexes on an existing
/// SQLite connection.
pub fn init_im_archive_ledger_schema(conn: &Connection) -> Result<(), ActionError> {
    conn.execute_batch(IM_ARCHIVE_LEDGER_SCHEMA_SQL)?;
    Ok(())
}

/// Supported IM client family persisted in `im_archive_batches.app_kind` (Spec 09 §3.2 & §7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImArchiveAppKind {
    WechatV3,
    WechatV4,
    Ntqq,
    QqLegacy,
}

impl ImArchiveAppKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WechatV3 => "wechat_v3",
            Self::WechatV4 => "wechat_v4",
            Self::Ntqq => "ntqq",
            Self::QqLegacy => "qq_legacy",
        }
    }
}

impl fmt::Display for ImArchiveAppKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ImArchiveAppKind {
    type Err = ActionError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "wechat_v3" => Ok(Self::WechatV3),
            "wechat_v4" => Ok(Self::WechatV4),
            "ntqq" => Ok(Self::Ntqq),
            "qq_legacy" => Ok(Self::QqLegacy),
            other => Err(ActionError::CorruptedData {
                message: format!("unknown im_archive_batches app_kind '{other}'"),
            }),
        }
    }
}

/// Persisted batch lifecycle status in `im_archive_batches.status` (Spec 09 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImArchiveBatchStatus {
    Running,
    Completed,
    Partial,
    Interrupted,
    Cancelled,
    Restored,
    PartialRestored,
}

impl ImArchiveBatchStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Partial => "partial",
            Self::Interrupted => "interrupted",
            Self::Cancelled => "cancelled",
            Self::Restored => "restored",
            Self::PartialRestored => "partial_restored",
        }
    }

    /// Returns `true` when this batch status permits running `restore_im_archive_batch`.
    #[inline]
    pub const fn is_restorable_status(self) -> bool {
        matches!(
            self,
            Self::Completed
                | Self::Partial
                | Self::Interrupted
                | Self::Cancelled
                | Self::PartialRestored
        )
    }
}

impl fmt::Display for ImArchiveBatchStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ImArchiveBatchStatus {
    type Err = ActionError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "running" => Ok(Self::Running),
            "completed" => Ok(Self::Completed),
            "partial" => Ok(Self::Partial),
            "interrupted" => Ok(Self::Interrupted),
            "cancelled" => Ok(Self::Cancelled),
            "restored" => Ok(Self::Restored),
            "partial_restored" => Ok(Self::PartialRestored),
            other => Err(ActionError::CorruptedData {
                message: format!("unknown im_archive_batches status '{other}'"),
            }),
        }
    }
}

/// Whitelisted cold media category persisted in `im_archive_entries.media_category` (Spec 09 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImArchiveMediaCategory {
    Video,
    File,
    Image,
}

impl ImArchiveMediaCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Video => "video",
            Self::File => "file",
            Self::Image => "image",
        }
    }
}

impl fmt::Display for ImArchiveMediaCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ImArchiveMediaCategory {
    type Err = ActionError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "video" => Ok(Self::Video),
            "file" => Ok(Self::File),
            "image" => Ok(Self::Image),
            other => Err(ActionError::CorruptedData {
                message: format!("unknown im_archive_entries media_category '{other}'"),
            }),
        }
    }
}

/// Per-file entry lifecycle status in `im_archive_entries.status` (Spec 09 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImArchiveEntryStatus {
    Archived,
    Failed,
    Restored,
    RestoreSkippedConflict,
    RestoreFailed,
}

impl ImArchiveEntryStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Archived => "archived",
            Self::Failed => "failed",
            Self::Restored => "restored",
            Self::RestoreSkippedConflict => "restore_skipped_conflict",
            Self::RestoreFailed => "restore_failed",
        }
    }

    /// Returns `true` when this entry can be targeted by a restore pass.
    #[inline]
    pub const fn is_restorable_entry(self) -> bool {
        matches!(
            self,
            Self::Archived | Self::RestoreFailed | Self::RestoreSkippedConflict
        )
    }

    /// Returns `true` for valid restore outcome statuses written by `commit_restore_sub_batch`.
    #[inline]
    pub const fn is_restore_outcome(self) -> bool {
        matches!(
            self,
            Self::Restored | Self::RestoreSkippedConflict | Self::RestoreFailed
        )
    }
}

impl fmt::Display for ImArchiveEntryStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ImArchiveEntryStatus {
    type Err = ActionError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "archived" => Ok(Self::Archived),
            "failed" => Ok(Self::Failed),
            "restored" => Ok(Self::Restored),
            "restore_skipped_conflict" => Ok(Self::RestoreSkippedConflict),
            "restore_failed" => Ok(Self::RestoreFailed),
            other => Err(ActionError::CorruptedData {
                message: format!("unknown im_archive_entries status '{other}'"),
            }),
        }
    }
}

/// Persisted row in `im_archive_batches` (Spec 09 §3.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImArchiveBatchRecord {
    pub batch_id: String,
    pub app_kind: ImArchiveAppKind,
    pub account_label: String,
    pub source_root: String,
    pub archive_root: String,
    pub min_age_days: u32,
    pub status: ImArchiveBatchStatus,
    pub total_files: u64,
    pub archived_files: u64,
    pub restored_files: u64,
    pub failed_files: u64,
    pub archived_bytes: u64,
    pub manifest_path: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// Persisted row in `im_archive_entries` (Spec 09 §3.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImArchiveEntryRecord {
    pub batch_id: String,
    pub rel_path: String,
    pub media_category: ImArchiveMediaCategory,
    pub orig_full_path: String,
    pub archive_full_path: String,
    pub file_size: u64,
    pub physical_bytes: u64,
    pub mtime_ms: i64,
    pub sha256: String,
    pub status: ImArchiveEntryStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_note: Option<String>,
}

/// Input payload for persisting a new `status = 'running'` IM cold media archive batch intent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewImArchiveBatch {
    pub batch_id: String,
    pub app_kind: ImArchiveAppKind,
    pub account_label: String,
    pub source_root: String,
    pub archive_root: String,
    pub min_age_days: u32,
    pub total_files: u64,
    pub manifest_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_ms: Option<i64>,
}

/// Per-batch entry status breakdown computed from `im_archive_entries`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImArchiveBatchEntryCounts {
    pub archived: u64,
    pub failed: u64,
    pub restored: u64,
    pub restore_skipped_conflict: u64,
    pub restore_failed: u64,
    /// Remaining files still in the archive that can be restored (`archived + restore_failed + restore_skipped_conflict`).
    pub restorable_files: u64,
    /// Logical byte sum of remaining restorable entries for pre-restore space checks.
    pub restorable_bytes: u64,
}

/// Query filter for `im_archive_batches` (ordered `created_at_ms DESC, batch_id DESC`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImArchiveBatchFilter {
    pub app_kind: Option<ImArchiveAppKind>,
    pub status: Option<ImArchiveBatchStatus>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

/// Aggregate ledger summary across `im_archive_batches` for governance views.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImArchiveLedgerSummary {
    pub total_batches: u64,
    pub restorable_batches: u64,
    pub interrupted_batches: u64,
    pub restored_batches: u64,
    pub total_archived_files: u64,
    pub total_restored_files: u64,
    pub total_archived_bytes: u64,
}

/// Per-file status update written during `commit_restore_sub_batch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImArchiveRestoreUpdate {
    pub rel_path: String,
    pub status: ImArchiveEntryStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_note: Option<String>,
}

/// SQLite-backed store for `im_archive_batches` and `im_archive_entries` sharing
/// `<data_dir>/diskpulse.db` with `audit_logs` and all other DiskPulse ledgers.
pub struct ImArchiveLedgerStore {
    conn: Connection,
}

impl ImArchiveLedgerStore {
    /// Opens (or creates) a file-backed SQLite database at `db_path` and initializes IM archive
    /// + `audit_logs` schemas.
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

    /// Opens an ephemeral in-memory SQLite database initialized with IM archive + `audit_logs`.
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
        init_im_archive_ledger_schema(&self.conn)?;
        Ok(())
    }

    /// Persists a new `status = 'running'` IM cold media archive batch intent and appends an
    /// immutable `im_cold_archive` start audit row in the same SQLite transaction (Spec 09 §7.2).
    pub fn begin_batch(
        &mut self,
        new_batch: &NewImArchiveBatch,
    ) -> Result<(ImArchiveBatchRecord, AuditLogEntry), ActionError> {
        let batch_id = new_batch.batch_id.trim();
        let account_label = new_batch.account_label.trim();
        let source_root = new_batch.source_root.trim();
        let archive_root = new_batch.archive_root.trim();
        let manifest_path = new_batch.manifest_path.trim();

        if batch_id.is_empty()
            || account_label.is_empty()
            || source_root.is_empty()
            || archive_root.is_empty()
            || manifest_path.is_empty()
        {
            return Err(ActionError::InvalidPath {
                path: source_root.to_string(),
                reason: "IM archive batch_id, account_label, source_root, archive_root, and manifest_path must not be empty".to_string(),
            });
        }

        let now_ms = new_batch.created_at_ms.unwrap_or_else(current_epoch_ms);
        let record = ImArchiveBatchRecord {
            batch_id: batch_id.to_string(),
            app_kind: new_batch.app_kind,
            account_label: account_label.to_string(),
            source_root: source_root.to_string(),
            archive_root: archive_root.to_string(),
            min_age_days: new_batch.min_age_days,
            status: ImArchiveBatchStatus::Running,
            total_files: new_batch.total_files,
            archived_files: 0,
            restored_files: 0,
            failed_files: 0,
            archived_bytes: 0,
            manifest_path: manifest_path.to_string(),
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO im_archive_batches (
                batch_id, app_kind, account_label, source_root, archive_root,
                min_age_days, status, total_files, archived_files, restored_files,
                failed_files, archived_bytes, manifest_path, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, 0, 0, 0, ?9, ?10, ?11)",
            params![
                &record.batch_id,
                record.app_kind.as_str(),
                &record.account_label,
                &record.source_root,
                &record.archive_root,
                i64::from(record.min_age_days),
                record.status.as_str(),
                u64_to_sqlite_nonneg(record.total_files),
                &record.manifest_path,
                record.created_at_ms,
                record.updated_at_ms,
            ],
        )?;

        let detail = serde_json::json!({
            "phase": "started",
            "batch_id": record.batch_id,
            "app_kind": record.app_kind.as_str(),
            "account_label": record.account_label,
            "source_root": record.source_root,
            "archive_root": record.archive_root,
            "min_age_days": record.min_age_days,
            "total_files": record.total_files,
        })
        .to_string();
        let audit = append_audit_log_on_conn(
            &tx,
            &NewAuditLog::success(
                AuditActionType::ImColdArchive,
                &record.source_root,
                detail,
                0,
            )
            .with_created_at(now_ms),
        )?;

        tx.commit()?;
        Ok((record, audit))
    }

    /// Atomically commits one bounded archive sub-batch (`<= 128` files) into `im_archive_entries`
    /// and refreshes `im_archive_batches` counters and archived physical byte totals.
    pub fn commit_archive_sub_batch(
        &mut self,
        batch_id: &str,
        entries: &[ImArchiveEntryRecord],
        updated_at_ms: Option<i64>,
    ) -> Result<ImArchiveBatchRecord, ActionError> {
        let now_ms = updated_at_ms.unwrap_or_else(current_epoch_ms);
        let tx = self.conn.transaction()?;

        let existing = get_batch_on_conn(&tx, batch_id)?.ok_or_else(|| {
            ActionError::ImArchiveBatchNotFound {
                batch_id: batch_id.to_string(),
            }
        })?;
        if existing.status != ImArchiveBatchStatus::Running {
            return Err(ActionError::InvalidImArchiveBatchState {
                batch_id: batch_id.to_string(),
                current_status: existing.status.as_str().to_string(),
                expected: "running",
            });
        }

        if !entries.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO im_archive_entries (
                    batch_id, rel_path, media_category, orig_full_path, archive_full_path,
                    file_size, physical_bytes, mtime_ms, sha256, status, error_note
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT(batch_id, rel_path) DO UPDATE SET
                    media_category = excluded.media_category,
                    orig_full_path = excluded.orig_full_path,
                    archive_full_path = excluded.archive_full_path,
                    file_size = excluded.file_size,
                    physical_bytes = excluded.physical_bytes,
                    mtime_ms = excluded.mtime_ms,
                    sha256 = excluded.sha256,
                    status = excluded.status,
                    error_note = excluded.error_note",
            )?;

            for entry in entries {
                stmt.execute(params![
                    batch_id,
                    &entry.rel_path,
                    entry.media_category.as_str(),
                    &entry.orig_full_path,
                    &entry.archive_full_path,
                    u64_to_sqlite_nonneg(entry.file_size),
                    u64_to_sqlite_nonneg(entry.physical_bytes),
                    entry.mtime_ms,
                    &entry.sha256,
                    entry.status.as_str(),
                    entry.error_note.as_deref(),
                ])?;
            }
        }

        let updated = recompute_and_update_batch_totals_on_conn(
            &tx,
            batch_id,
            ImArchiveBatchStatus::Running,
            now_ms,
        )?;
        tx.commit()?;
        Ok(updated)
    }

    /// Transitions a `running` IM archive batch into its terminal post-archive status
    /// (`completed` / `partial` / `cancelled`) and appends an immutable `im_cold_archive` audit
    /// row in the same SQLite transaction.
    pub fn finish_batch(
        &mut self,
        batch_id: &str,
        cancelled: bool,
        updated_at_ms: Option<i64>,
    ) -> Result<(ImArchiveBatchRecord, AuditLogEntry), ActionError> {
        let now_ms = updated_at_ms.unwrap_or_else(current_epoch_ms);
        let tx = self.conn.transaction()?;

        let existing = get_batch_on_conn(&tx, batch_id)?.ok_or_else(|| {
            ActionError::ImArchiveBatchNotFound {
                batch_id: batch_id.to_string(),
            }
        })?;
        if existing.status != ImArchiveBatchStatus::Running {
            return Err(ActionError::InvalidImArchiveBatchState {
                batch_id: batch_id.to_string(),
                current_status: existing.status.as_str().to_string(),
                expected: "running",
            });
        }

        let agg = query_batch_aggregates_on_conn(&tx, batch_id)?;
        let final_status = if cancelled {
            ImArchiveBatchStatus::Cancelled
        } else if agg.failed_files > 0 {
            ImArchiveBatchStatus::Partial
        } else {
            ImArchiveBatchStatus::Completed
        };

        let updated =
            recompute_and_update_batch_totals_on_conn(&tx, batch_id, final_status, now_ms)?;
        let detail = serde_json::json!({
            "phase": "finished",
            "batch_id": updated.batch_id,
            "app_kind": updated.app_kind.as_str(),
            "status": updated.status.as_str(),
            "total_files": updated.total_files,
            "archived_files": updated.archived_files,
            "failed_files": updated.failed_files,
            "cross_volume_moved_bytes": updated.archived_bytes,
            "archive_root": updated.archive_root,
        })
        .to_string();
        let success = matches!(final_status, ImArchiveBatchStatus::Completed)
            || (!cancelled && updated.archived_files > 0);
        let audit_entry = if success {
            NewAuditLog::success(
                AuditActionType::ImColdArchive,
                &updated.source_root,
                detail,
                updated.archived_bytes,
            )
            .with_created_at(now_ms)
        } else {
            NewAuditLog::failure(AuditActionType::ImColdArchive, &updated.source_root, detail)
                .with_created_at(now_ms)
                .with_reclaimed_bytes(updated.archived_bytes)
        };
        let audit = append_audit_log_on_conn(&tx, &audit_entry)?;
        tx.commit()?;
        Ok((updated, audit))
    }

    /// Marks a specific `running` IM archive batch as `interrupted` and writes an immutable
    /// `im_cold_archive` audit row in the same SQLite transaction.
    pub fn mark_batch_interrupted(
        &mut self,
        batch_id: &str,
        reason: &str,
        updated_at_ms: Option<i64>,
    ) -> Result<(ImArchiveBatchRecord, AuditLogEntry), ActionError> {
        let now_ms = updated_at_ms.unwrap_or_else(current_epoch_ms);
        let tx = self.conn.transaction()?;
        let existing = get_batch_on_conn(&tx, batch_id)?.ok_or_else(|| {
            ActionError::ImArchiveBatchNotFound {
                batch_id: batch_id.to_string(),
            }
        })?;
        if existing.status != ImArchiveBatchStatus::Running {
            return Err(ActionError::InvalidImArchiveBatchState {
                batch_id: batch_id.to_string(),
                current_status: existing.status.as_str().to_string(),
                expected: "running",
            });
        }

        let updated = recompute_and_update_batch_totals_on_conn(
            &tx,
            batch_id,
            ImArchiveBatchStatus::Interrupted,
            now_ms,
        )?;
        let detail = serde_json::json!({
            "phase": "interrupted",
            "batch_id": updated.batch_id,
            "app_kind": updated.app_kind.as_str(),
            "reason": reason.trim(),
            "archived_files": updated.archived_files,
            "cross_volume_moved_bytes": updated.archived_bytes,
        })
        .to_string();
        let audit = append_audit_log_on_conn(
            &tx,
            &NewAuditLog::failure(AuditActionType::ImColdArchive, &updated.source_root, detail)
                .with_created_at(now_ms)
                .with_reclaimed_bytes(updated.archived_bytes),
        )?;
        tx.commit()?;
        Ok((updated, audit))
    }

    /// Startup / query crash recovery (Spec 09 §3.2): transitions every residual `status = 'running'`
    /// IM archive batch whose `batch_id` is NOT in `active_batch_ids` to `status = 'interrupted'`,
    /// reconciles persisted entry totals, and appends an immutable `audit_logs` record in the same
    /// transaction. Already-committed `archived` entries remain restorable.
    pub fn mark_stale_running_as_interrupted(
        &mut self,
        active_batch_ids: &HashSet<String>,
        now_ms: Option<i64>,
    ) -> Result<Vec<ImArchiveBatchRecord>, ActionError> {
        let now = now_ms.unwrap_or_else(current_epoch_ms);
        let tx = self.conn.transaction()?;

        let running_ids: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT batch_id FROM im_archive_batches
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
                ImArchiveBatchStatus::Interrupted,
                now,
            )?;
            let detail = serde_json::json!({
                "phase": "startup_interrupted_recovery",
                "batch_id": updated.batch_id,
                "app_kind": updated.app_kind.as_str(),
                "archived_files": updated.archived_files,
                "cross_volume_moved_bytes": updated.archived_bytes,
            })
            .to_string();
            append_audit_log_on_conn(
                &tx,
                &NewAuditLog::failure(AuditActionType::ImColdArchive, &updated.source_root, detail)
                    .with_created_at(now)
                    .with_reclaimed_bytes(updated.archived_bytes),
            )?;
            recovered.push(updated);
        }

        tx.commit()?;
        Ok(recovered)
    }

    /// Atomically commits per-file restore transitions (`archived` | `restore_failed` |
    /// `restore_skipped_conflict` -> `restored` | `restore_skipped_conflict` | `restore_failed`)
    /// without ever mutating already-`restored` or archive-`failed` rows.
    pub fn commit_restore_sub_batch(
        &mut self,
        batch_id: &str,
        updates: &[ImArchiveRestoreUpdate],
        updated_at_ms: Option<i64>,
    ) -> Result<ImArchiveBatchEntryCounts, ActionError> {
        for u in updates {
            if !u.status.is_restore_outcome() {
                return Err(ActionError::InvalidImArchiveBatchState {
                    batch_id: batch_id.to_string(),
                    current_status: u.status.as_str().to_string(),
                    expected: "restored | restore_skipped_conflict | restore_failed",
                });
            }
        }

        let now = updated_at_ms.unwrap_or_else(current_epoch_ms);
        let tx = self.conn.transaction()?;
        let existing = get_batch_on_conn(&tx, batch_id)?.ok_or_else(|| {
            ActionError::ImArchiveBatchNotFound {
                batch_id: batch_id.to_string(),
            }
        })?;
        if !existing.status.is_restorable_status() {
            return Err(ActionError::InvalidImArchiveBatchState {
                batch_id: batch_id.to_string(),
                current_status: existing.status.as_str().to_string(),
                expected: "completed | partial | interrupted | cancelled | partial_restored",
            });
        }

        if !updates.is_empty() {
            let mut stmt = tx.prepare_cached(
                "UPDATE im_archive_entries
                 SET status = ?1, error_note = ?2
                 WHERE batch_id = ?3
                   AND rel_path = ?4
                   AND status IN ('archived', 'restore_failed', 'restore_skipped_conflict')",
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

        let agg = query_batch_aggregates_on_conn(&tx, batch_id)?;
        tx.execute(
            "UPDATE im_archive_batches
             SET restored_files = ?1, updated_at_ms = ?2
             WHERE batch_id = ?3",
            params![u64_to_sqlite_nonneg(agg.restored_files), now, batch_id],
        )?;
        let counts = query_entry_counts_on_conn(&tx, batch_id)?;
        tx.commit()?;
        Ok(counts)
    }

    /// Finalizes a restore pass, updating `im_archive_batches.status` (`restored` when zero
    /// restorable files remain, or `partial_restored` when some files were restored / skipped /
    /// failed) and appending an immutable `im_cold_restore` audit row in the same transaction.
    pub fn finalize_restore_batch(
        &mut self,
        batch_id: &str,
        cancelled: bool,
        restored_this_run: u64,
        skipped_conflict_this_run: u64,
        failed_this_run: u64,
        now_ms: Option<i64>,
    ) -> Result<
        (
            ImArchiveBatchRecord,
            ImArchiveBatchEntryCounts,
            AuditLogEntry,
        ),
        ActionError,
    > {
        let now = now_ms.unwrap_or_else(current_epoch_ms);
        let tx = self.conn.transaction()?;
        let existing = get_batch_on_conn(&tx, batch_id)?.ok_or_else(|| {
            ActionError::ImArchiveBatchNotFound {
                batch_id: batch_id.to_string(),
            }
        })?;
        let counts = query_entry_counts_on_conn(&tx, batch_id)?;

        let new_status = if counts.restorable_files == 0 && counts.restored > 0 {
            ImArchiveBatchStatus::Restored
        } else if counts.restored > 0
            || counts.restore_skipped_conflict > 0
            || counts.restore_failed > 0
        {
            ImArchiveBatchStatus::PartialRestored
        } else {
            existing.status
        };

        let updated = recompute_and_update_batch_totals_on_conn(&tx, batch_id, new_status, now)?;
        let detail = serde_json::json!({
            "phase": "restore",
            "batch_id": updated.batch_id,
            "app_kind": updated.app_kind.as_str(),
            "status": updated.status.as_str(),
            "cancelled": cancelled,
            "restored_this_run": restored_this_run,
            "skipped_conflict_this_run": skipped_conflict_this_run,
            "failed_this_run": failed_this_run,
            "remaining_restorable": counts.restorable_files,
        })
        .to_string();
        let success = !cancelled && failed_this_run == 0;
        let audit_entry = if success {
            // Restoring archived media back to source volume never claims reclaimed space.
            NewAuditLog::success(
                AuditActionType::ImColdRestore,
                &updated.source_root,
                detail,
                0,
            )
            .with_created_at(now)
        } else {
            NewAuditLog::failure(AuditActionType::ImColdRestore, &updated.source_root, detail)
                .with_created_at(now)
        };
        let audit = append_audit_log_on_conn(&tx, &audit_entry)?;
        tx.commit()?;
        Ok((updated, counts, audit))
    }

    /// Fetches a single batch paired with its per-entry status breakdown.
    pub fn get_batch(
        &self,
        batch_id: &str,
    ) -> Result<Option<(ImArchiveBatchRecord, ImArchiveBatchEntryCounts)>, ActionError> {
        let Some(batch) = get_batch_on_conn(&self.conn, batch_id)? else {
            return Ok(None);
        };
        let counts = query_entry_counts_on_conn(&self.conn, batch_id)?;
        Ok(Some((batch, counts)))
    }

    /// Lists IM cold media archive batches matching `filter`, ordered newest-first
    /// (`created_at_ms DESC, batch_id DESC`), paired with per-entry status counts.
    pub fn list_batches(
        &self,
        filter: &ImArchiveBatchFilter,
    ) -> Result<Vec<(ImArchiveBatchRecord, ImArchiveBatchEntryCounts)>, ActionError> {
        let mut sql = String::from(
            "SELECT batch_id, app_kind, account_label, source_root, archive_root,
                    min_age_days, status, total_files, archived_files, restored_files,
                    failed_files, archived_bytes, manifest_path, created_at_ms, updated_at_ms
             FROM im_archive_batches",
        );
        let (where_sql, mut bind_values) = build_batch_filter_where(filter);
        sql.push_str(&where_sql);
        sql.push_str(" ORDER BY created_at_ms DESC, batch_id DESC");
        append_limit_offset(&mut sql, &mut bind_values, filter.limit, filter.offset);

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(
            rusqlite::params_from_iter(bind_values.iter()),
            row_to_im_archive_batch,
        )?;
        let mut out = Vec::new();
        for item in rows {
            let batch = item??;
            let counts = query_entry_counts_on_conn(&self.conn, &batch.batch_id)?;
            out.push((batch, counts));
        }
        Ok(out)
    }

    /// Lists persisted per-file entries for a batch, optionally filtered by entry status.
    pub fn list_entries(
        &self,
        batch_id: &str,
        status: Option<ImArchiveEntryStatus>,
    ) -> Result<Vec<ImArchiveEntryRecord>, ActionError> {
        let mut sql = String::from(
            "SELECT batch_id, rel_path, media_category, orig_full_path, archive_full_path,
                    file_size, physical_bytes, mtime_ms, sha256, status, error_note
             FROM im_archive_entries
             WHERE batch_id = ?1",
        );
        let mut bind_values = vec![Value::Text(batch_id.to_string())];
        if let Some(st) = status {
            bind_values.push(Value::Text(st.as_str().to_string()));
            sql.push_str(&format!(" AND status = ?{}", bind_values.len()));
        }
        sql.push_str(" ORDER BY rel_path ASC");

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(
            rusqlite::params_from_iter(bind_values.iter()),
            row_to_im_archive_entry,
        )?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    /// Counts batches matching `filter` (ignoring `limit` and `offset`).
    pub fn count_filtered(&self, filter: &ImArchiveBatchFilter) -> Result<u64, ActionError> {
        let mut sql = String::from("SELECT COUNT(*) FROM im_archive_batches");
        let (where_sql, bind_values) = build_batch_filter_where(filter);
        sql.push_str(&where_sql);
        let raw: i64 =
            self.conn
                .query_row(&sql, rusqlite::params_from_iter(bind_values.iter()), |r| {
                    r.get(0)
                })?;
        sqlite_nonneg_to_u64(raw, "im_archive_batches.count_filtered")
    }

    /// Computes aggregate ledger statistics across all `im_archive_batches` rows.
    pub fn summary(&self) -> Result<ImArchiveLedgerSummary, ActionError> {
        let (total, restorable, interrupted, restored, archived_files, restored_files, archived_bytes): (
            i64,
            i64,
            i64,
            i64,
            i64,
            i64,
            i64,
        ) = self.conn.query_row(
            "SELECT
                COUNT(*),
                COALESCE(SUM(CASE WHEN status IN ('completed', 'partial', 'interrupted', 'cancelled', 'partial_restored') AND archived_files > restored_files THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'interrupted' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'restored' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(archived_files), 0),
                COALESCE(SUM(restored_files), 0),
                COALESCE(SUM(archived_bytes), 0)
             FROM im_archive_batches",
            [],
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

        Ok(ImArchiveLedgerSummary {
            total_batches: sqlite_nonneg_to_u64(total, "total_batches")?,
            restorable_batches: sqlite_nonneg_to_u64(restorable, "restorable_batches")?,
            interrupted_batches: sqlite_nonneg_to_u64(interrupted, "interrupted_batches")?,
            restored_batches: sqlite_nonneg_to_u64(restored, "restored_batches")?,
            total_archived_files: sqlite_nonneg_to_u64(archived_files, "total_archived_files")?,
            total_restored_files: sqlite_nonneg_to_u64(restored_files, "total_restored_files")?,
            total_archived_bytes: sqlite_nonneg_to_u64(archived_bytes, "total_archived_bytes")?,
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct BatchAggregates {
    archived_files: u64,
    restored_files: u64,
    failed_files: u64,
    archived_bytes: u64,
}

fn query_batch_aggregates_on_conn(
    conn: &Connection,
    batch_id: &str,
) -> Result<BatchAggregates, ActionError> {
    let (archived, restored, failed, archived_bytes): (i64, i64, i64, i64) = conn.query_row(
        "SELECT
            COALESCE(SUM(CASE WHEN status IN ('archived', 'restored', 'restore_skipped_conflict', 'restore_failed') THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN status = 'restored' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN status IN ('archived', 'restored', 'restore_skipped_conflict', 'restore_failed') THEN physical_bytes ELSE 0 END), 0)
         FROM im_archive_entries
         WHERE batch_id = ?1",
        params![batch_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;

    Ok(BatchAggregates {
        archived_files: sqlite_nonneg_to_u64(archived, "archived_files")?,
        restored_files: sqlite_nonneg_to_u64(restored, "restored_files")?,
        failed_files: sqlite_nonneg_to_u64(failed, "failed_files")?,
        archived_bytes: sqlite_nonneg_to_u64(archived_bytes, "archived_bytes")?,
    })
}

fn recompute_and_update_batch_totals_on_conn(
    conn: &Connection,
    batch_id: &str,
    status: ImArchiveBatchStatus,
    updated_at_ms: i64,
) -> Result<ImArchiveBatchRecord, ActionError> {
    let agg = query_batch_aggregates_on_conn(conn, batch_id)?;
    let changed = conn.execute(
        "UPDATE im_archive_batches
         SET status = ?1,
             archived_files = ?2,
             restored_files = ?3,
             failed_files = ?4,
             archived_bytes = ?5,
             updated_at_ms = ?6
         WHERE batch_id = ?7",
        params![
            status.as_str(),
            u64_to_sqlite_nonneg(agg.archived_files),
            u64_to_sqlite_nonneg(agg.restored_files),
            u64_to_sqlite_nonneg(agg.failed_files),
            u64_to_sqlite_nonneg(agg.archived_bytes),
            updated_at_ms,
            batch_id,
        ],
    )?;
    if changed == 0 {
        return Err(ActionError::ImArchiveBatchNotFound {
            batch_id: batch_id.to_string(),
        });
    }
    get_batch_on_conn(conn, batch_id)?.ok_or_else(|| ActionError::ImArchiveBatchNotFound {
        batch_id: batch_id.to_string(),
    })
}

fn query_entry_counts_on_conn(
    conn: &Connection,
    batch_id: &str,
) -> Result<ImArchiveBatchEntryCounts, ActionError> {
    let (archived, failed, restored, skipped_conflict, restore_failed, restorable_bytes): (
        i64,
        i64,
        i64,
        i64,
        i64,
        i64,
    ) = conn.query_row(
        "SELECT
            COALESCE(SUM(CASE WHEN status = 'archived' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN status = 'restored' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN status = 'restore_skipped_conflict' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN status = 'restore_failed' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN status IN ('archived', 'restore_failed', 'restore_skipped_conflict') THEN file_size ELSE 0 END), 0)
         FROM im_archive_entries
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
            ))
        },
    )?;

    let archived_u = sqlite_nonneg_to_u64(archived, "archived")?;
    let restore_skipped_conflict_u =
        sqlite_nonneg_to_u64(skipped_conflict, "restore_skipped_conflict")?;
    let restore_failed_u = sqlite_nonneg_to_u64(restore_failed, "restore_failed")?;

    Ok(ImArchiveBatchEntryCounts {
        archived: archived_u,
        failed: sqlite_nonneg_to_u64(failed, "failed")?,
        restored: sqlite_nonneg_to_u64(restored, "restored")?,
        restore_skipped_conflict: restore_skipped_conflict_u,
        restore_failed: restore_failed_u,
        restorable_files: archived_u
            .saturating_add(restore_skipped_conflict_u)
            .saturating_add(restore_failed_u),
        restorable_bytes: sqlite_nonneg_to_u64(restorable_bytes, "restorable_bytes")?,
    })
}

fn get_batch_on_conn(
    conn: &Connection,
    batch_id: &str,
) -> Result<Option<ImArchiveBatchRecord>, ActionError> {
    let row = conn
        .query_row(
            "SELECT batch_id, app_kind, account_label, source_root, archive_root,
                    min_age_days, status, total_files, archived_files, restored_files,
                    failed_files, archived_bytes, manifest_path, created_at_ms, updated_at_ms
             FROM im_archive_batches
             WHERE batch_id = ?1",
            params![batch_id],
            row_to_im_archive_batch,
        )
        .optional()?;
    row.transpose()
}

fn build_batch_filter_where(filter: &ImArchiveBatchFilter) -> (String, Vec<Value>) {
    let mut clauses: Vec<String> = Vec::new();
    let mut bind_values: Vec<Value> = Vec::new();

    if let Some(app_kind) = filter.app_kind {
        bind_values.push(Value::Text(app_kind.as_str().to_string()));
        clauses.push(format!("app_kind = ?{}", bind_values.len()));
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

fn row_to_im_archive_batch(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<ImArchiveBatchRecord, ActionError>> {
    let batch_id: String = row.get(0)?;
    let app_kind_raw: String = row.get(1)?;
    let account_label: String = row.get(2)?;
    let source_root: String = row.get(3)?;
    let archive_root: String = row.get(4)?;
    let min_age_days_raw: i64 = row.get(5)?;
    let status_raw: String = row.get(6)?;
    let total_files_raw: i64 = row.get(7)?;
    let archived_files_raw: i64 = row.get(8)?;
    let restored_files_raw: i64 = row.get(9)?;
    let failed_files_raw: i64 = row.get(10)?;
    let archived_bytes_raw: i64 = row.get(11)?;
    let manifest_path: String = row.get(12)?;
    let created_at_ms: i64 = row.get(13)?;
    let updated_at_ms: i64 = row.get(14)?;

    Ok((|| {
        let min_age_days =
            u32::try_from(min_age_days_raw).map_err(|_| ActionError::CorruptedData {
                message: format!("column 'min_age_days' out of u32 range: {min_age_days_raw}"),
            })?;
        Ok(ImArchiveBatchRecord {
            batch_id,
            app_kind: ImArchiveAppKind::from_str(&app_kind_raw)?,
            account_label,
            source_root,
            archive_root,
            min_age_days,
            status: ImArchiveBatchStatus::from_str(&status_raw)?,
            total_files: sqlite_nonneg_to_u64(total_files_raw, "total_files")?,
            archived_files: sqlite_nonneg_to_u64(archived_files_raw, "archived_files")?,
            restored_files: sqlite_nonneg_to_u64(restored_files_raw, "restored_files")?,
            failed_files: sqlite_nonneg_to_u64(failed_files_raw, "failed_files")?,
            archived_bytes: sqlite_nonneg_to_u64(archived_bytes_raw, "archived_bytes")?,
            manifest_path,
            created_at_ms,
            updated_at_ms,
        })
    })())
}

fn row_to_im_archive_entry(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<ImArchiveEntryRecord, ActionError>> {
    let batch_id: String = row.get(0)?;
    let rel_path: String = row.get(1)?;
    let category_raw: String = row.get(2)?;
    let orig_full_path: String = row.get(3)?;
    let archive_full_path: String = row.get(4)?;
    let file_size_raw: i64 = row.get(5)?;
    let physical_bytes_raw: i64 = row.get(6)?;
    let mtime_ms: i64 = row.get(7)?;
    let sha256: String = row.get(8)?;
    let status_raw: String = row.get(9)?;
    let error_note: Option<String> = row.get(10)?;

    Ok((|| {
        Ok(ImArchiveEntryRecord {
            batch_id,
            rel_path,
            media_category: ImArchiveMediaCategory::from_str(&category_raw)?,
            orig_full_path,
            archive_full_path,
            file_size: sqlite_nonneg_to_u64(file_size_raw, "file_size")?,
            physical_bytes: sqlite_nonneg_to_u64(physical_bytes_raw, "physical_bytes")?,
            mtime_ms,
            sha256,
            status: ImArchiveEntryStatus::from_str(&status_raw)?,
            error_note,
        })
    })())
}
