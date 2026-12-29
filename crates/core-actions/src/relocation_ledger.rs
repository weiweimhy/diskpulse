//! V1.7 unified SQLite ledger for native relocations and source redirections
//! (`relocation_records`, `E5.1a`, Spec 09 §3.2).
//!
//! Covers:
//! - Windows Known Folder redirection (`known_folder`, `E5.2b`)
//! - Config-aware AI model / toolchain / package manager relocation (`config_relocate`, `E5.3a–b`)
//! - MSIX / Store package native volume move (`msix_move`, `E5.5b`)
//!
//! Durability & audit invariants:
//! - Owned exclusively by the normal-privilege UI process inside `<data_dir>/diskpulse.db`
//!   (Helper / Service never write UI SQLite directly).
//! - Every lifecycle transition (`begin_record`, `finish_record`, `mark_interrupted`,
//!   `mark_stale_running_as_interrupted`, `mark_rolled_back`) commits its immutable `audit_logs`
//!   record in the SAME SQLite transaction via [`append_audit_log_on_conn`].
//! - On startup or ledger inspection, any residual `status = 'running'` record whose `record_id`
//!   is not actively executing in-process is automatically transitioned to `status = 'interrupted'`
//!   while preserving `before_state_json` and `config_backup_path` for safe rollback.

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

static RELOCATION_RECORD_ID_SEQ: AtomicU64 = AtomicU64::new(1);

/// Exact V1.7 SQLite schema for `relocation_records`
/// (`docs/specs/09-V1.7原生迁移与源头改道规格.md §3.2`).
pub const RELOCATION_RECORDS_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS relocation_records (
    record_id          TEXT PRIMARY KEY,
    relocation_kind    TEXT NOT NULL,
    adapter_id         TEXT NOT NULL,
    display_name       TEXT NOT NULL,
    source_path        TEXT NOT NULL,
    target_path        TEXT NOT NULL,
    moved_bytes        INTEGER NOT NULL DEFAULT 0,
    file_count         INTEGER NOT NULL DEFAULT 0,
    status             TEXT NOT NULL,
    reversible         INTEGER NOT NULL DEFAULT 1,
    before_state_json  TEXT NOT NULL,
    after_state_json   TEXT,
    config_backup_path TEXT,
    note               TEXT,
    created_at_ms      INTEGER NOT NULL,
    updated_at_ms      INTEGER NOT NULL,
    rolled_back_at_ms  INTEGER
);

CREATE INDEX IF NOT EXISTS idx_relocation_records_kind_updated
    ON relocation_records (relocation_kind, updated_at_ms DESC);
"#;

/// Generates a unique `relocation_records.record_id`.
pub fn generate_relocation_record_id() -> String {
    let seq = RELOCATION_RECORD_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("reloc-{}-{}-{seq}", current_epoch_ms(), std::process::id())
}

/// Initializes `relocation_records` and its index on an existing SQLite connection.
pub fn init_relocation_ledger_schema(conn: &Connection) -> Result<(), ActionError> {
    conn.execute_batch(RELOCATION_RECORDS_SCHEMA_SQL)?;
    Ok(())
}

/// Persisted relocation category in `relocation_records.relocation_kind` (Spec 09 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelocationKind {
    KnownFolder,
    ConfigRelocate,
    MsixMove,
}

impl RelocationKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KnownFolder => "known_folder",
            Self::ConfigRelocate => "config_relocate",
            Self::MsixMove => "msix_move",
        }
    }

    /// Maps this relocation category to its canonical [`AuditActionType`].
    pub const fn audit_action_type(self) -> AuditActionType {
        match self {
            Self::KnownFolder => AuditActionType::KnownFolderRedirect,
            Self::ConfigRelocate => AuditActionType::ConfigRelocate,
            Self::MsixMove => AuditActionType::MsixNativeMove,
        }
    }
}

impl fmt::Display for RelocationKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RelocationKind {
    type Err = ActionError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "known_folder" => Ok(Self::KnownFolder),
            "config_relocate" => Ok(Self::ConfigRelocate),
            "msix_move" => Ok(Self::MsixMove),
            other => Err(ActionError::CorruptedData {
                message: format!("unknown relocation_records relocation_kind '{other}'"),
            }),
        }
    }
}

/// Persisted lifecycle status in `relocation_records.status` (Spec 09 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelocationStatus {
    Running,
    Active,
    Partial,
    Interrupted,
    RolledBack,
    Failed,
}

impl RelocationStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Active => "active",
            Self::Partial => "partial",
            Self::Interrupted => "interrupted",
            Self::RolledBack => "rolled_back",
            Self::Failed => "failed",
        }
    }

    /// Returns `true` when this record status allows invoking one-click rollback.
    #[inline]
    pub const fn is_rollbackable_status(self) -> bool {
        matches!(self, Self::Active | Self::Partial | Self::Interrupted)
    }
}

impl fmt::Display for RelocationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RelocationStatus {
    type Err = ActionError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "running" => Ok(Self::Running),
            "active" => Ok(Self::Active),
            "partial" => Ok(Self::Partial),
            "interrupted" => Ok(Self::Interrupted),
            "rolled_back" => Ok(Self::RolledBack),
            "failed" => Ok(Self::Failed),
            other => Err(ActionError::CorruptedData {
                message: format!("unknown relocation_records status '{other}'"),
            }),
        }
    }
}

/// Persisted row in `relocation_records` (Spec 09 §3.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelocationRecord {
    pub record_id: String,
    pub relocation_kind: RelocationKind,
    pub adapter_id: String,
    pub display_name: String,
    pub source_path: String,
    pub target_path: String,
    pub moved_bytes: u64,
    pub file_count: u64,
    pub status: RelocationStatus,
    pub reversible: bool,
    pub before_state_json: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_state_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_backup_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rolled_back_at_ms: Option<i64>,
}

impl RelocationRecord {
    /// Returns `true` when this record is marked reversible and in a rollbackable lifecycle state.
    #[inline]
    pub const fn can_rollback(&self) -> bool {
        self.reversible && self.status.is_rollbackable_status()
    }
}

/// Input payload for persisting a new `status = 'running'` relocation intent before mutating disk,
/// registry, or tool configuration files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewRelocationRecord {
    pub record_id: String,
    pub relocation_kind: RelocationKind,
    pub adapter_id: String,
    pub display_name: String,
    pub source_path: String,
    pub target_path: String,
    pub reversible: bool,
    pub before_state_json: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_backup_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_ms: Option<i64>,
}

/// Settlement payload for transitioning a `running` relocation record to `active`, `partial`, or
/// `failed` atomically with `audit_logs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelocationCompletion {
    pub status: RelocationStatus,
    pub moved_bytes: u64,
    pub file_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_state_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_backup_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Source-volume bytes honestly freed by cross-volume relocation (`0` for redirect-only,
    /// same-volume moves, or failures).
    pub reclaimed_audit_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at_ms: Option<i64>,
}

/// Query filter for `relocation_records` (ordered `updated_at_ms DESC, created_at_ms DESC, record_id DESC`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelocationFilter {
    pub relocation_kind: Option<RelocationKind>,
    pub adapter_id: Option<String>,
    pub status: Option<RelocationStatus>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

/// Aggregate ledger summary across `relocation_records` for governance views.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelocationLedgerSummary {
    pub total_records: u64,
    pub active_records: u64,
    pub partial_records: u64,
    pub interrupted_records: u64,
    pub rolled_back_records: u64,
    pub failed_records: u64,
    /// Sum of `moved_bytes` across active/partial/interrupted records (never includes rolled-back/failed).
    pub total_moved_bytes: u64,
}

/// SQLite-backed store for `relocation_records` sharing `<data_dir>/diskpulse.db` with
/// `audit_logs`, `quarantine_items`, `junction_ledger`, `wof_compression_*`, and `im_archive_*`.
pub struct RelocationLedgerStore {
    conn: Connection,
}

impl RelocationLedgerStore {
    /// Opens (or creates) a file-backed SQLite database at `db_path` and initializes
    /// `relocation_records` + `audit_logs` schemas.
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

    /// Opens an ephemeral in-memory SQLite database initialized with `relocation_records` + `audit_logs`.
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
        init_relocation_ledger_schema(&self.conn)?;
        Ok(())
    }

    /// Persists a new `status = 'running'` relocation intent and appends an immutable start audit
    /// row via [`append_audit_log_on_conn`] in the same SQLite transaction.
    pub fn begin_record(
        &mut self,
        new_rec: &NewRelocationRecord,
    ) -> Result<(RelocationRecord, AuditLogEntry), ActionError> {
        let record_id = new_rec.record_id.trim();
        let adapter_id = new_rec.adapter_id.trim();
        let display_name = new_rec.display_name.trim();
        let source_path = new_rec.source_path.trim();
        let target_path = new_rec.target_path.trim();
        let before_state_json = new_rec.before_state_json.trim();

        if record_id.is_empty()
            || adapter_id.is_empty()
            || display_name.is_empty()
            || source_path.is_empty()
            || target_path.is_empty()
        {
            return Err(ActionError::InvalidPath {
                path: source_path.to_string(),
                reason: "relocation record_id, adapter_id, display_name, source_path, and target_path must not be empty".to_string(),
            });
        }
        validate_json_snapshot(before_state_json, "before_state_json")?;

        let now_ms = new_rec.created_at_ms.unwrap_or_else(current_epoch_ms);
        let config_backup_path = new_rec
            .config_backup_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let note = new_rec
            .note
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let record = RelocationRecord {
            record_id: record_id.to_string(),
            relocation_kind: new_rec.relocation_kind,
            adapter_id: adapter_id.to_string(),
            display_name: display_name.to_string(),
            source_path: source_path.to_string(),
            target_path: target_path.to_string(),
            moved_bytes: 0,
            file_count: 0,
            status: RelocationStatus::Running,
            reversible: new_rec.reversible,
            before_state_json: before_state_json.to_string(),
            after_state_json: None,
            config_backup_path,
            note,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            rolled_back_at_ms: None,
        };

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO relocation_records (
                record_id, relocation_kind, adapter_id, display_name,
                source_path, target_path, moved_bytes, file_count,
                status, reversible, before_state_json, after_state_json,
                config_backup_path, note, created_at_ms, updated_at_ms, rolled_back_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, ?7, ?8, ?9, NULL, ?10, ?11, ?12, ?13, NULL)",
            params![
                &record.record_id,
                record.relocation_kind.as_str(),
                &record.adapter_id,
                &record.display_name,
                &record.source_path,
                &record.target_path,
                record.status.as_str(),
                i64::from(record.reversible),
                &record.before_state_json,
                record.config_backup_path.as_deref(),
                record.note.as_deref(),
                record.created_at_ms,
                record.updated_at_ms,
            ],
        )?;

        let detail = serde_json::json!({
            "phase": "started",
            "record_id": record.record_id,
            "relocation_kind": record.relocation_kind.as_str(),
            "adapter_id": record.adapter_id,
            "display_name": record.display_name,
            "source_path": record.source_path,
            "target_path": record.target_path,
            "reversible": record.reversible,
        })
        .to_string();
        let audit = append_audit_log_on_conn(
            &tx,
            &NewAuditLog::success(
                record.relocation_kind.audit_action_type(),
                &record.source_path,
                detail,
                0,
            )
            .with_created_at(now_ms),
        )?;

        tx.commit()?;
        Ok((record, audit))
    }

    /// Updates in-flight counters/backup path on a `running` relocation record.
    pub fn update_running_progress(
        &mut self,
        record_id: &str,
        moved_bytes: u64,
        file_count: u64,
        config_backup_path: Option<&str>,
        note: Option<&str>,
        updated_at_ms: Option<i64>,
    ) -> Result<RelocationRecord, ActionError> {
        let now_ms = updated_at_ms.unwrap_or_else(current_epoch_ms);
        let tx = self.conn.transaction()?;
        let existing = get_record_on_conn(&tx, record_id)?.ok_or_else(|| {
            ActionError::RelocationRecordNotFound {
                record_id: record_id.to_string(),
            }
        })?;
        if existing.status != RelocationStatus::Running {
            return Err(ActionError::InvalidRelocationState {
                record_id: record_id.to_string(),
                current_status: existing.status.as_str().to_string(),
                expected: "running",
            });
        }

        let next_backup = config_backup_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or(existing.config_backup_path);
        let next_note = note
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or(existing.note);

        tx.execute(
            "UPDATE relocation_records
             SET moved_bytes = ?1,
                 file_count = ?2,
                 config_backup_path = ?3,
                 note = ?4,
                 updated_at_ms = ?5
             WHERE record_id = ?6",
            params![
                u64_to_sqlite_nonneg(moved_bytes),
                u64_to_sqlite_nonneg(file_count),
                next_backup.as_deref(),
                next_note.as_deref(),
                now_ms,
                record_id,
            ],
        )?;

        let updated = get_record_on_conn(&tx, record_id)?.ok_or_else(|| {
            ActionError::RelocationRecordNotFound {
                record_id: record_id.to_string(),
            }
        })?;
        tx.commit()?;
        Ok(updated)
    }

    /// Settles a `running` relocation record to `active`, `partial`, or `failed` and appends an
    /// immutable `audit_logs` record in the same SQLite transaction.
    pub fn finish_record(
        &mut self,
        record_id: &str,
        completion: &RelocationCompletion,
    ) -> Result<(RelocationRecord, AuditLogEntry), ActionError> {
        if !matches!(
            completion.status,
            RelocationStatus::Active | RelocationStatus::Partial | RelocationStatus::Failed
        ) {
            return Err(ActionError::InvalidRelocationState {
                record_id: record_id.to_string(),
                current_status: completion.status.as_str().to_string(),
                expected: "active | partial | failed",
            });
        }
        if let Some(ref after_json) = completion.after_state_json {
            validate_json_snapshot(after_json.trim(), "after_state_json")?;
        }

        let now_ms = completion.updated_at_ms.unwrap_or_else(current_epoch_ms);
        let tx = self.conn.transaction()?;
        let existing = get_record_on_conn(&tx, record_id)?.ok_or_else(|| {
            ActionError::RelocationRecordNotFound {
                record_id: record_id.to_string(),
            }
        })?;
        if existing.status != RelocationStatus::Running {
            return Err(ActionError::InvalidRelocationState {
                record_id: record_id.to_string(),
                current_status: existing.status.as_str().to_string(),
                expected: "running",
            });
        }

        let next_after = completion
            .after_state_json
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let next_backup = completion
            .config_backup_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or(existing.config_backup_path);
        let next_note = completion
            .note
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or(existing.note);

        tx.execute(
            "UPDATE relocation_records
             SET moved_bytes = ?1,
                 file_count = ?2,
                 status = ?3,
                 after_state_json = ?4,
                 config_backup_path = ?5,
                 note = ?6,
                 updated_at_ms = ?7
             WHERE record_id = ?8",
            params![
                u64_to_sqlite_nonneg(completion.moved_bytes),
                u64_to_sqlite_nonneg(completion.file_count),
                completion.status.as_str(),
                next_after.as_deref(),
                next_backup.as_deref(),
                next_note.as_deref(),
                now_ms,
                record_id,
            ],
        )?;

        let updated = get_record_on_conn(&tx, record_id)?.ok_or_else(|| {
            ActionError::RelocationRecordNotFound {
                record_id: record_id.to_string(),
            }
        })?;

        let detail = serde_json::json!({
            "phase": "finished",
            "record_id": updated.record_id,
            "relocation_kind": updated.relocation_kind.as_str(),
            "adapter_id": updated.adapter_id,
            "status": updated.status.as_str(),
            "source_path": updated.source_path,
            "target_path": updated.target_path,
            "moved_bytes": updated.moved_bytes,
            "file_count": updated.file_count,
            "config_backup_path": updated.config_backup_path,
            "note": updated.note,
        })
        .to_string();
        let audit_entry = match updated.status {
            RelocationStatus::Active | RelocationStatus::Partial => NewAuditLog::success(
                updated.relocation_kind.audit_action_type(),
                &updated.source_path,
                detail,
                completion.reclaimed_audit_bytes,
            )
            .with_created_at(now_ms),
            _ => NewAuditLog::failure(
                updated.relocation_kind.audit_action_type(),
                &updated.source_path,
                detail,
            )
            .with_created_at(now_ms)
            .with_reclaimed_bytes(completion.reclaimed_audit_bytes),
        };
        let audit = append_audit_log_on_conn(&tx, &audit_entry)?;
        tx.commit()?;
        Ok((updated, audit))
    }

    /// Marks a specific `running` relocation record as `interrupted` and writes an immutable audit
    /// row in the same SQLite transaction.
    pub fn mark_interrupted(
        &mut self,
        record_id: &str,
        reason: &str,
        updated_at_ms: Option<i64>,
    ) -> Result<(RelocationRecord, AuditLogEntry), ActionError> {
        let now_ms = updated_at_ms.unwrap_or_else(current_epoch_ms);
        let tx = self.conn.transaction()?;
        let existing = get_record_on_conn(&tx, record_id)?.ok_or_else(|| {
            ActionError::RelocationRecordNotFound {
                record_id: record_id.to_string(),
            }
        })?;
        if existing.status != RelocationStatus::Running {
            return Err(ActionError::InvalidRelocationState {
                record_id: record_id.to_string(),
                current_status: existing.status.as_str().to_string(),
                expected: "running",
            });
        }

        let trimmed_reason = reason.trim();
        let next_note = if trimmed_reason.is_empty() {
            existing.note
        } else {
            Some(trimmed_reason.to_string())
        };

        tx.execute(
            "UPDATE relocation_records
             SET status = 'interrupted', note = ?1, updated_at_ms = ?2
             WHERE record_id = ?3",
            params![next_note.as_deref(), now_ms, record_id],
        )?;
        let updated = get_record_on_conn(&tx, record_id)?.ok_or_else(|| {
            ActionError::RelocationRecordNotFound {
                record_id: record_id.to_string(),
            }
        })?;

        let detail = serde_json::json!({
            "phase": "interrupted",
            "record_id": updated.record_id,
            "relocation_kind": updated.relocation_kind.as_str(),
            "adapter_id": updated.adapter_id,
            "reason": trimmed_reason,
            "moved_bytes": updated.moved_bytes,
        })
        .to_string();
        let audit = append_audit_log_on_conn(
            &tx,
            &NewAuditLog::failure(
                updated.relocation_kind.audit_action_type(),
                &updated.source_path,
                detail,
            )
            .with_created_at(now_ms),
        )?;
        tx.commit()?;
        Ok((updated, audit))
    }

    /// Startup / query crash recovery (Spec 09 §3.2): transitions every residual `status = 'running'`
    /// relocation record whose `record_id` is NOT in `active_record_ids` to `status = 'interrupted'`
    /// and appends an immutable `audit_logs` record in the same SQLite transaction.
    pub fn mark_stale_running_as_interrupted(
        &mut self,
        active_record_ids: &HashSet<String>,
        now_ms: Option<i64>,
    ) -> Result<Vec<RelocationRecord>, ActionError> {
        let now = now_ms.unwrap_or_else(current_epoch_ms);
        let tx = self.conn.transaction()?;

        let running_ids: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT record_id FROM relocation_records
                 WHERE status = 'running'
                 ORDER BY created_at_ms ASC, record_id ASC",
            )?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            let mut ids = Vec::new();
            for row in rows {
                ids.push(row?);
            }
            ids
        };

        let mut recovered = Vec::new();
        for record_id in running_ids {
            if active_record_ids.contains(&record_id) {
                continue;
            }
            let existing = get_record_on_conn(&tx, &record_id)?.ok_or_else(|| {
                ActionError::RelocationRecordNotFound {
                    record_id: record_id.clone(),
                }
            })?;
            let next_note = match existing.note.as_deref() {
                Some(prev) if !prev.trim().is_empty() => {
                    format!("{prev}; startup crash recovery: running -> interrupted")
                }
                _ => "startup crash recovery: running -> interrupted".to_string(),
            };
            tx.execute(
                "UPDATE relocation_records
                 SET status = 'interrupted', note = ?1, updated_at_ms = ?2
                 WHERE record_id = ?3",
                params![&next_note, now, &record_id],
            )?;
            let updated = get_record_on_conn(&tx, &record_id)?.ok_or_else(|| {
                ActionError::RelocationRecordNotFound {
                    record_id: record_id.clone(),
                }
            })?;
            let detail = serde_json::json!({
                "phase": "startup_interrupted_recovery",
                "record_id": updated.record_id,
                "relocation_kind": updated.relocation_kind.as_str(),
                "adapter_id": updated.adapter_id,
                "source_path": updated.source_path,
                "target_path": updated.target_path,
                "moved_bytes": updated.moved_bytes,
            })
            .to_string();
            append_audit_log_on_conn(
                &tx,
                &NewAuditLog::failure(
                    updated.relocation_kind.audit_action_type(),
                    &updated.source_path,
                    detail,
                )
                .with_created_at(now),
            )?;
            recovered.push(updated);
        }

        tx.commit()?;
        Ok(recovered)
    }

    /// Marks an `active`, `partial`, or `interrupted` reversible relocation record as `rolled_back`
    /// and appends an immutable `relocation_rollback` audit row in the same SQLite transaction.
    pub fn mark_rolled_back(
        &mut self,
        record_id: &str,
        note: Option<&str>,
        now_ms: Option<i64>,
    ) -> Result<(RelocationRecord, AuditLogEntry), ActionError> {
        let now = now_ms.unwrap_or_else(current_epoch_ms);
        let tx = self.conn.transaction()?;
        let existing = get_record_on_conn(&tx, record_id)?.ok_or_else(|| {
            ActionError::RelocationRecordNotFound {
                record_id: record_id.to_string(),
            }
        })?;
        if !existing.reversible {
            return Err(ActionError::InvalidRelocationState {
                record_id: record_id.to_string(),
                current_status: format!("{}(irreversible)", existing.status.as_str()),
                expected: "reversible active | partial | interrupted",
            });
        }
        if !existing.status.is_rollbackable_status() {
            return Err(ActionError::InvalidRelocationState {
                record_id: record_id.to_string(),
                current_status: existing.status.as_str().to_string(),
                expected: "active | partial | interrupted",
            });
        }

        let next_note = note
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or(existing.note);

        tx.execute(
            "UPDATE relocation_records
             SET status = 'rolled_back',
                 note = ?1,
                 updated_at_ms = ?2,
                 rolled_back_at_ms = ?3
             WHERE record_id = ?4",
            params![next_note.as_deref(), now, now, record_id],
        )?;
        let updated = get_record_on_conn(&tx, record_id)?.ok_or_else(|| {
            ActionError::RelocationRecordNotFound {
                record_id: record_id.to_string(),
            }
        })?;

        let detail = serde_json::json!({
            "phase": "rolled_back",
            "record_id": updated.record_id,
            "relocation_kind": updated.relocation_kind.as_str(),
            "adapter_id": updated.adapter_id,
            "source_path": updated.source_path,
            "target_path": updated.target_path,
            "note": updated.note,
        })
        .to_string();
        let audit = append_audit_log_on_conn(
            &tx,
            &NewAuditLog::success(
                AuditActionType::RelocationRollback,
                &updated.source_path,
                detail,
                0,
            )
            .with_created_at(now),
        )?;
        tx.commit()?;
        Ok((updated, audit))
    }

    /// Fetches a single relocation record by `record_id`.
    pub fn get_record(&self, record_id: &str) -> Result<Option<RelocationRecord>, ActionError> {
        get_record_on_conn(&self.conn, record_id)
    }

    /// Lists relocation records matching `filter`, ordered newest-updated first
    /// (`updated_at_ms DESC, created_at_ms DESC, record_id DESC`).
    pub fn list_records(
        &self,
        filter: &RelocationFilter,
    ) -> Result<Vec<RelocationRecord>, ActionError> {
        let mut sql = String::from(
            "SELECT record_id, relocation_kind, adapter_id, display_name,
                    source_path, target_path, moved_bytes, file_count,
                    status, reversible, before_state_json, after_state_json,
                    config_backup_path, note, created_at_ms, updated_at_ms, rolled_back_at_ms
             FROM relocation_records",
        );
        let (where_sql, mut bind_values) = build_relocation_filter_where(filter);
        sql.push_str(&where_sql);
        sql.push_str(" ORDER BY updated_at_ms DESC, created_at_ms DESC, record_id DESC");

        append_limit_offset(&mut sql, &mut bind_values, filter.limit, filter.offset);

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(
            rusqlite::params_from_iter(bind_values.iter()),
            row_to_relocation_record,
        )?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    /// Counts relocation records matching `filter` (ignoring `limit` and `offset`).
    pub fn count_filtered(&self, filter: &RelocationFilter) -> Result<u64, ActionError> {
        let mut sql = String::from("SELECT COUNT(*) FROM relocation_records");
        let (where_sql, bind_values) = build_relocation_filter_where(filter);
        sql.push_str(&where_sql);
        let raw: i64 =
            self.conn
                .query_row(&sql, rusqlite::params_from_iter(bind_values.iter()), |r| {
                    r.get(0)
                })?;
        sqlite_nonneg_to_u64(raw, "relocation_records.count_filtered")
    }

    /// Computes aggregate ledger summary across all `relocation_records` rows.
    pub fn summary(&self) -> Result<RelocationLedgerSummary, ActionError> {
        let (total, active, partial, interrupted, rolled_back, failed, moved_bytes): (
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
                COALESCE(SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'partial' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'interrupted' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'rolled_back' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status IN ('active', 'partial', 'interrupted') THEN moved_bytes ELSE 0 END), 0)
             FROM relocation_records",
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

        Ok(RelocationLedgerSummary {
            total_records: sqlite_nonneg_to_u64(total, "total_records")?,
            active_records: sqlite_nonneg_to_u64(active, "active_records")?,
            partial_records: sqlite_nonneg_to_u64(partial, "partial_records")?,
            interrupted_records: sqlite_nonneg_to_u64(interrupted, "interrupted_records")?,
            rolled_back_records: sqlite_nonneg_to_u64(rolled_back, "rolled_back_records")?,
            failed_records: sqlite_nonneg_to_u64(failed, "failed_records")?,
            total_moved_bytes: sqlite_nonneg_to_u64(moved_bytes, "total_moved_bytes")?,
        })
    }
}

fn validate_json_snapshot(raw: &str, field: &str) -> Result<(), ActionError> {
    if raw.is_empty() {
        return Err(ActionError::CorruptedData {
            message: format!("relocation_records.{field} must be non-empty JSON"),
        });
    }
    serde_json::from_str::<serde_json::Value>(raw).map_err(|err| ActionError::CorruptedData {
        message: format!("relocation_records.{field} is not valid JSON: {err}"),
    })?;
    Ok(())
}

fn get_record_on_conn(
    conn: &Connection,
    record_id: &str,
) -> Result<Option<RelocationRecord>, ActionError> {
    let row = conn
        .query_row(
            "SELECT record_id, relocation_kind, adapter_id, display_name,
                    source_path, target_path, moved_bytes, file_count,
                    status, reversible, before_state_json, after_state_json,
                    config_backup_path, note, created_at_ms, updated_at_ms, rolled_back_at_ms
             FROM relocation_records
             WHERE record_id = ?1",
            params![record_id],
            row_to_relocation_record,
        )
        .optional()?;
    row.transpose()
}

fn build_relocation_filter_where(filter: &RelocationFilter) -> (String, Vec<Value>) {
    let mut clauses: Vec<String> = Vec::new();
    let mut bind_values: Vec<Value> = Vec::new();

    if let Some(kind) = filter.relocation_kind {
        bind_values.push(Value::Text(kind.as_str().to_string()));
        clauses.push(format!("relocation_kind = ?{}", bind_values.len()));
    }
    if let Some(ref adapter_id) = filter.adapter_id {
        let trimmed = adapter_id.trim();
        if !trimmed.is_empty() {
            bind_values.push(Value::Text(trimmed.to_string()));
            clauses.push(format!("adapter_id = ?{}", bind_values.len()));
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

pub(crate) fn append_limit_offset(
    sql: &mut String,
    bind_values: &mut Vec<Value>,
    limit: Option<usize>,
    offset: Option<usize>,
) {
    match (limit, offset) {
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
}

fn row_to_relocation_record(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<RelocationRecord, ActionError>> {
    let record_id: String = row.get(0)?;
    let kind_raw: String = row.get(1)?;
    let adapter_id: String = row.get(2)?;
    let display_name: String = row.get(3)?;
    let source_path: String = row.get(4)?;
    let target_path: String = row.get(5)?;
    let moved_bytes_raw: i64 = row.get(6)?;
    let file_count_raw: i64 = row.get(7)?;
    let status_raw: String = row.get(8)?;
    let reversible_raw: i64 = row.get(9)?;
    let before_state_json: String = row.get(10)?;
    let after_state_json: Option<String> = row.get(11)?;
    let config_backup_path: Option<String> = row.get(12)?;
    let note: Option<String> = row.get(13)?;
    let created_at_ms: i64 = row.get(14)?;
    let updated_at_ms: i64 = row.get(15)?;
    let rolled_back_at_ms: Option<i64> = row.get(16)?;

    Ok((|| {
        Ok(RelocationRecord {
            record_id,
            relocation_kind: RelocationKind::from_str(&kind_raw)?,
            adapter_id,
            display_name,
            source_path,
            target_path,
            moved_bytes: sqlite_nonneg_to_u64(moved_bytes_raw, "moved_bytes")?,
            file_count: sqlite_nonneg_to_u64(file_count_raw, "file_count")?,
            status: RelocationStatus::from_str(&status_raw)?,
            reversible: reversible_raw != 0,
            before_state_json,
            after_state_json,
            config_backup_path,
            note,
            created_at_ms,
            updated_at_ms,
            rolled_back_at_ms,
        })
    })())
}
