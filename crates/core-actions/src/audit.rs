use std::fmt;
use std::fs;
use std::path::Path;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use core_protocol::DataDirResolution;
use rusqlite::{params, types::Value, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::error::ActionError;

/// Exact V1 SQLite schema for `audit_logs` (`docs/specs/02-V1核心规格与规则契约.md §2`)
/// hardened with append-only `BEFORE UPDATE` / `BEFORE DELETE` immutability triggers.
pub const AUDIT_LOGS_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS audit_logs (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at  INTEGER NOT NULL,
  action_type TEXT NOT NULL,
  target      TEXT NOT NULL,
  detail      TEXT NOT NULL,
  reclaimed   INTEGER NOT NULL DEFAULT 0,
  success     INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at
  ON audit_logs (created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_action_type
  ON audit_logs (action_type, created_at DESC);

CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_update
BEFORE UPDATE ON audit_logs
BEGIN
  SELECT RAISE(ABORT, 'audit_logs is append-only and immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_delete
BEFORE DELETE ON audit_logs
BEGIN
  SELECT RAISE(ABORT, 'audit_logs is append-only and immutable');
END;
"#;

/// Canonical action types persisted in `audit_logs.action_type`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditActionType {
    /// Engine-level blacklist or Junction guardrail blocked an unsafe target.
    GuardBlocked,
    /// Restart Manager detected locking processes and halted preflight.
    LockCheckBlocked,
    /// File or directory moved into cross-drive or same-drive quarantine.
    QuarantineMove,
    /// Quarantined item restored back to its original path.
    QuarantineRestore,
    /// Quarantined item permanently purged after explicit user confirmation.
    QuarantinePurge,
    /// Verified safe rebuildable cache directly and permanently deleted after Dry-run confirmation.
    DirectDelete,
    /// Transactional 6-step NTFS Junction migration executed.
    JunctionMigrate,
    /// Interrupted Junction migration rolled back cleanly.
    JunctionRollback,
    /// Active Junction migrated back to its original volume/location.
    JunctionRestore,
    /// Whitelisted `CommandTemplate` executed (DISM, virtdisk.dll, powercfg, etc.).
    CommandExec,
    /// `HKCU\Environment` variable redirect applied.
    EnvRedirect,
    /// Graceful `WM_CLOSE` sent to a non-system user-mode locking process (E2.5).
    GracefulProcessClose,
    /// WOF (Windows Overlay Filter) in-place application compression batch lifecycle (E4.4d).
    WofCompress,
    /// WOF batch idempotent undo / decompression lifecycle (E4.4d).
    WofUndo,
    /// Official OneDrive cloud placeholder dehydration via Windows CFAPI (E5.2a).
    #[serde(rename = "onedrive_dehydrate", alias = "one_drive_dehydrate")]
    OneDriveDehydrate,
    /// Windows Known Folder native redirection via `IKnownFolderManager::Redirect` (E5.2b).
    KnownFolderRedirect,
    /// Config-aware AI model / toolchain / package manager relocation (E5.3a).
    ConfigRelocate,
    /// WeChat / QQ cold media cross-drive archiving batch lifecycle (E5.4a).
    ImColdArchive,
    /// WeChat / QQ cold media exact in-place restoration lifecycle (E5.4a).
    ImColdRestore,
    /// Multi-version software family old-version quarantine cleanup (E5.5a).
    VersionFamilyQuarantine,
    /// MSIX / Store package native volume move via `PackageManager` (E5.5b).
    MsixNativeMove,
    /// One-click rollback of a persisted `relocation_records` entry (E5.2b/E5.3b/E5.5b).
    RelocationRollback,
    /// Official uninstaller watch session launched (E6.1a/E6.2a).
    UninstallLaunch,
    /// Verified post-uninstall leftover reclaimed into quarantine (E6.1a/E6.2b).
    UninstallResidueReclaim,
    /// Verified non-primary duplicate files moved into quarantine (E6.1a/E6.3b).
    DuplicateQuarantine,
    /// Controlled autopilot scheduled or headless CLI run lifecycle (E6.1a/E6.5a–b).
    AutopilotRun,
    /// User-defined YAML playbook executed through standard ActionPlan (E6.1a/E6.6b).
    PlaybookExecute,
    /// Controlled AI Recipe recommendation audit event (E6.1a/E6.6b).
    AiRecipeRecommend,
    /// Forward-compatible custom action tag preserved verbatim.
    Custom(String),
}

impl AuditActionType {
    /// Canonical lowercase snake_case string persisted in `audit_logs.action_type`.
    pub fn as_str(&self) -> &str {
        match self {
            Self::GuardBlocked => "guard_blocked",
            Self::LockCheckBlocked => "lock_check_blocked",
            Self::QuarantineMove => "quarantine_move",
            Self::QuarantineRestore => "quarantine_restore",
            Self::QuarantinePurge => "quarantine_purge",
            Self::DirectDelete => "direct_delete",
            Self::JunctionMigrate => "junction_migrate",
            Self::JunctionRollback => "junction_rollback",
            Self::JunctionRestore => "junction_restore",
            Self::CommandExec => "command_exec",
            Self::EnvRedirect => "env_redirect",
            Self::GracefulProcessClose => "graceful_process_close",
            Self::WofCompress => "wof_compress",
            Self::WofUndo => "wof_undo",
            Self::OneDriveDehydrate => "onedrive_dehydrate",
            Self::KnownFolderRedirect => "known_folder_redirect",
            Self::ConfigRelocate => "config_relocate",
            Self::ImColdArchive => "im_cold_archive",
            Self::ImColdRestore => "im_cold_restore",
            Self::VersionFamilyQuarantine => "version_family_quarantine",
            Self::MsixNativeMove => "msix_native_move",
            Self::RelocationRollback => "relocation_rollback",
            Self::UninstallLaunch => "uninstall_launch",
            Self::UninstallResidueReclaim => "uninstall_residue_reclaim",
            Self::DuplicateQuarantine => "duplicate_quarantine",
            Self::AutopilotRun => "autopilot_run",
            Self::PlaybookExecute => "playbook_execute",
            Self::AiRecipeRecommend => "ai_recipe_recommend",
            Self::Custom(other) => other.as_str(),
        }
    }
}

impl fmt::Display for AuditActionType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AuditActionType {
    type Err = ActionError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ActionError::InvalidAuditEntry {
                reason: "action_type must not be empty".to_string(),
            });
        }
        Ok(match trimmed {
            "guard_blocked" => Self::GuardBlocked,
            "lock_check_blocked" => Self::LockCheckBlocked,
            "quarantine_move" => Self::QuarantineMove,
            "quarantine_restore" => Self::QuarantineRestore,
            "quarantine_purge" => Self::QuarantinePurge,
            "direct_delete" => Self::DirectDelete,
            "junction_migrate" => Self::JunctionMigrate,
            "junction_rollback" => Self::JunctionRollback,
            "junction_restore" => Self::JunctionRestore,
            "command_exec" => Self::CommandExec,
            "env_redirect" => Self::EnvRedirect,
            "graceful_process_close" => Self::GracefulProcessClose,
            "wof_compress" => Self::WofCompress,
            "wof_undo" => Self::WofUndo,
            "onedrive_dehydrate" | "one_drive_dehydrate" => Self::OneDriveDehydrate,
            "known_folder_redirect" => Self::KnownFolderRedirect,
            "config_relocate" => Self::ConfigRelocate,
            "im_cold_archive" => Self::ImColdArchive,
            "im_cold_restore" => Self::ImColdRestore,
            "version_family_quarantine" => Self::VersionFamilyQuarantine,
            "msix_native_move" => Self::MsixNativeMove,
            "relocation_rollback" => Self::RelocationRollback,
            "uninstall_launch" => Self::UninstallLaunch,
            "uninstall_residue_reclaim" => Self::UninstallResidueReclaim,
            "duplicate_quarantine" => Self::DuplicateQuarantine,
            "autopilot_run" => Self::AutopilotRun,
            "playbook_execute" => Self::PlaybookExecute,
            "ai_recipe_recommend" => Self::AiRecipeRecommend,
            other => Self::Custom(other.to_string()),
        })
    }
}

/// Input payload for appending a new immutable record into `audit_logs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewAuditLog {
    /// Optional Unix epoch timestamp in milliseconds; defaults to current system time when `None`.
    pub created_at: Option<i64>,
    pub action_type: AuditActionType,
    /// Target path, volume, or identifier acted upon.
    pub target: String,
    /// Structured or human-readable detail message (never containing secrets or file contents).
    pub detail: String,
    /// Bytes genuinely reclaimed on the source volume (0 for same-drive staging or failures).
    pub reclaimed: u64,
    pub success: bool,
}

impl NewAuditLog {
    /// Convenience builder for a successful audit record using current system time.
    pub fn success(
        action_type: AuditActionType,
        target: impl Into<String>,
        detail: impl Into<String>,
        reclaimed: u64,
    ) -> Self {
        Self {
            created_at: None,
            action_type,
            target: target.into(),
            detail: detail.into(),
            reclaimed,
            success: true,
        }
    }

    /// Convenience builder for a blocked or failed audit record (`reclaimed = 0`).
    pub fn failure(
        action_type: AuditActionType,
        target: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            created_at: None,
            action_type,
            target: target.into(),
            detail: detail.into(),
            reclaimed: 0,
            success: false,
        }
    }

    /// Sets an explicit Unix epoch millisecond timestamp (useful for deterministic tests).
    pub fn with_created_at(mut self, created_at_ms: i64) -> Self {
        self.created_at = Some(created_at_ms);
        self
    }

    /// Sets explicit reclaimed bytes (for example, partial cleanup where some bytes were
    /// genuinely reclaimed before a lock error halted full completion).
    pub fn with_reclaimed_bytes(mut self, reclaimed: u64) -> Self {
        self.reclaimed = reclaimed;
        self
    }
}

/// Persisted immutable row read back from `audit_logs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub id: i64,
    pub created_at: i64,
    pub action_type: AuditActionType,
    pub target: String,
    pub detail: String,
    pub reclaimed: u64,
    pub success: bool,
}

/// Filter options for querying `audit_logs` (ordered newest-first: `created_at DESC, id DESC`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogFilter {
    pub action_type: Option<AuditActionType>,
    pub success: Option<bool>,
    /// Case-insensitive substring filter applied against `target` via SQL `INSTR`.
    pub target_contains: Option<String>,
    /// Inclusive lower bound on `created_at` (Unix epoch ms).
    pub since_ms: Option<i64>,
    /// Inclusive upper bound on `created_at` (Unix epoch ms).
    pub until_ms: Option<i64>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

/// Aggregate statistics computed over the immutable `audit_logs` ledger.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogSummary {
    pub total_entries: u64,
    pub success_count: u64,
    pub failure_count: u64,
    /// Total bytes reclaimed across successful operations (`success = 1`).
    pub total_reclaimed_bytes: u64,
}

/// Initializes the `audit_logs` table, indexes, and append-only immutability triggers on an
/// existing `rusqlite::Connection` (enabling shared-DB transactional usage in P3.2/P3.3).
pub fn init_audit_schema(conn: &Connection) -> Result<(), ActionError> {
    conn.execute_batch(AUDIT_LOGS_SCHEMA_SQL)?;
    Ok(())
}

/// Appends a single immutable audit record using an existing SQLite connection or transaction.
pub fn append_audit_log_on_conn(
    conn: &Connection,
    entry: &NewAuditLog,
) -> Result<AuditLogEntry, ActionError> {
    let action_str = entry.action_type.as_str().trim();
    if action_str.is_empty() {
        return Err(ActionError::InvalidAuditEntry {
            reason: "action_type must not be empty".to_string(),
        });
    }
    let target = entry.target.trim();
    if target.is_empty() {
        return Err(ActionError::InvalidAuditEntry {
            reason: "target must not be empty".to_string(),
        });
    }

    let created_at = entry.created_at.unwrap_or_else(current_epoch_ms);
    if created_at < 0 {
        return Err(ActionError::InvalidAuditEntry {
            reason: format!("created_at must be non-negative, got {created_at}"),
        });
    }

    let reclaimed_i64 = u64_to_sqlite_nonneg(entry.reclaimed);
    let success_i64 = i64::from(entry.success);

    conn.execute(
        "INSERT INTO audit_logs (created_at, action_type, target, detail, reclaimed, success)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            created_at,
            action_str,
            target,
            &entry.detail,
            reclaimed_i64,
            success_i64,
        ],
    )?;

    let id = conn.last_insert_rowid();
    Ok(AuditLogEntry {
        id,
        created_at,
        action_type: AuditActionType::from_str(action_str)?,
        target: target.to_string(),
        detail: entry.detail.clone(),
        reclaimed: entry.reclaimed,
        success: entry.success,
    })
}

/// Append-only SQLite store for DiskPulse's immutable `audit_logs` table.
///
/// Enforces immutability at two layers:
/// 1. Rust API exposes **no** update or delete methods.
/// 2. SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers abort any raw SQL mutation attempt.
pub struct AuditLogStore {
    conn: Connection,
}

impl AuditLogStore {
    /// Opens (or creates) a file-backed SQLite database at `db_path` and initializes `audit_logs`.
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

    /// Opens an ephemeral in-memory SQLite database initialized with `audit_logs`.
    pub fn open_in_memory() -> Result<Self, ActionError> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.configure_and_init(true)?;
        Ok(store)
    }

    /// Exposes a shared reference to the underlying `rusqlite::Connection` for diagnostics/tests.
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
        init_audit_schema(&self.conn)?;
        Ok(())
    }

    /// Appends a single immutable audit record and returns the persisted [`AuditLogEntry`].
    pub fn append(&mut self, entry: &NewAuditLog) -> Result<AuditLogEntry, ActionError> {
        append_audit_log_on_conn(&self.conn, entry)
    }

    /// Fetches a single audit record by its monotonic `id`.
    pub fn get(&self, id: i64) -> Result<Option<AuditLogEntry>, ActionError> {
        let row = self
            .conn
            .query_row(
                "SELECT id, created_at, action_type, target, detail, reclaimed, success
                 FROM audit_logs
                 WHERE id = ?1",
                params![id],
                row_to_audit_entry,
            )
            .optional()?;
        row.transpose()
    }

    /// Queries audit records matching `filter`, ordered newest-first (`created_at DESC, id DESC`).
    pub fn list(&self, filter: &AuditLogFilter) -> Result<Vec<AuditLogEntry>, ActionError> {
        let mut sql = String::from(
            "SELECT id, created_at, action_type, target, detail, reclaimed, success
             FROM audit_logs",
        );
        let (where_sql, mut bind_values) = build_filter_where_clause(filter);
        sql.push_str(&where_sql);
        sql.push_str(" ORDER BY created_at DESC, id DESC");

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
            row_to_audit_entry,
        )?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    /// Counts audit records matching `filter` using the exact same `WHERE` predicates as [`Self::list`],
    /// ignoring `limit` and `offset` (Spec 06 §4.2).
    pub fn count_filtered(&self, filter: &AuditLogFilter) -> Result<u64, ActionError> {
        let mut sql = String::from("SELECT COUNT(*) FROM audit_logs");
        let (where_sql, bind_values) = build_filter_where_clause(filter);
        sql.push_str(&where_sql);

        let raw: i64 =
            self.conn
                .query_row(&sql, rusqlite::params_from_iter(bind_values.iter()), |r| {
                    r.get(0)
                })?;
        sqlite_nonneg_to_u64(raw, "count_filtered")
    }

    /// Returns the total number of immutable rows in `audit_logs`.
    pub fn count(&self) -> Result<u64, ActionError> {
        let raw: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM audit_logs", [], |r| r.get(0))?;
        sqlite_nonneg_to_u64(raw, "count")
    }

    /// Computes aggregate counts and total reclaimed bytes across all `audit_logs` rows.
    pub fn summary(&self) -> Result<AuditLogSummary, ActionError> {
        let (total, succ, fail, reclaimed): (i64, i64, i64, i64) = self.conn.query_row(
            "SELECT
                COUNT(*),
                COALESCE(SUM(CASE WHEN success != 0 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN success = 0 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN success != 0 THEN reclaimed ELSE 0 END), 0)
             FROM audit_logs",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;

        Ok(AuditLogSummary {
            total_entries: sqlite_nonneg_to_u64(total, "total_entries")?,
            success_count: sqlite_nonneg_to_u64(succ, "success_count")?,
            failure_count: sqlite_nonneg_to_u64(fail, "failure_count")?,
            total_reclaimed_bytes: sqlite_nonneg_to_u64(reclaimed, "total_reclaimed_bytes")?,
        })
    }
}

fn build_filter_where_clause(filter: &AuditLogFilter) -> (String, Vec<Value>) {
    let mut clauses: Vec<String> = Vec::new();
    let mut bind_values: Vec<Value> = Vec::new();

    if let Some(ref action_type) = filter.action_type {
        bind_values.push(Value::Text(action_type.as_str().to_string()));
        clauses.push(format!("action_type = ?{}", bind_values.len()));
    }
    if let Some(success) = filter.success {
        bind_values.push(Value::Integer(i64::from(success)));
        clauses.push(format!("success = ?{}", bind_values.len()));
    }
    if let Some(ref needle) = filter.target_contains {
        let trimmed = needle.trim();
        if !trimmed.is_empty() {
            bind_values.push(Value::Text(trimmed.to_lowercase()));
            clauses.push(format!("INSTR(LOWER(target), ?{}) > 0", bind_values.len()));
        }
    }
    if let Some(since_ms) = filter.since_ms {
        bind_values.push(Value::Integer(since_ms));
        clauses.push(format!("created_at >= ?{}", bind_values.len()));
    }
    if let Some(until_ms) = filter.until_ms {
        bind_values.push(Value::Integer(until_ms));
        clauses.push(format!("created_at <= ?{}", bind_values.len()));
    }

    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", clauses.join(" AND "))
    };
    (where_sql, bind_values)
}

fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[inline]
fn u64_to_sqlite_nonneg(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn sqlite_nonneg_to_u64(value: i64, column: &str) -> Result<u64, ActionError> {
    u64::try_from(value).map_err(|_| ActionError::CorruptedData {
        message: format!("column '{column}' contains negative integer {value}"),
    })
}

fn row_to_audit_entry(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<AuditLogEntry, ActionError>> {
    let id: i64 = row.get(0)?;
    let created_at: i64 = row.get(1)?;
    let action_raw: String = row.get(2)?;
    let target: String = row.get(3)?;
    let detail: String = row.get(4)?;
    let reclaimed_raw: i64 = row.get(5)?;
    let success_raw: i64 = row.get(6)?;

    Ok((|| {
        Ok(AuditLogEntry {
            id,
            created_at,
            action_type: AuditActionType::from_str(&action_raw)?,
            target,
            detail,
            reclaimed: sqlite_nonneg_to_u64(reclaimed_raw, "reclaimed")?,
            success: success_raw != 0,
        })
    })())
}
