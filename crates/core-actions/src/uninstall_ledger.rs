//! V1.8 SQLite ledger for official uninstall watch & residue review sessions
//! (`uninstall_sessions`, `E6.1a`, Spec 10 §3.2).
//!
//! Durability & audit invariants:
//! - Owned exclusively by the normal-privilege UI process inside `<data_dir>/diskpulse.db`
//!   (`DiskPulseSvc.exe` and `diskpulse-helper.exe` never write UI SQLite directly).
//! - Session creation (`create_session`) and residue reclamation settlement (`mark_reclaimed`)
//!   commit their immutable `audit_logs` records in the SAME SQLite transaction via
//!   [`append_audit_log_on_conn`].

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

static UNINSTALL_SESSION_ID_SEQ: AtomicU64 = AtomicU64::new(1);

/// Exact V1.8 SQLite schema for `uninstall_sessions`
/// (`docs/specs/10-V1.8自治守护与卸载残留规格.md §3.2`).
pub const UNINSTALL_SESSIONS_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS uninstall_sessions (
    session_id          TEXT PRIMARY KEY,
    software_id         TEXT NOT NULL,
    display_name        TEXT NOT NULL,
    publisher           TEXT,
    install_kind        TEXT NOT NULL,
    registry_key        TEXT,
    package_family_name TEXT,
    launch_method       TEXT NOT NULL,
    status              TEXT NOT NULL,
    before_paths_json   TEXT NOT NULL,
    before_total_bytes  INTEGER NOT NULL DEFAULT 0,
    residue_json        TEXT,
    reclaimed_bytes     INTEGER NOT NULL DEFAULT 0,
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_uninstall_sessions_status_updated
    ON uninstall_sessions (status, updated_at_ms DESC);
"#;

/// Generates a unique `uninstall_sessions.session_id`.
pub fn generate_uninstall_session_id() -> String {
    let seq = UNINSTALL_SESSION_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("uninst-{}-{}-{seq}", current_epoch_ms(), std::process::id())
}

/// Initializes `uninstall_sessions` and its index on an existing SQLite connection.
pub fn init_uninstall_ledger_schema(conn: &Connection) -> Result<(), ActionError> {
    conn.execute_batch(UNINSTALL_SESSIONS_SCHEMA_SQL)?;
    Ok(())
}

/// Software installation type tracked in `uninstall_sessions.install_kind` (Spec 10 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UninstallInstallKind {
    Win32,
    Appx,
}

impl UninstallInstallKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Win32 => "win32",
            Self::Appx => "appx",
        }
    }
}

impl fmt::Display for UninstallInstallKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for UninstallInstallKind {
    type Err = ActionError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "win32" => Ok(Self::Win32),
            "appx" => Ok(Self::Appx),
            other => Err(ActionError::CorruptedData {
                message: format!("unknown uninstall_sessions install_kind '{other}'"),
            }),
        }
    }
}

/// Official uninstall launch pathway persisted in `uninstall_sessions.launch_method` (Spec 10 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UninstallLaunchMethod {
    MsSettings,
    ValidatedUninstaller,
}

impl UninstallLaunchMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MsSettings => "ms_settings",
            Self::ValidatedUninstaller => "validated_uninstaller",
        }
    }
}

impl fmt::Display for UninstallLaunchMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for UninstallLaunchMethod {
    type Err = ActionError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "ms_settings" => Ok(Self::MsSettings),
            "validated_uninstaller" => Ok(Self::ValidatedUninstaller),
            other => Err(ActionError::CorruptedData {
                message: format!("unknown uninstall_sessions launch_method '{other}'"),
            }),
        }
    }
}

/// Lifecycle state persisted in `uninstall_sessions.status` (Spec 10 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UninstallSessionStatus {
    WaitingUninstall,
    StillInstalled,
    ResidueReady,
    Reclaimed,
    NoResidue,
    Dismissed,
}

impl UninstallSessionStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WaitingUninstall => "waiting_uninstall",
            Self::StillInstalled => "still_installed",
            Self::ResidueReady => "residue_ready",
            Self::Reclaimed => "reclaimed",
            Self::NoResidue => "no_residue",
            Self::Dismissed => "dismissed",
        }
    }

    /// Returns `true` while the session is awaiting user uninstall confirmation or residue action.
    #[inline]
    pub const fn is_active(self) -> bool {
        matches!(
            self,
            Self::WaitingUninstall | Self::StillInstalled | Self::ResidueReady
        )
    }
}

impl fmt::Display for UninstallSessionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for UninstallSessionStatus {
    type Err = ActionError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "waiting_uninstall" => Ok(Self::WaitingUninstall),
            "still_installed" => Ok(Self::StillInstalled),
            "residue_ready" => Ok(Self::ResidueReady),
            "reclaimed" => Ok(Self::Reclaimed),
            "no_residue" => Ok(Self::NoResidue),
            "dismissed" => Ok(Self::Dismissed),
            other => Err(ActionError::CorruptedData {
                message: format!("unknown uninstall_sessions status '{other}'"),
            }),
        }
    }
}

/// Persisted row in `uninstall_sessions` (Spec 10 §3.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallSessionRecord {
    pub session_id: String,
    pub software_id: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    pub install_kind: UninstallInstallKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_family_name: Option<String>,
    pub launch_method: UninstallLaunchMethod,
    pub status: UninstallSessionStatus,
    pub before_paths_json: String,
    pub before_total_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub residue_json: Option<String>,
    pub reclaimed_bytes: u64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// Input payload for creating a new `waiting_uninstall` watch session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewUninstallSession {
    pub session_id: String,
    pub software_id: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    pub install_kind: UninstallInstallKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_family_name: Option<String>,
    pub launch_method: UninstallLaunchMethod,
    pub before_paths_json: String,
    pub before_total_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_ms: Option<i64>,
}

/// Query filter for `uninstall_sessions` (ordered `updated_at_ms DESC, created_at_ms DESC, session_id DESC`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallSessionFilter {
    pub status: Option<UninstallSessionStatus>,
    pub active_only: bool,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

/// SQLite-backed store for `uninstall_sessions` sharing `<data_dir>/diskpulse.db` with `audit_logs`.
pub struct UninstallSessionStore {
    conn: Connection,
}

impl UninstallSessionStore {
    /// Opens (or creates) a file-backed SQLite database at `db_path` and initializes
    /// `uninstall_sessions` + `audit_logs` schemas.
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

    /// Opens an ephemeral in-memory SQLite database initialized with `uninstall_sessions` + `audit_logs`.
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
        init_uninstall_ledger_schema(&self.conn)?;
        Ok(())
    }

    /// Persists a new `waiting_uninstall` session and appends an immutable `uninstall_launch`
    /// audit row in the same SQLite transaction via [`append_audit_log_on_conn`].
    pub fn create_session(
        &mut self,
        new_sess: &NewUninstallSession,
    ) -> Result<(UninstallSessionRecord, AuditLogEntry), ActionError> {
        let session_id = new_sess.session_id.trim();
        let software_id = new_sess.software_id.trim();
        let display_name = new_sess.display_name.trim();
        let before_paths_json = new_sess.before_paths_json.trim();

        if session_id.is_empty() || software_id.is_empty() || display_name.is_empty() {
            return Err(ActionError::InvalidPath {
                path: software_id.to_string(),
                reason: "uninstall session_id, software_id, and display_name must not be empty"
                    .to_string(),
            });
        }
        validate_json_array(before_paths_json, "before_paths_json")?;

        let now_ms = new_sess.created_at_ms.unwrap_or_else(current_epoch_ms);
        let publisher = clean_opt(new_sess.publisher.as_deref());
        let registry_key = clean_opt(new_sess.registry_key.as_deref());
        let package_family_name = clean_opt(new_sess.package_family_name.as_deref());

        let record = UninstallSessionRecord {
            session_id: session_id.to_string(),
            software_id: software_id.to_string(),
            display_name: display_name.to_string(),
            publisher,
            install_kind: new_sess.install_kind,
            registry_key,
            package_family_name,
            launch_method: new_sess.launch_method,
            status: UninstallSessionStatus::WaitingUninstall,
            before_paths_json: before_paths_json.to_string(),
            before_total_bytes: new_sess.before_total_bytes,
            residue_json: None,
            reclaimed_bytes: 0,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO uninstall_sessions (
                session_id, software_id, display_name, publisher, install_kind,
                registry_key, package_family_name, launch_method, status,
                before_paths_json, before_total_bytes, residue_json,
                reclaimed_bytes, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL, 0, ?12, ?13)",
            params![
                &record.session_id,
                &record.software_id,
                &record.display_name,
                record.publisher.as_deref(),
                record.install_kind.as_str(),
                record.registry_key.as_deref(),
                record.package_family_name.as_deref(),
                record.launch_method.as_str(),
                record.status.as_str(),
                &record.before_paths_json,
                u64_to_sqlite_nonneg(record.before_total_bytes),
                record.created_at_ms,
                record.updated_at_ms,
            ],
        )?;

        let detail = serde_json::json!({
            "phase": "launched",
            "session_id": record.session_id,
            "software_id": record.software_id,
            "display_name": record.display_name,
            "install_kind": record.install_kind.as_str(),
            "launch_method": record.launch_method.as_str(),
            "before_total_bytes": record.before_total_bytes,
        })
        .to_string();
        let audit = append_audit_log_on_conn(
            &tx,
            &NewAuditLog::success(
                AuditActionType::UninstallLaunch,
                &record.software_id,
                detail,
                0,
            )
            .with_created_at(now_ms),
        )?;

        tx.commit()?;
        Ok((record, audit))
    }

    /// Updates a session after post-uninstall verification & residue scan
    /// (`still_installed`, `residue_ready`, or `no_residue`).
    pub fn update_scan_result(
        &mut self,
        session_id: &str,
        next_status: UninstallSessionStatus,
        residue_json: Option<&str>,
        updated_at_ms: Option<i64>,
    ) -> Result<UninstallSessionRecord, ActionError> {
        if !matches!(
            next_status,
            UninstallSessionStatus::StillInstalled
                | UninstallSessionStatus::ResidueReady
                | UninstallSessionStatus::NoResidue
        ) {
            return Err(ActionError::InvalidUninstallSessionState {
                session_id: session_id.to_string(),
                current_status: next_status.as_str().to_string(),
                expected: "still_installed | residue_ready | no_residue",
            });
        }
        let cleaned_residue = clean_opt(residue_json);
        if let Some(ref raw) = cleaned_residue {
            validate_json_value(raw, "residue_json")?;
        }

        let now_ms = updated_at_ms.unwrap_or_else(current_epoch_ms);
        let tx = self.conn.transaction()?;
        let existing = get_session_on_conn(&tx, session_id)?.ok_or_else(|| {
            ActionError::UninstallSessionNotFound {
                session_id: session_id.to_string(),
            }
        })?;
        if !existing.status.is_active() {
            return Err(ActionError::InvalidUninstallSessionState {
                session_id: session_id.to_string(),
                current_status: existing.status.as_str().to_string(),
                expected: "waiting_uninstall | still_installed | residue_ready",
            });
        }

        tx.execute(
            "UPDATE uninstall_sessions
             SET status = ?1,
                 residue_json = ?2,
                 updated_at_ms = ?3
             WHERE session_id = ?4",
            params![
                next_status.as_str(),
                cleaned_residue.as_deref(),
                now_ms,
                session_id,
            ],
        )?;
        let updated = get_session_on_conn(&tx, session_id)?.ok_or_else(|| {
            ActionError::UninstallSessionNotFound {
                session_id: session_id.to_string(),
            }
        })?;
        tx.commit()?;
        Ok(updated)
    }

    /// Marks a `residue_ready` session as `reclaimed` and records the immutable
    /// `uninstall_residue_reclaim` audit row in the same SQLite transaction.
    pub fn mark_reclaimed(
        &mut self,
        session_id: &str,
        reclaimed_bytes: u64,
        audit_reclaimed_bytes: u64,
        detail_note: Option<&str>,
        updated_at_ms: Option<i64>,
    ) -> Result<(UninstallSessionRecord, AuditLogEntry), ActionError> {
        let now_ms = updated_at_ms.unwrap_or_else(current_epoch_ms);
        let tx = self.conn.transaction()?;
        let existing = get_session_on_conn(&tx, session_id)?.ok_or_else(|| {
            ActionError::UninstallSessionNotFound {
                session_id: session_id.to_string(),
            }
        })?;
        if existing.status != UninstallSessionStatus::ResidueReady {
            return Err(ActionError::InvalidUninstallSessionState {
                session_id: session_id.to_string(),
                current_status: existing.status.as_str().to_string(),
                expected: "residue_ready",
            });
        }

        tx.execute(
            "UPDATE uninstall_sessions
             SET status = ?1,
                 reclaimed_bytes = ?2,
                 updated_at_ms = ?3
             WHERE session_id = ?4",
            params![
                UninstallSessionStatus::Reclaimed.as_str(),
                u64_to_sqlite_nonneg(reclaimed_bytes),
                now_ms,
                session_id,
            ],
        )?;

        let updated = get_session_on_conn(&tx, session_id)?.ok_or_else(|| {
            ActionError::UninstallSessionNotFound {
                session_id: session_id.to_string(),
            }
        })?;

        let detail = serde_json::json!({
            "phase": "reclaimed",
            "session_id": updated.session_id,
            "software_id": updated.software_id,
            "display_name": updated.display_name,
            "reclaimed_bytes": updated.reclaimed_bytes,
            "audit_reclaimed_bytes": audit_reclaimed_bytes,
            "note": clean_opt(detail_note),
        })
        .to_string();
        let audit = append_audit_log_on_conn(
            &tx,
            &NewAuditLog::success(
                AuditActionType::UninstallResidueReclaim,
                &updated.software_id,
                detail,
                audit_reclaimed_bytes,
            )
            .with_created_at(now_ms),
        )?;

        tx.commit()?;
        Ok((updated, audit))
    }

    /// Transitions an existing session to `dismissed`.
    pub fn dismiss_session(
        &mut self,
        session_id: &str,
        updated_at_ms: Option<i64>,
    ) -> Result<UninstallSessionRecord, ActionError> {
        let now_ms = updated_at_ms.unwrap_or_else(current_epoch_ms);
        let tx = self.conn.transaction()?;
        let _existing = get_session_on_conn(&tx, session_id)?.ok_or_else(|| {
            ActionError::UninstallSessionNotFound {
                session_id: session_id.to_string(),
            }
        })?;
        tx.execute(
            "UPDATE uninstall_sessions
             SET status = ?1,
                 updated_at_ms = ?2
             WHERE session_id = ?3",
            params![
                UninstallSessionStatus::Dismissed.as_str(),
                now_ms,
                session_id,
            ],
        )?;
        let updated = get_session_on_conn(&tx, session_id)?.ok_or_else(|| {
            ActionError::UninstallSessionNotFound {
                session_id: session_id.to_string(),
            }
        })?;
        tx.commit()?;
        Ok(updated)
    }

    /// Fetches a single `uninstall_sessions` row by `session_id`.
    pub fn get_session(
        &self,
        session_id: &str,
    ) -> Result<Option<UninstallSessionRecord>, ActionError> {
        get_session_on_conn(&self.conn, session_id)
    }

    /// Lists `uninstall_sessions` rows ordered newest-first.
    pub fn list_sessions(
        &self,
        filter: &UninstallSessionFilter,
    ) -> Result<Vec<UninstallSessionRecord>, ActionError> {
        let mut sql = String::from(
            "SELECT session_id, software_id, display_name, publisher, install_kind,
                    registry_key, package_family_name, launch_method, status,
                    before_paths_json, before_total_bytes, residue_json,
                    reclaimed_bytes, created_at_ms, updated_at_ms
             FROM uninstall_sessions WHERE 1=1",
        );
        let mut values: Vec<Value> = Vec::new();
        if let Some(status) = filter.status {
            sql.push_str(" AND status = ?");
            values.push(Value::Text(status.as_str().to_string()));
        } else if filter.active_only {
            sql.push_str(
                " AND status IN ('waiting_uninstall', 'still_installed', 'residue_ready')",
            );
        }
        sql.push_str(" ORDER BY updated_at_ms DESC, created_at_ms DESC, session_id DESC");

        if let Some(limit) = filter.limit {
            sql.push_str(" LIMIT ?");
            values.push(Value::Integer(limit.min(i64::MAX as usize) as i64));
            if let Some(offset) = filter.offset {
                sql.push_str(" OFFSET ?");
                values.push(Value::Integer(offset.min(i64::MAX as usize) as i64));
            }
        } else if let Some(offset) = filter.offset {
            sql.push_str(" LIMIT -1 OFFSET ?");
            values.push(Value::Integer(offset.min(i64::MAX as usize) as i64));
        }

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(values.iter()), row_to_session)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Counts `uninstall_sessions` rows matching `filter` (ignoring `limit`/`offset`).
    pub fn count_sessions(&self, filter: &UninstallSessionFilter) -> Result<u64, ActionError> {
        let mut sql = String::from("SELECT COUNT(*) FROM uninstall_sessions WHERE 1=1");
        let mut values: Vec<Value> = Vec::new();
        if let Some(status) = filter.status {
            sql.push_str(" AND status = ?");
            values.push(Value::Text(status.as_str().to_string()));
        } else if filter.active_only {
            sql.push_str(
                " AND status IN ('waiting_uninstall', 'still_installed', 'residue_ready')",
            );
        }
        let count: i64 =
            self.conn
                .query_row(&sql, rusqlite::params_from_iter(values.iter()), |row| {
                    row.get(0)
                })?;
        sqlite_nonneg_to_u64(count, "COUNT(*)")
    }
}

fn get_session_on_conn(
    conn: &Connection,
    session_id: &str,
) -> Result<Option<UninstallSessionRecord>, ActionError> {
    let mut stmt = conn.prepare(
        "SELECT session_id, software_id, display_name, publisher, install_kind,
                registry_key, package_family_name, launch_method, status,
                before_paths_json, before_total_bytes, residue_json,
                reclaimed_bytes, created_at_ms, updated_at_ms
         FROM uninstall_sessions
         WHERE session_id = ?1",
    )?;
    let row = stmt
        .query_row(params![session_id], row_to_session)
        .optional()?;
    match row {
        Some(parsed) => Ok(Some(parsed?)),
        None => Ok(None),
    }
}

fn row_to_session(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<UninstallSessionRecord, ActionError>> {
    let session_id: String = row.get(0)?;
    let software_id: String = row.get(1)?;
    let display_name: String = row.get(2)?;
    let publisher: Option<String> = row.get(3)?;
    let install_kind_raw: String = row.get(4)?;
    let registry_key: Option<String> = row.get(5)?;
    let package_family_name: Option<String> = row.get(6)?;
    let launch_method_raw: String = row.get(7)?;
    let status_raw: String = row.get(8)?;
    let before_paths_json: String = row.get(9)?;
    let before_total_bytes: i64 = row.get(10)?;
    let residue_json: Option<String> = row.get(11)?;
    let reclaimed_bytes: i64 = row.get(12)?;
    let created_at_ms: i64 = row.get(13)?;
    let updated_at_ms: i64 = row.get(14)?;

    Ok((|| -> Result<UninstallSessionRecord, ActionError> {
        Ok(UninstallSessionRecord {
            session_id,
            software_id,
            display_name,
            publisher,
            install_kind: UninstallInstallKind::from_str(&install_kind_raw)?,
            registry_key,
            package_family_name,
            launch_method: UninstallLaunchMethod::from_str(&launch_method_raw)?,
            status: UninstallSessionStatus::from_str(&status_raw)?,
            before_paths_json,
            before_total_bytes: sqlite_nonneg_to_u64(before_total_bytes, "before_total_bytes")?,
            residue_json,
            reclaimed_bytes: sqlite_nonneg_to_u64(reclaimed_bytes, "reclaimed_bytes")?,
            created_at_ms,
            updated_at_ms,
        })
    })())
}

fn clean_opt(val: Option<&str>) -> Option<String> {
    val.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn validate_json_array(raw: &str, field: &'static str) -> Result<(), ActionError> {
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|err| ActionError::CorruptedData {
            message: format!("invalid JSON in {field}: {err}"),
        })?;
    if !val.is_array() {
        return Err(ActionError::CorruptedData {
            message: format!("{field} must be a JSON array"),
        });
    }
    Ok(())
}

fn validate_json_value(raw: &str, field: &'static str) -> Result<(), ActionError> {
    let _: serde_json::Value =
        serde_json::from_str(raw).map_err(|err| ActionError::CorruptedData {
            message: format!("invalid JSON in {field}: {err}"),
        })?;
    Ok(())
}
