//! V1.8 SQLite ledger for controlled autopilot schedules & execution runs
//! (`autopilot_schedules` and `autopilot_runs`, `E6.1a`, Spec 10 §3.2).
//!
//! Durability, concurrency & audit invariants:
//! - Shared exclusively between normal-privilege `diskpulse.exe` and `diskpulse-cli.exe` inside
//!   `<data_dir>/diskpulse.db` (`DiskPulseSvc.exe` and `diskpulse-helper.exe` never write it).
//! - Configures SQLite `busy_timeout(5s)` + WAL mode; callers executing scheduled runs or startup
//!   crash recovery acquire [`crate::AutopilotFileLock`] (`<data_dir>/autopilot.lock`) first.
//! - Every `autopilot_runs` lifecycle transition (`begin_run`, `finish_run`, `mark_run_interrupted`,
//!   `mark_stale_running_as_interrupted`) commits its immutable `audit_logs` record
//!   (`AuditActionType::AutopilotRun`) in the SAME SQLite transaction via
//!   [`append_audit_log_on_conn`].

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
use crate::uninstall_ledger::init_uninstall_ledger_schema;
use crate::usn_cooldown_ledger::init_usn_cooldown_schema;

static AUTOPILOT_SCHEDULE_ID_SEQ: AtomicU64 = AtomicU64::new(1);
static AUTOPILOT_RUN_ID_SEQ: AtomicU64 = AtomicU64::new(1);

/// Exact V1.8 SQLite schema for `autopilot_schedules` and `autopilot_runs`
/// (`docs/specs/10-V1.8自治守护与卸载残留规格.md §3.2`).
pub const AUTOPILOT_LEDGER_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS autopilot_schedules (
    schedule_id        TEXT PRIMARY KEY,
    name               TEXT NOT NULL,
    volume             TEXT NOT NULL,
    schedule_kind      TEXT NOT NULL,
    playbook_id        TEXT,
    mode               TEXT NOT NULL,
    enabled            INTEGER NOT NULL DEFAULT 0,
    interval_hours     INTEGER NOT NULL DEFAULT 24,
    max_reclaim_bytes  INTEGER NOT NULL,
    max_items          INTEGER NOT NULL DEFAULT 50,
    config_json        TEXT NOT NULL,
    policy_fingerprint TEXT NOT NULL,
    os_task_registered INTEGER NOT NULL DEFAULT 0,
    last_run_at_ms     INTEGER,
    next_run_at_ms     INTEGER,
    created_at_ms      INTEGER NOT NULL,
    updated_at_ms      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS autopilot_runs (
    run_id                   TEXT PRIMARY KEY,
    schedule_id              TEXT,
    trigger_source           TEXT NOT NULL,
    mode                     TEXT NOT NULL,
    status                   TEXT NOT NULL,
    candidates_found         INTEGER NOT NULL DEFAULT 0,
    items_processed          INTEGER NOT NULL DEFAULT 0,
    reclaimed_bytes          INTEGER NOT NULL DEFAULT 0,
    cross_volume_moved_bytes INTEGER NOT NULL DEFAULT 0,
    same_volume_staged_bytes INTEGER NOT NULL DEFAULT 0,
    pending_async_bytes      INTEGER NOT NULL DEFAULT 0,
    summary                  TEXT NOT NULL,
    report_json              TEXT,
    started_at_ms            INTEGER NOT NULL,
    finished_at_ms           INTEGER
);

CREATE INDEX IF NOT EXISTS idx_autopilot_runs_started
    ON autopilot_runs (started_at_ms DESC);
"#;

/// Generates a unique `autopilot_schedules.schedule_id`.
pub fn generate_autopilot_schedule_id() -> String {
    let seq = AUTOPILOT_SCHEDULE_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("sched-{}-{}-{seq}", current_epoch_ms(), std::process::id())
}

/// Generates a unique `autopilot_runs.run_id`.
pub fn generate_autopilot_run_id() -> String {
    let seq = AUTOPILOT_RUN_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("aprun-{}-{}-{seq}", current_epoch_ms(), std::process::id())
}

/// Initializes `autopilot_schedules` and `autopilot_runs` on an existing SQLite connection.
pub fn init_autopilot_ledger_schema(conn: &Connection) -> Result<(), ActionError> {
    conn.execute_batch(AUTOPILOT_LEDGER_SCHEMA_SQL)?;
    Ok(())
}

/// Convenience helper initializing `audit_logs` plus all 4 V1.8 SQLite tables
/// (`uninstall_sessions`, `usn_advisory_cooldowns`, `autopilot_schedules`, `autopilot_runs`)
/// on an existing SQLite connection.
pub fn init_v18_ledger_schemas(conn: &Connection) -> Result<(), ActionError> {
    init_audit_schema(conn)?;
    init_uninstall_ledger_schema(conn)?;
    init_usn_cooldown_schema(conn)?;
    init_autopilot_ledger_schema(conn)?;
    Ok(())
}

/// Whitelisted schedule strategy kind in `autopilot_schedules.schedule_kind` (Spec 10 §3.2 & §7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutopilotScheduleKind {
    SafeCache,
    DormantHighConf,
    #[serde(rename = "onedrive_dehydrate", alias = "one_drive_dehydrate")]
    OneDriveDehydrate,
    PlaybookPreflight,
}

impl AutopilotScheduleKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SafeCache => "safe_cache",
            Self::DormantHighConf => "dormant_high_conf",
            Self::OneDriveDehydrate => "onedrive_dehydrate",
            Self::PlaybookPreflight => "playbook_preflight",
        }
    }

    /// Returns `true` when this schedule kind is strictly read-only (`preflight_only` only).
    #[inline]
    pub const fn is_preflight_only_enforced(self) -> bool {
        matches!(self, Self::PlaybookPreflight)
    }
}

impl fmt::Display for AutopilotScheduleKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AutopilotScheduleKind {
    type Err = ActionError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "safe_cache" => Ok(Self::SafeCache),
            "dormant_high_conf" => Ok(Self::DormantHighConf),
            "onedrive_dehydrate" | "one_drive_dehydrate" => Ok(Self::OneDriveDehydrate),
            "playbook_preflight" => Ok(Self::PlaybookPreflight),
            other => Err(ActionError::CorruptedData {
                message: format!("unknown autopilot_schedules schedule_kind '{other}'"),
            }),
        }
    }
}

/// Execution mode persisted in `autopilot_schedules.mode` (Spec 10 §3.2 & §7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutopilotScheduleMode {
    PreflightOnly,
    AutoExecute,
}

impl AutopilotScheduleMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreflightOnly => "preflight_only",
            Self::AutoExecute => "auto_execute",
        }
    }
}

impl fmt::Display for AutopilotScheduleMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AutopilotScheduleMode {
    type Err = ActionError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "preflight_only" => Ok(Self::PreflightOnly),
            "auto_execute" => Ok(Self::AutoExecute),
            other => Err(ActionError::CorruptedData {
                message: format!("unknown autopilot_schedules mode '{other}'"),
            }),
        }
    }
}

/// Trigger origin persisted in `autopilot_runs.trigger_source` (Spec 10 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutopilotRunTriggerSource {
    DesktopScheduler,
    CliHeadless,
    ManualTest,
}

impl AutopilotRunTriggerSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DesktopScheduler => "desktop_scheduler",
            Self::CliHeadless => "cli_headless",
            Self::ManualTest => "manual_test",
        }
    }
}

impl fmt::Display for AutopilotRunTriggerSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AutopilotRunTriggerSource {
    type Err = ActionError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "desktop_scheduler" => Ok(Self::DesktopScheduler),
            "cli_headless" => Ok(Self::CliHeadless),
            "manual_test" => Ok(Self::ManualTest),
            other => Err(ActionError::CorruptedData {
                message: format!("unknown autopilot_runs trigger_source '{other}'"),
            }),
        }
    }
}

/// Effective mode persisted in `autopilot_runs.mode` (Spec 10 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutopilotRunMode {
    DryRun,
    AutoExecute,
}

impl AutopilotRunMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DryRun => "dry_run",
            Self::AutoExecute => "auto_execute",
        }
    }
}

impl fmt::Display for AutopilotRunMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AutopilotRunMode {
    type Err = ActionError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "dry_run" => Ok(Self::DryRun),
            "auto_execute" => Ok(Self::AutoExecute),
            other => Err(ActionError::CorruptedData {
                message: format!("unknown autopilot_runs mode '{other}'"),
            }),
        }
    }
}

/// Lifecycle status persisted in `autopilot_runs.status` (Spec 10 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutopilotRunStatus {
    Running,
    Succeeded,
    Partial,
    Blocked,
    Failed,
    SkippedCooldown,
    Interrupted,
}

impl AutopilotRunStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Partial => "partial",
            Self::Blocked => "blocked",
            Self::Failed => "failed",
            Self::SkippedCooldown => "skipped_cooldown",
            Self::Interrupted => "interrupted",
        }
    }

    /// Returns `true` for terminal settlement statuses passed to [`AutopilotLedgerStore::finish_run`].
    #[inline]
    pub const fn is_finish_status(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Partial | Self::Blocked | Self::Failed | Self::SkippedCooldown
        )
    }
}

impl fmt::Display for AutopilotRunStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AutopilotRunStatus {
    type Err = ActionError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "running" => Ok(Self::Running),
            "succeeded" => Ok(Self::Succeeded),
            "partial" => Ok(Self::Partial),
            "blocked" => Ok(Self::Blocked),
            "failed" => Ok(Self::Failed),
            "skipped_cooldown" => Ok(Self::SkippedCooldown),
            "interrupted" => Ok(Self::Interrupted),
            other => Err(ActionError::CorruptedData {
                message: format!("unknown autopilot_runs status '{other}'"),
            }),
        }
    }
}

/// Persisted row in `autopilot_schedules` (Spec 10 §3.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutopilotScheduleRecord {
    pub schedule_id: String,
    pub name: String,
    pub volume: String,
    pub schedule_kind: AutopilotScheduleKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub playbook_id: Option<String>,
    pub mode: AutopilotScheduleMode,
    pub enabled: bool,
    pub interval_hours: u32,
    pub max_reclaim_bytes: u64,
    pub max_items: u32,
    pub config_json: String,
    pub policy_fingerprint: String,
    pub os_task_registered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_run_at_ms: Option<i64>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// Input payload for creating or updating an `autopilot_schedules` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertAutopilotSchedule {
    pub schedule_id: String,
    pub name: String,
    pub volume: String,
    pub schedule_kind: AutopilotScheduleKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub playbook_id: Option<String>,
    pub mode: AutopilotScheduleMode,
    pub enabled: bool,
    pub interval_hours: u32,
    pub max_reclaim_bytes: u64,
    pub max_items: u32,
    pub config_json: String,
    pub policy_fingerprint: String,
    pub os_task_registered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_run_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now_ms: Option<i64>,
}

/// Persisted row in `autopilot_runs` (Spec 10 §3.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutopilotRunRecord {
    pub run_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_id: Option<String>,
    pub trigger_source: AutopilotRunTriggerSource,
    pub mode: AutopilotRunMode,
    pub status: AutopilotRunStatus,
    pub candidates_found: u64,
    pub items_processed: u64,
    pub reclaimed_bytes: u64,
    pub cross_volume_moved_bytes: u64,
    pub same_volume_staged_bytes: u64,
    pub pending_async_bytes: u64,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_json: Option<String>,
    pub started_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_ms: Option<i64>,
}

/// Input payload for starting a new `status = 'running'` autopilot run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewAutopilotRun {
    pub run_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_id: Option<String>,
    pub trigger_source: AutopilotRunTriggerSource,
    pub mode: AutopilotRunMode,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_ms: Option<i64>,
}

/// Settlement payload transitioning an `autopilot_runs` row from `running` to a terminal state
/// atomically with `audit_logs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutopilotRunCompletion {
    pub status: AutopilotRunStatus,
    pub candidates_found: u64,
    pub items_processed: u64,
    pub reclaimed_bytes: u64,
    pub cross_volume_moved_bytes: u64,
    pub same_volume_staged_bytes: u64,
    pub pending_async_bytes: u64,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_ms: Option<i64>,
}

/// Query filter for `autopilot_runs` (ordered `started_at_ms DESC, run_id DESC`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutopilotRunFilter {
    pub schedule_id: Option<String>,
    pub trigger_source: Option<AutopilotRunTriggerSource>,
    pub mode: Option<AutopilotRunMode>,
    pub status: Option<AutopilotRunStatus>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

/// Aggregate ledger summary over `autopilot_schedules` and `autopilot_runs`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutopilotLedgerSummary {
    pub total_schedules: u64,
    pub enabled_schedules: u64,
    pub total_runs: u64,
    pub succeeded_runs: u64,
    pub partial_runs: u64,
    pub blocked_runs: u64,
    pub failed_runs: u64,
    pub interrupted_runs: u64,
    pub total_reclaimed_bytes: u64,
}

/// SQLite-backed store for `autopilot_schedules` and `autopilot_runs` sharing
/// `<data_dir>/diskpulse.db` with `audit_logs`.
pub struct AutopilotLedgerStore {
    conn: Connection,
}

impl AutopilotLedgerStore {
    /// Opens (or creates) a file-backed SQLite database at `db_path` and initializes
    /// `autopilot_schedules`, `autopilot_runs`, and `audit_logs` schemas.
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

    /// Opens an ephemeral in-memory SQLite database initialized with `autopilot_*` + `audit_logs`.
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
        init_autopilot_ledger_schema(&self.conn)?;
        Ok(())
    }

    /// Inserts or updates a controlled autopilot schedule after enforcing structural invariants.
    pub fn upsert_schedule(
        &mut self,
        input: &UpsertAutopilotSchedule,
    ) -> Result<AutopilotScheduleRecord, ActionError> {
        let schedule_id = input.schedule_id.trim();
        let name = input.name.trim();
        let volume = input.volume.trim();
        let config_json = input.config_json.trim();
        let policy_fingerprint = input.policy_fingerprint.trim();
        let playbook_id = clean_opt(input.playbook_id.as_deref());

        if schedule_id.is_empty() || name.is_empty() || volume.is_empty() {
            return Err(ActionError::InvalidAutopilotSchedule {
                reason: "schedule_id, name, and volume must not be empty".to_string(),
            });
        }
        if policy_fingerprint.is_empty() {
            return Err(ActionError::InvalidAutopilotSchedule {
                reason: "policy_fingerprint must not be empty".to_string(),
            });
        }
        if input.interval_hours == 0 || input.max_items == 0 || input.max_reclaim_bytes == 0 {
            return Err(ActionError::InvalidAutopilotSchedule {
                reason: "interval_hours, max_items, and max_reclaim_bytes must be positive"
                    .to_string(),
            });
        }
        if input.schedule_kind.is_preflight_only_enforced()
            && input.mode == AutopilotScheduleMode::AutoExecute
        {
            return Err(ActionError::InvalidAutopilotSchedule {
                reason: "playbook_preflight schedules are strictly read-only and cannot use auto_execute"
                    .to_string(),
            });
        }
        if input.schedule_kind == AutopilotScheduleKind::PlaybookPreflight && playbook_id.is_none()
        {
            return Err(ActionError::InvalidAutopilotSchedule {
                reason: "playbook_preflight schedule requires a non-empty playbook_id".to_string(),
            });
        }
        validate_json_value(config_json, "config_json")?;

        let now_ms = input.now_ms.unwrap_or_else(current_epoch_ms);
        let tx = self.conn.transaction()?;
        let existing_created = tx
            .query_row(
                "SELECT created_at_ms FROM autopilot_schedules WHERE schedule_id = ?1",
                params![schedule_id],
                |row| row.get::<_, i64>(0),
            )
            .optional()?;
        let created_at_ms = existing_created.unwrap_or(now_ms);

        let record = AutopilotScheduleRecord {
            schedule_id: schedule_id.to_string(),
            name: name.to_string(),
            volume: volume.to_string(),
            schedule_kind: input.schedule_kind,
            playbook_id,
            mode: input.mode,
            enabled: input.enabled,
            interval_hours: input.interval_hours,
            max_reclaim_bytes: input.max_reclaim_bytes,
            max_items: input.max_items,
            config_json: config_json.to_string(),
            policy_fingerprint: policy_fingerprint.to_string(),
            os_task_registered: input.os_task_registered,
            last_run_at_ms: input.last_run_at_ms,
            next_run_at_ms: input.next_run_at_ms,
            created_at_ms,
            updated_at_ms: now_ms,
        };

        tx.execute(
            "INSERT INTO autopilot_schedules (
                schedule_id, name, volume, schedule_kind, playbook_id, mode,
                enabled, interval_hours, max_reclaim_bytes, max_items,
                config_json, policy_fingerprint, os_task_registered,
                last_run_at_ms, next_run_at_ms, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
             ON CONFLICT(schedule_id) DO UPDATE SET
                name = excluded.name,
                volume = excluded.volume,
                schedule_kind = excluded.schedule_kind,
                playbook_id = excluded.playbook_id,
                mode = excluded.mode,
                enabled = excluded.enabled,
                interval_hours = excluded.interval_hours,
                max_reclaim_bytes = excluded.max_reclaim_bytes,
                max_items = excluded.max_items,
                config_json = excluded.config_json,
                policy_fingerprint = excluded.policy_fingerprint,
                os_task_registered = excluded.os_task_registered,
                last_run_at_ms = excluded.last_run_at_ms,
                next_run_at_ms = excluded.next_run_at_ms,
                updated_at_ms = excluded.updated_at_ms",
            params![
                &record.schedule_id,
                &record.name,
                &record.volume,
                record.schedule_kind.as_str(),
                record.playbook_id.as_deref(),
                record.mode.as_str(),
                i64::from(record.enabled),
                i64::from(record.interval_hours),
                u64_to_sqlite_nonneg(record.max_reclaim_bytes),
                i64::from(record.max_items),
                &record.config_json,
                &record.policy_fingerprint,
                i64::from(record.os_task_registered),
                record.last_run_at_ms,
                record.next_run_at_ms,
                record.created_at_ms,
                record.updated_at_ms,
            ],
        )?;
        tx.commit()?;
        Ok(record)
    }

    /// Fetches a single schedule by `schedule_id`.
    pub fn get_schedule(
        &self,
        schedule_id: &str,
    ) -> Result<Option<AutopilotScheduleRecord>, ActionError> {
        let mut stmt = self.conn.prepare(
            "SELECT schedule_id, name, volume, schedule_kind, playbook_id, mode,
                    enabled, interval_hours, max_reclaim_bytes, max_items,
                    config_json, policy_fingerprint, os_task_registered,
                    last_run_at_ms, next_run_at_ms, created_at_ms, updated_at_ms
             FROM autopilot_schedules
             WHERE schedule_id = ?1",
        )?;
        let row = stmt
            .query_row(params![schedule_id], row_to_schedule)
            .optional()?;
        match row {
            Some(parsed) => Ok(Some(parsed?)),
            None => Ok(None),
        }
    }

    /// Lists schedules ordered newest-updated first.
    pub fn list_schedules(
        &self,
        volume: Option<&str>,
        enabled_only: bool,
    ) -> Result<Vec<AutopilotScheduleRecord>, ActionError> {
        let mut sql = String::from(
            "SELECT schedule_id, name, volume, schedule_kind, playbook_id, mode,
                    enabled, interval_hours, max_reclaim_bytes, max_items,
                    config_json, policy_fingerprint, os_task_registered,
                    last_run_at_ms, next_run_at_ms, created_at_ms, updated_at_ms
             FROM autopilot_schedules WHERE 1=1",
        );
        let mut values: Vec<Value> = Vec::new();
        if let Some(vol) = volume.map(str::trim).filter(|s| !s.is_empty()) {
            sql.push_str(" AND UPPER(volume) = UPPER(?)");
            values.push(Value::Text(vol.to_string()));
        }
        if enabled_only {
            sql.push_str(" AND enabled = 1");
        }
        sql.push_str(" ORDER BY updated_at_ms DESC, created_at_ms DESC, schedule_id ASC");

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(values.iter()), row_to_schedule)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Deletes a schedule row by `schedule_id` (historical `autopilot_runs` rows remain intact).
    pub fn delete_schedule(&mut self, schedule_id: &str) -> Result<bool, ActionError> {
        let changed = self.conn.execute(
            "DELETE FROM autopilot_schedules WHERE schedule_id = ?1",
            params![schedule_id],
        )?;
        Ok(changed > 0)
    }

    /// Updates `last_run_at_ms` / `next_run_at_ms` on an existing schedule.
    pub fn update_schedule_run_times(
        &mut self,
        schedule_id: &str,
        last_run_at_ms: i64,
        next_run_at_ms: Option<i64>,
        updated_at_ms: Option<i64>,
    ) -> Result<AutopilotScheduleRecord, ActionError> {
        let now_ms = updated_at_ms.unwrap_or_else(current_epoch_ms);
        let changed = self.conn.execute(
            "UPDATE autopilot_schedules
             SET last_run_at_ms = ?1,
                 next_run_at_ms = ?2,
                 updated_at_ms = ?3
             WHERE schedule_id = ?4",
            params![last_run_at_ms, next_run_at_ms, now_ms, schedule_id],
        )?;
        if changed == 0 {
            return Err(ActionError::AutopilotScheduleNotFound {
                schedule_id: schedule_id.to_string(),
            });
        }
        self.get_schedule(schedule_id)?
            .ok_or_else(|| ActionError::AutopilotScheduleNotFound {
                schedule_id: schedule_id.to_string(),
            })
    }

    /// Updates `os_task_registered` on an existing schedule.
    pub fn set_os_task_registered(
        &mut self,
        schedule_id: &str,
        registered: bool,
        updated_at_ms: Option<i64>,
    ) -> Result<AutopilotScheduleRecord, ActionError> {
        let now_ms = updated_at_ms.unwrap_or_else(current_epoch_ms);
        let changed = self.conn.execute(
            "UPDATE autopilot_schedules
             SET os_task_registered = ?1,
                 updated_at_ms = ?2
             WHERE schedule_id = ?3",
            params![i64::from(registered), now_ms, schedule_id],
        )?;
        if changed == 0 {
            return Err(ActionError::AutopilotScheduleNotFound {
                schedule_id: schedule_id.to_string(),
            });
        }
        self.get_schedule(schedule_id)?
            .ok_or_else(|| ActionError::AutopilotScheduleNotFound {
                schedule_id: schedule_id.to_string(),
            })
    }

    /// Persists a new `status = 'running'` autopilot run and appends an immutable `autopilot_run`
    /// start audit entry via [`append_audit_log_on_conn`] in the same SQLite transaction.
    pub fn begin_run(
        &mut self,
        new_run: &NewAutopilotRun,
    ) -> Result<(AutopilotRunRecord, AuditLogEntry), ActionError> {
        let run_id = new_run.run_id.trim();
        let summary = new_run.summary.trim();
        if run_id.is_empty() || summary.is_empty() {
            return Err(ActionError::InvalidAutopilotSchedule {
                reason: "autopilot run_id and summary must not be empty".to_string(),
            });
        }

        let schedule_id = clean_opt(new_run.schedule_id.as_deref());
        let now_ms = new_run.started_at_ms.unwrap_or_else(current_epoch_ms);

        let record = AutopilotRunRecord {
            run_id: run_id.to_string(),
            schedule_id,
            trigger_source: new_run.trigger_source,
            mode: new_run.mode,
            status: AutopilotRunStatus::Running,
            candidates_found: 0,
            items_processed: 0,
            reclaimed_bytes: 0,
            cross_volume_moved_bytes: 0,
            same_volume_staged_bytes: 0,
            pending_async_bytes: 0,
            summary: summary.to_string(),
            report_json: None,
            started_at_ms: now_ms,
            finished_at_ms: None,
        };

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO autopilot_runs (
                run_id, schedule_id, trigger_source, mode, status,
                candidates_found, items_processed, reclaimed_bytes,
                cross_volume_moved_bytes, same_volume_staged_bytes,
                pending_async_bytes, summary, report_json,
                started_at_ms, finished_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, 0, 0, 0, 0, 0, 0, ?6, NULL, ?7, NULL)",
            params![
                &record.run_id,
                record.schedule_id.as_deref(),
                record.trigger_source.as_str(),
                record.mode.as_str(),
                record.status.as_str(),
                &record.summary,
                record.started_at_ms,
            ],
        )?;

        let target = record.schedule_id.as_deref().unwrap_or(&record.run_id);
        let detail = serde_json::json!({
            "phase": "started",
            "run_id": record.run_id,
            "schedule_id": record.schedule_id,
            "trigger_source": record.trigger_source.as_str(),
            "mode": record.mode.as_str(),
            "summary": record.summary,
        })
        .to_string();
        let audit = append_audit_log_on_conn(
            &tx,
            &NewAuditLog::success(AuditActionType::AutopilotRun, target, detail, 0)
                .with_created_at(now_ms),
        )?;

        tx.commit()?;
        Ok((record, audit))
    }

    /// Settles a `running` autopilot run to a terminal status (`succeeded`, `partial`, `blocked`,
    /// `failed`, or `skipped_cooldown`) and appends an immutable `autopilot_run` audit row in the
    /// same SQLite transaction.
    pub fn finish_run(
        &mut self,
        run_id: &str,
        completion: &AutopilotRunCompletion,
    ) -> Result<(AutopilotRunRecord, AuditLogEntry), ActionError> {
        if !completion.status.is_finish_status() {
            return Err(ActionError::InvalidAutopilotRunState {
                run_id: run_id.to_string(),
                current_status: completion.status.as_str().to_string(),
                expected: "succeeded | partial | blocked | failed | skipped_cooldown",
            });
        }
        let cleaned_report = clean_opt(completion.report_json.as_deref());
        if let Some(ref raw) = cleaned_report {
            validate_json_value(raw, "report_json")?;
        }
        let summary = completion.summary.trim();
        if summary.is_empty() {
            return Err(ActionError::InvalidAutopilotSchedule {
                reason: "autopilot run completion summary must not be empty".to_string(),
            });
        }

        let now_ms = completion.finished_at_ms.unwrap_or_else(current_epoch_ms);
        let tx = self.conn.transaction()?;
        let existing =
            get_run_on_conn(&tx, run_id)?.ok_or_else(|| ActionError::AutopilotRunNotFound {
                run_id: run_id.to_string(),
            })?;
        if existing.status != AutopilotRunStatus::Running {
            return Err(ActionError::InvalidAutopilotRunState {
                run_id: run_id.to_string(),
                current_status: existing.status.as_str().to_string(),
                expected: "running",
            });
        }

        tx.execute(
            "UPDATE autopilot_runs
             SET status = ?1,
                 candidates_found = ?2,
                 items_processed = ?3,
                 reclaimed_bytes = ?4,
                 cross_volume_moved_bytes = ?5,
                 same_volume_staged_bytes = ?6,
                 pending_async_bytes = ?7,
                 summary = ?8,
                 report_json = ?9,
                 finished_at_ms = ?10
             WHERE run_id = ?11",
            params![
                completion.status.as_str(),
                u64_to_sqlite_nonneg(completion.candidates_found),
                u64_to_sqlite_nonneg(completion.items_processed),
                u64_to_sqlite_nonneg(completion.reclaimed_bytes),
                u64_to_sqlite_nonneg(completion.cross_volume_moved_bytes),
                u64_to_sqlite_nonneg(completion.same_volume_staged_bytes),
                u64_to_sqlite_nonneg(completion.pending_async_bytes),
                summary,
                cleaned_report.as_deref(),
                now_ms,
                run_id,
            ],
        )?;

        let updated =
            get_run_on_conn(&tx, run_id)?.ok_or_else(|| ActionError::AutopilotRunNotFound {
                run_id: run_id.to_string(),
            })?;

        let target = updated.schedule_id.as_deref().unwrap_or(&updated.run_id);
        let detail = serde_json::json!({
            "phase": "finished",
            "run_id": updated.run_id,
            "schedule_id": updated.schedule_id,
            "trigger_source": updated.trigger_source.as_str(),
            "mode": updated.mode.as_str(),
            "status": updated.status.as_str(),
            "candidates_found": updated.candidates_found,
            "items_processed": updated.items_processed,
            "reclaimed_bytes": updated.reclaimed_bytes,
            "cross_volume_moved_bytes": updated.cross_volume_moved_bytes,
            "same_volume_staged_bytes": updated.same_volume_staged_bytes,
            "pending_async_bytes": updated.pending_async_bytes,
            "summary": updated.summary,
        })
        .to_string();

        let audit_reclaimed = match updated.mode {
            AutopilotRunMode::DryRun => 0,
            AutopilotRunMode::AutoExecute => updated.reclaimed_bytes,
        };
        let audit_entry = match updated.status {
            AutopilotRunStatus::Succeeded
            | AutopilotRunStatus::Partial
            | AutopilotRunStatus::SkippedCooldown => NewAuditLog::success(
                AuditActionType::AutopilotRun,
                target,
                detail,
                audit_reclaimed,
            )
            .with_created_at(now_ms),
            _ => NewAuditLog::failure(AuditActionType::AutopilotRun, target, detail)
                .with_created_at(now_ms)
                .with_reclaimed_bytes(audit_reclaimed),
        };
        let audit = append_audit_log_on_conn(&tx, &audit_entry)?;

        tx.commit()?;
        Ok((updated, audit))
    }

    /// Transitions a single `running` autopilot run to `interrupted` and appends an immutable
    /// `autopilot_run` failure audit row in the same SQLite transaction.
    pub fn mark_run_interrupted(
        &mut self,
        run_id: &str,
        note: Option<&str>,
        finished_at_ms: Option<i64>,
    ) -> Result<(AutopilotRunRecord, AuditLogEntry), ActionError> {
        let now_ms = finished_at_ms.unwrap_or_else(current_epoch_ms);
        let tx = self.conn.transaction()?;
        let existing =
            get_run_on_conn(&tx, run_id)?.ok_or_else(|| ActionError::AutopilotRunNotFound {
                run_id: run_id.to_string(),
            })?;
        if existing.status != AutopilotRunStatus::Running {
            return Err(ActionError::InvalidAutopilotRunState {
                run_id: run_id.to_string(),
                current_status: existing.status.as_str().to_string(),
                expected: "running",
            });
        }

        let summary = clean_opt(note).unwrap_or_else(|| {
            format!(
                "{}（进程异常中断，已自动标记为 interrupted）",
                existing.summary
            )
        });
        tx.execute(
            "UPDATE autopilot_runs
             SET status = ?1,
                 summary = ?2,
                 finished_at_ms = ?3
             WHERE run_id = ?4",
            params![
                AutopilotRunStatus::Interrupted.as_str(),
                &summary,
                now_ms,
                run_id
            ],
        )?;
        let updated =
            get_run_on_conn(&tx, run_id)?.ok_or_else(|| ActionError::AutopilotRunNotFound {
                run_id: run_id.to_string(),
            })?;

        let target = updated.schedule_id.as_deref().unwrap_or(&updated.run_id);
        let detail = serde_json::json!({
            "phase": "interrupted",
            "run_id": updated.run_id,
            "schedule_id": updated.schedule_id,
            "trigger_source": updated.trigger_source.as_str(),
            "mode": updated.mode.as_str(),
            "summary": updated.summary,
        })
        .to_string();
        let audit = append_audit_log_on_conn(
            &tx,
            &NewAuditLog::failure(AuditActionType::AutopilotRun, target, detail)
                .with_created_at(now_ms),
        )?;

        tx.commit()?;
        Ok((updated, audit))
    }

    /// Startup crash recovery (`Spec 10 §3.2`): marks any residual `autopilot_runs.status = 'running'`
    /// rows whose `run_id` is NOT in `active_run_ids` as `'interrupted'` and writes matching
    /// `autopilot_run` audit rows in the same SQLite transaction.
    ///
    /// Callers MUST hold [`crate::AutopilotFileLock`] before invoking this method so a live
    /// concurrent `diskpulse-cli.exe` or desktop scheduler run is never misclassified as stale.
    pub fn mark_stale_running_as_interrupted(
        &mut self,
        active_run_ids: &HashSet<String>,
        finished_at_ms: Option<i64>,
    ) -> Result<Vec<AutopilotRunRecord>, ActionError> {
        let now_ms = finished_at_ms.unwrap_or_else(current_epoch_ms);
        let tx = self.conn.transaction()?;

        let stale_ids: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT run_id FROM autopilot_runs
                 WHERE status = 'running'
                 ORDER BY started_at_ms ASC, run_id ASC",
            )?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            let mut ids = Vec::new();
            for row in rows {
                let id = row?;
                if !active_run_ids.contains(&id) {
                    ids.push(id);
                }
            }
            ids
        };

        let mut recovered = Vec::with_capacity(stale_ids.len());
        for run_id in stale_ids {
            let Some(existing) = get_run_on_conn(&tx, &run_id)? else {
                continue;
            };
            let summary = format!(
                "{}（启动检测到上次运行未结算，已自动标记为 interrupted）",
                existing.summary
            );
            tx.execute(
                "UPDATE autopilot_runs
                 SET status = ?1,
                     summary = ?2,
                     finished_at_ms = ?3
                 WHERE run_id = ?4",
                params![
                    AutopilotRunStatus::Interrupted.as_str(),
                    &summary,
                    now_ms,
                    &run_id
                ],
            )?;

            if let Some(updated) = get_run_on_conn(&tx, &run_id)? {
                let target = updated.schedule_id.as_deref().unwrap_or(&updated.run_id);
                let detail = serde_json::json!({
                    "phase": "startup_crash_recovery",
                    "run_id": updated.run_id,
                    "schedule_id": updated.schedule_id,
                    "trigger_source": updated.trigger_source.as_str(),
                    "mode": updated.mode.as_str(),
                    "previous_status": "running",
                    "new_status": "interrupted",
                })
                .to_string();
                append_audit_log_on_conn(
                    &tx,
                    &NewAuditLog::failure(AuditActionType::AutopilotRun, target, detail)
                        .with_created_at(now_ms),
                )?;
                recovered.push(updated);
            }
        }

        tx.commit()?;
        Ok(recovered)
    }

    /// Fetches a single `autopilot_runs` row by `run_id`.
    pub fn get_run(&self, run_id: &str) -> Result<Option<AutopilotRunRecord>, ActionError> {
        get_run_on_conn(&self.conn, run_id)
    }

    /// Lists `autopilot_runs` ordered newest-first (`started_at_ms DESC, run_id DESC`).
    pub fn list_runs(
        &self,
        filter: &AutopilotRunFilter,
    ) -> Result<Vec<AutopilotRunRecord>, ActionError> {
        let mut sql = String::from(
            "SELECT run_id, schedule_id, trigger_source, mode, status,
                    candidates_found, items_processed, reclaimed_bytes,
                    cross_volume_moved_bytes, same_volume_staged_bytes,
                    pending_async_bytes, summary, report_json,
                    started_at_ms, finished_at_ms
             FROM autopilot_runs WHERE 1=1",
        );
        let mut values: Vec<Value> = Vec::new();
        append_run_filter_clauses(&mut sql, &mut values, filter);
        sql.push_str(" ORDER BY started_at_ms DESC, run_id DESC");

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
        let rows = stmt.query_map(rusqlite::params_from_iter(values.iter()), row_to_run)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Counts `autopilot_runs` matching `filter` (ignoring `limit`/`offset`).
    pub fn count_runs(&self, filter: &AutopilotRunFilter) -> Result<u64, ActionError> {
        let mut sql = String::from("SELECT COUNT(*) FROM autopilot_runs WHERE 1=1");
        let mut values: Vec<Value> = Vec::new();
        append_run_filter_clauses(&mut sql, &mut values, filter);
        let count: i64 =
            self.conn
                .query_row(&sql, rusqlite::params_from_iter(values.iter()), |row| {
                    row.get(0)
                })?;
        sqlite_nonneg_to_u64(count, "COUNT(*)")
    }

    /// Computes aggregate summary metrics across `autopilot_schedules` and `autopilot_runs`.
    pub fn summary(&self) -> Result<AutopilotLedgerSummary, ActionError> {
        let (total_schedules, enabled_schedules): (i64, i64) = self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(CASE WHEN enabled = 1 THEN 1 ELSE 0 END), 0)
             FROM autopilot_schedules",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;

        let (
            total_runs,
            succeeded_runs,
            partial_runs,
            blocked_runs,
            failed_runs,
            interrupted_runs,
            total_reclaimed_bytes,
        ): (i64, i64, i64, i64, i64, i64, i64) = self.conn.query_row(
            "SELECT
                COUNT(*),
                COALESCE(SUM(CASE WHEN status = 'succeeded' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'partial' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'blocked' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'interrupted' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN mode = 'auto_execute' AND status IN ('succeeded', 'partial')
                                  THEN reclaimed_bytes ELSE 0 END), 0)
             FROM autopilot_runs",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            },
        )?;

        Ok(AutopilotLedgerSummary {
            total_schedules: sqlite_nonneg_to_u64(total_schedules, "total_schedules")?,
            enabled_schedules: sqlite_nonneg_to_u64(enabled_schedules, "enabled_schedules")?,
            total_runs: sqlite_nonneg_to_u64(total_runs, "total_runs")?,
            succeeded_runs: sqlite_nonneg_to_u64(succeeded_runs, "succeeded_runs")?,
            partial_runs: sqlite_nonneg_to_u64(partial_runs, "partial_runs")?,
            blocked_runs: sqlite_nonneg_to_u64(blocked_runs, "blocked_runs")?,
            failed_runs: sqlite_nonneg_to_u64(failed_runs, "failed_runs")?,
            interrupted_runs: sqlite_nonneg_to_u64(interrupted_runs, "interrupted_runs")?,
            total_reclaimed_bytes: sqlite_nonneg_to_u64(
                total_reclaimed_bytes,
                "total_reclaimed_bytes",
            )?,
        })
    }
}

fn append_run_filter_clauses(
    sql: &mut String,
    values: &mut Vec<Value>,
    filter: &AutopilotRunFilter,
) {
    if let Some(ref schedule_id) = filter.schedule_id {
        let trimmed = schedule_id.trim();
        if !trimmed.is_empty() {
            sql.push_str(" AND schedule_id = ?");
            values.push(Value::Text(trimmed.to_string()));
        }
    }
    if let Some(trigger_source) = filter.trigger_source {
        sql.push_str(" AND trigger_source = ?");
        values.push(Value::Text(trigger_source.as_str().to_string()));
    }
    if let Some(mode) = filter.mode {
        sql.push_str(" AND mode = ?");
        values.push(Value::Text(mode.as_str().to_string()));
    }
    if let Some(status) = filter.status {
        sql.push_str(" AND status = ?");
        values.push(Value::Text(status.as_str().to_string()));
    }
}

fn get_run_on_conn(
    conn: &Connection,
    run_id: &str,
) -> Result<Option<AutopilotRunRecord>, ActionError> {
    let mut stmt = conn.prepare(
        "SELECT run_id, schedule_id, trigger_source, mode, status,
                candidates_found, items_processed, reclaimed_bytes,
                cross_volume_moved_bytes, same_volume_staged_bytes,
                pending_async_bytes, summary, report_json,
                started_at_ms, finished_at_ms
         FROM autopilot_runs
         WHERE run_id = ?1",
    )?;
    let row = stmt.query_row(params![run_id], row_to_run).optional()?;
    match row {
        Some(parsed) => Ok(Some(parsed?)),
        None => Ok(None),
    }
}

fn row_to_schedule(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<AutopilotScheduleRecord, ActionError>> {
    let schedule_id: String = row.get(0)?;
    let name: String = row.get(1)?;
    let volume: String = row.get(2)?;
    let schedule_kind_raw: String = row.get(3)?;
    let playbook_id: Option<String> = row.get(4)?;
    let mode_raw: String = row.get(5)?;
    let enabled: i64 = row.get(6)?;
    let interval_hours: i64 = row.get(7)?;
    let max_reclaim_bytes: i64 = row.get(8)?;
    let max_items: i64 = row.get(9)?;
    let config_json: String = row.get(10)?;
    let policy_fingerprint: String = row.get(11)?;
    let os_task_registered: i64 = row.get(12)?;
    let last_run_at_ms: Option<i64> = row.get(13)?;
    let next_run_at_ms: Option<i64> = row.get(14)?;
    let created_at_ms: i64 = row.get(15)?;
    let updated_at_ms: i64 = row.get(16)?;

    Ok((|| -> Result<AutopilotScheduleRecord, ActionError> {
        Ok(AutopilotScheduleRecord {
            schedule_id,
            name,
            volume,
            schedule_kind: AutopilotScheduleKind::from_str(&schedule_kind_raw)?,
            playbook_id,
            mode: AutopilotScheduleMode::from_str(&mode_raw)?,
            enabled: enabled != 0,
            interval_hours: u32::try_from(interval_hours).map_err(|_| {
                ActionError::CorruptedData {
                    message: format!("invalid interval_hours {interval_hours}"),
                }
            })?,
            max_reclaim_bytes: sqlite_nonneg_to_u64(max_reclaim_bytes, "max_reclaim_bytes")?,
            max_items: u32::try_from(max_items).map_err(|_| ActionError::CorruptedData {
                message: format!("invalid max_items {max_items}"),
            })?,
            config_json,
            policy_fingerprint,
            os_task_registered: os_task_registered != 0,
            last_run_at_ms,
            next_run_at_ms,
            created_at_ms,
            updated_at_ms,
        })
    })())
}

fn row_to_run(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<AutopilotRunRecord, ActionError>> {
    let run_id: String = row.get(0)?;
    let schedule_id: Option<String> = row.get(1)?;
    let trigger_source_raw: String = row.get(2)?;
    let mode_raw: String = row.get(3)?;
    let status_raw: String = row.get(4)?;
    let candidates_found: i64 = row.get(5)?;
    let items_processed: i64 = row.get(6)?;
    let reclaimed_bytes: i64 = row.get(7)?;
    let cross_volume_moved_bytes: i64 = row.get(8)?;
    let same_volume_staged_bytes: i64 = row.get(9)?;
    let pending_async_bytes: i64 = row.get(10)?;
    let summary: String = row.get(11)?;
    let report_json: Option<String> = row.get(12)?;
    let started_at_ms: i64 = row.get(13)?;
    let finished_at_ms: Option<i64> = row.get(14)?;

    Ok((|| -> Result<AutopilotRunRecord, ActionError> {
        Ok(AutopilotRunRecord {
            run_id,
            schedule_id,
            trigger_source: AutopilotRunTriggerSource::from_str(&trigger_source_raw)?,
            mode: AutopilotRunMode::from_str(&mode_raw)?,
            status: AutopilotRunStatus::from_str(&status_raw)?,
            candidates_found: sqlite_nonneg_to_u64(candidates_found, "candidates_found")?,
            items_processed: sqlite_nonneg_to_u64(items_processed, "items_processed")?,
            reclaimed_bytes: sqlite_nonneg_to_u64(reclaimed_bytes, "reclaimed_bytes")?,
            cross_volume_moved_bytes: sqlite_nonneg_to_u64(
                cross_volume_moved_bytes,
                "cross_volume_moved_bytes",
            )?,
            same_volume_staged_bytes: sqlite_nonneg_to_u64(
                same_volume_staged_bytes,
                "same_volume_staged_bytes",
            )?,
            pending_async_bytes: sqlite_nonneg_to_u64(pending_async_bytes, "pending_async_bytes")?,
            summary,
            report_json,
            started_at_ms,
            finished_at_ms,
        })
    })())
}

fn clean_opt(val: Option<&str>) -> Option<String> {
    val.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn validate_json_value(raw: &str, field: &'static str) -> Result<(), ActionError> {
    let _: serde_json::Value =
        serde_json::from_str(raw).map_err(|err| ActionError::CorruptedData {
            message: format!("invalid JSON in {field}: {err}"),
        })?;
    Ok(())
}
