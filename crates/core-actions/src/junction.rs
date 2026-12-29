use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use core_protocol::{CancelToken, DataDirResolution};
use rusqlite::{params, types::Value, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::audit::{append_audit_log_on_conn, init_audit_schema, AuditActionType, NewAuditLog};
use crate::error::ActionError;
use crate::guardrails::{
    canonicalize_action_path, ensure_path_and_ancestors_no_reparse, is_metadata_reparse_point,
    is_reparse_entry_allowed, PathGuard, PrivilegedJunctionSourceDomain, ReparseOperation,
};
use crate::quarantine::{
    current_epoch_ms, extract_drive_upper_from_path, extract_drive_upper_str,
    normalize_display_path, normalize_drive_upper, path_requires_elevation_for_mutation,
    paths_on_same_drive, physical_file_size, remove_path_cleanly, sqlite_nonneg_to_u64,
    u64_to_sqlite_nonneg, VolumeProbe,
};
use crate::restart_manager::{LockCheckOptions, LockInspector, LockingProcess};
use crate::ActionProgress;

/// Default free-space safety headroom percentage (`10%`, strictly requiring `available > source * 1.1`).
pub const DEFAULT_JUNCTION_FREE_SPACE_MARGIN_PERCENT: u64 = 10;
/// Staging directory suffix used during Step 2 (`copying`) and Step 3 (`verified`).
pub const JUNCTION_STAGING_SUFFIX: &str = ".diskpulse_staging";
/// Atomic source backup suffix used during Step 4 (`swapped`) until Step 5 verifies Junction reads.
pub const JUNCTION_BACKUP_SUFFIX: &str = ".diskpulse_bak";
/// Transactional deletion suffix for `.diskpulse_bak` in Step 5b so recursive removal never leaves
/// a half-deleted `.diskpulse_bak` eligible for rollback.
pub const JUNCTION_BACKUP_DELETING_SUFFIX: &str = ".diskpulse_bak_deleting";
/// Cross-volume restore staging suffix used during one-click Junction restore (`restore`).
pub const JUNCTION_RESTORE_STAGING_SUFFIX: &str = ".diskpulse_restore_staging";
/// NTFS Mount Point / Junction reparse tag (`IO_REPARSE_TAG_MOUNT_POINT`).
pub const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;

const STREAM_COPY_BUFFER_BYTES: usize = 64 * 1024;
const SHA256_TREE_DOMAIN_HEADER: &[u8] = b"diskpulse:sha256-tree:v1\n";

static JUNCTION_ID_SEQ: AtomicU64 = AtomicU64::new(0);

/// Exact V1 SQLite schema for `junction_ledger` (`docs/specs/02-V1核心规格与规则契约.md §2`).
pub const JUNCTION_LEDGER_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS junction_ledger (
  id          TEXT PRIMARY KEY,
  source_path TEXT NOT NULL UNIQUE,
  target_path TEXT NOT NULL,
  size_bytes  INTEGER NOT NULL,
  state       TEXT NOT NULL,
  sha256_root TEXT,
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_junction_ledger_state_updated
  ON junction_ledger (state, updated_at DESC);
"#;

/// Persisted state of a transactional 6-step Junction migration in `junction_ledger.state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JunctionState {
    /// Step 1: guardrails, non-reparse check, free space `> 1.1x`, and Restart Manager passed.
    Preflight,
    /// Step 2: streaming copy from `<source>` to `<target>.diskpulse_staging` in progress.
    Copying,
    /// Step 3: file count, byte count, and SHA-256 verification tree matched completely.
    Verified,
    /// Step 4: `<target>` placed, `<source>` moved to `<source>.diskpulse_bak`, Junction created.
    Swapped,
    /// Step 5: read-through verification succeeded, `.diskpulse_bak` removed, Junction active.
    Active,
    /// Step 6: rollback in progress after an error or interrupted swap.
    RollingBack,
    /// Completed rollback or one-click restore: original `<source>` is back as a real directory.
    Restored,
}

impl JunctionState {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Preflight => "preflight",
            Self::Copying => "copying",
            Self::Verified => "verified",
            Self::Swapped => "swapped",
            Self::Active => "active",
            Self::RollingBack => "rolling_back",
            Self::Restored => "restored",
        }
    }

    /// Returns `true` for any transient state that indicates an interrupted transaction on startup.
    #[inline]
    pub const fn is_interrupted(&self) -> bool {
        matches!(
            self,
            Self::Preflight | Self::Copying | Self::Verified | Self::Swapped | Self::RollingBack
        )
    }

    /// Returns `true` for settled lifecycle states (`active` or `restored`).
    #[inline]
    pub const fn is_settled(&self) -> bool {
        matches!(self, Self::Active | Self::Restored)
    }
}

impl fmt::Display for JunctionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for JunctionState {
    type Err = ActionError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "preflight" => Ok(Self::Preflight),
            "copying" => Ok(Self::Copying),
            "verified" => Ok(Self::Verified),
            "swapped" => Ok(Self::Swapped),
            "active" => Ok(Self::Active),
            "rolling_back" => Ok(Self::RollingBack),
            "restored" => Ok(Self::Restored),
            other => Err(ActionError::CorruptedData {
                message: format!("unknown junction_ledger state '{other}'"),
            }),
        }
    }
}

/// Persisted row in `junction_ledger`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JunctionLedgerEntry {
    pub id: String,
    pub source_path: String,
    pub target_path: String,
    pub size_bytes: u64,
    pub state: JunctionState,
    pub sha256_root: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Query filter for `junction_ledger` (ordered newest-first: `updated_at DESC, id DESC`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JunctionLedgerFilter {
    pub state: Option<JunctionState>,
    /// When `true`, returns only interrupted transient states (`preflight | copying | verified | swapped | rolling_back`).
    pub interrupted_only: bool,
    /// Case-insensitive source drive prefix filter (e.g. `"C:"`).
    pub source_volume: Option<String>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

/// Aggregate ledger summary for UI governance view.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JunctionLedgerSummary {
    pub active_count: u64,
    pub active_total_bytes: u64,
    pub interrupted_count: u64,
    pub restored_count: u64,
}

/// Per-file SHA-256 digest entry inside [`Sha256TreeManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sha256FileDigest {
    /// Forward-slash normalized relative path from tree root.
    pub relative_path: String,
    pub logical_bytes: u64,
    pub physical_bytes: u64,
    /// Lowercase 64-character SHA-256 hex digest of file contents.
    pub sha256_hex: String,
}

/// Deterministic SHA-256 verification tree covering directories (including empty dirs) and files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sha256TreeManifest {
    /// Lowercase 64-character SHA-256 Merkle root over the canonical sorted directory + file manifest.
    pub sha256_root: String,
    pub file_count: u64,
    /// Directory count including the root directory itself (`>= 1`).
    pub dir_count: u64,
    pub logical_bytes: u64,
    pub physical_bytes: u64,
    /// Sorted relative subdirectory paths (normalized with `/`).
    pub dirs: Vec<String>,
    /// Sorted map of relative file paths -> SHA-256 digest and byte lengths.
    pub files: BTreeMap<String, Sha256FileDigest>,
}

/// Configuration for [`JunctionManager`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JunctionConfig {
    /// Extra free-space safety headroom percentage required on destination volume (default: `10`,
    /// strictly enforcing `available_bytes > source_bytes * 1.1`).
    pub free_space_margin_percent: u64,
}

impl Default for JunctionConfig {
    fn default() -> Self {
        Self {
            free_space_margin_percent: DEFAULT_JUNCTION_FREE_SPACE_MARGIN_PERCENT,
        }
    }
}

impl JunctionConfig {
    /// Returns the strict minimum available free bytes required to satisfy
    /// `available_bytes > bytes * (1 + margin_percent / 100)`.
    pub fn strict_min_free_bytes(&self, bytes: u64) -> u64 {
        if bytes == 0 {
            return 0;
        }
        let numerator =
            (bytes as u128).saturating_mul(100u128 + self.free_space_margin_percent as u128);
        // Strictly greater than `bytes * (100 + margin) / 100`:
        // integer floor(numerator / 100) + 1 guarantees `result * 100 > numerator`.
        let strict_min = (numerator / 100).saturating_add(1);
        u64::try_from(strict_min).unwrap_or(u64::MAX)
    }

    /// Evaluates whether `available_bytes` strictly exceeds `bytes * (1 + margin_percent / 100)`.
    pub fn has_sufficient_space(&self, bytes: u64, available_bytes: u64) -> bool {
        if bytes == 0 {
            return true;
        }
        let lhs = (available_bytes as u128).saturating_mul(100);
        let rhs = (bytes as u128).saturating_mul(100u128 + self.free_space_margin_percent as u128);
        lhs > rhs
    }
}

/// Dry-run preflight plan produced before executing a 6-step Junction migration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JunctionPlan {
    pub source_path: String,
    pub canonical_source_path: String,
    pub target_path: String,
    pub canonical_target_path: String,
    pub staging_path: String,
    pub backup_path: String,
    pub source_volume: String,
    pub target_volume: String,
    pub is_cross_volume: bool,
    /// Measured physical bytes on disk (`GetCompressedFileSizeW` on Windows).
    pub size_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub required_target_free_bytes: u64,
    pub target_available_bytes: u64,
    /// Honest source-volume space reclaimed once active (`size_bytes` for cross-volume, `0` for same-volume).
    pub reclaim_on_source_volume_bytes: u64,
}

/// Options controlling [`JunctionManager::plan_migrate`] and [`JunctionManager::migrate`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JunctionMigrateOptions {
    pub now_ms: Option<i64>,
    pub lock_options: LockCheckOptions,
}

/// Result returned when a 6-step Junction migration reaches `active`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JunctionMigrateReport {
    pub entry: JunctionLedgerEntry,
    pub file_count: u64,
    pub dir_count: u64,
    pub logical_bytes: u64,
    pub sha256_root: String,
    /// Honest bytes reclaimed on the source volume (`size_bytes` for cross-volume, `0` for same-volume).
    pub reclaimed_source_volume_bytes: u64,
    pub audit_log_id: i64,
}

/// Step boundary passed to [`JunctionManager::migrate_with_hook`] for progress reporting or
/// deterministic fault / crash injection tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JunctionHookPoint {
    AfterPreflight,
    AfterCopying,
    AfterVerified,
    AfterStagingRenamedToTarget,
    AfterSourceRenamedToBackup,
    AfterJunctionCreated,
    AfterSwappedPersisted,
    AfterReadVerified,
}

/// Control action returned by a step hook invoked via [`JunctionManager::migrate_with_hook`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JunctionHookAction {
    /// Continue normally to the next step.
    Continue,
    /// Inject a runtime failure at this boundary, triggering the Step 6 automatic rollback path.
    FailWithRollback(String),
    /// Simulate an abrupt process crash / power loss: return immediately without rolling back,
    /// leaving SQLite `junction_ledger.state` and on-disk files frozen for startup recovery.
    SimulateCrash(String),
}

/// Strategy requested when recovering an interrupted Junction transaction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryStrategy {
    /// Automatically choose the safest recovery action (`Resume` when verified/swapped artifacts
    /// are intact, `Rollback` for `preflight`/`copying`/`rolling_back` or damaged artifacts).
    #[default]
    Auto,
    /// Attempt to continue forward to `active` from the interrupted state.
    Resume,
    /// Cleanly revert back to the original real `<source>` directory and mark `restored`.
    Rollback,
}

/// Snapshot of on-disk artifacts observed while diagnosing an interrupted `junction_ledger` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JunctionDiskSnapshot {
    pub source_exists: bool,
    pub source_is_junction: bool,
    pub source_junction_target: Option<String>,
    pub backup_exists: bool,
    pub target_exists: bool,
    pub staging_exists: bool,
}

/// Diagnostic summary for an interrupted transaction discovered on startup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterruptedJunctionTask {
    pub entry: JunctionLedgerEntry,
    pub disk_state: JunctionDiskSnapshot,
    pub can_resume: bool,
    pub can_rollback: bool,
    pub recommended_action: RecoveryStrategy,
    pub reason: String,
}

/// Report returned after rolling back an interrupted or failed Junction migration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JunctionRollbackReport {
    pub entry: JunctionLedgerEntry,
    pub rolled_back_from: JunctionState,
    pub cleaned_staging: bool,
    pub cleaned_target: bool,
    pub restored_backup: bool,
    pub removed_junction: bool,
    pub audit_log_id: i64,
}

/// Outcome of recovering an interrupted transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum JunctionRecoveryOutcome {
    Resumed(JunctionMigrateReport),
    RolledBack(JunctionRollbackReport),
}

/// Per-entry error recorded during batch startup recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JunctionRecoveryFailure {
    pub id: String,
    pub source_path: String,
    pub state: JunctionState,
    pub error_code: String,
    pub message: String,
}

/// Aggregate result returned by [`JunctionManager::recover_all_interrupted`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchRecoveryReport {
    pub outcomes: Vec<JunctionRecoveryOutcome>,
    pub failed: Vec<JunctionRecoveryFailure>,
}

/// Options controlling [`JunctionManager::restore`] (one-click migrate-back).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JunctionRestoreOptions {
    pub now_ms: Option<i64>,
    pub lock_options: LockCheckOptions,
}

/// Result returned after one-click restoring an `active` Junction back to its original path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JunctionRestoreReport {
    pub entry: JunctionLedgerEntry,
    pub file_count: u64,
    pub dir_count: u64,
    pub logical_bytes: u64,
    pub sha256_root: String,
    pub was_cross_volume: bool,
    pub restored_at_ms: i64,
    pub audit_log_id: i64,
    /// Non-fatal post-commit warnings (e.g., if removing `<target>` failed after `<source>` was
    /// fully restored and committed).
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Initializes the `junction_ledger` table and index on an existing SQLite connection.
pub fn init_junction_schema(conn: &Connection) -> Result<(), ActionError> {
    conn.execute_batch(JUNCTION_LEDGER_SCHEMA_SQL)?;
    Ok(())
}

/// Inserts a new [`JunctionLedgerEntry`] row on an existing SQLite connection or transaction.
pub fn insert_junction_entry_on_conn(
    conn: &Connection,
    entry: &JunctionLedgerEntry,
) -> Result<(), ActionError> {
    conn.execute(
        "INSERT INTO junction_ledger
         (id, source_path, target_path, size_bytes, state, sha256_root, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            &entry.id,
            &entry.source_path,
            &entry.target_path,
            u64_to_sqlite_nonneg(entry.size_bytes),
            entry.state.as_str(),
            entry.sha256_root.as_deref(),
            entry.created_at,
            entry.updated_at,
        ],
    )?;
    Ok(())
}

/// Updates `state`, optional `sha256_root`, and `updated_at` for an existing `junction_ledger` row.
pub fn update_junction_state_on_conn(
    conn: &Connection,
    id: &str,
    new_state: JunctionState,
    sha256_root: Option<&str>,
    updated_at: i64,
) -> Result<(), ActionError> {
    let changed = match sha256_root {
        Some(hash) => conn.execute(
            "UPDATE junction_ledger
             SET state = ?1, sha256_root = ?2, updated_at = ?3
             WHERE id = ?4",
            params![new_state.as_str(), hash, updated_at, id],
        )?,
        None => conn.execute(
            "UPDATE junction_ledger
             SET state = ?1, updated_at = ?2
             WHERE id = ?3",
            params![new_state.as_str(), updated_at, id],
        )?,
    };
    if changed == 0 {
        return Err(ActionError::JunctionLedgerNotFound { id: id.to_string() });
    }
    Ok(())
}

/// Reads a single [`JunctionLedgerEntry`] by `id` on an existing SQLite connection.
pub fn get_junction_entry_on_conn(
    conn: &Connection,
    id: &str,
) -> Result<Option<JunctionLedgerEntry>, ActionError> {
    let row = conn
        .query_row(
            "SELECT id, source_path, target_path, size_bytes, state, sha256_root, created_at, updated_at
             FROM junction_ledger
             WHERE id = ?1",
            params![id],
            row_to_junction_entry,
        )
        .optional()?;
    row.transpose()
}

/// Reads a single [`JunctionLedgerEntry`] by `source_path` (Windows case-insensitive match).
pub fn get_junction_by_source_on_conn(
    conn: &Connection,
    source_path: &str,
) -> Result<Option<JunctionLedgerEntry>, ActionError> {
    let normalized = normalize_display_path(Path::new(source_path));
    let row = conn
        .query_row(
            "SELECT id, source_path, target_path, size_bytes, state, sha256_root, created_at, updated_at
             FROM junction_ledger
             WHERE LOWER(source_path) = LOWER(?1)",
            params![normalized],
            row_to_junction_entry,
        )
        .optional()?;
    row.transpose()
}

/// Generates a unique, sortable Junction transaction identifier without external UUID crates.
pub fn generate_junction_id(created_at_ms: i64) -> String {
    let ts = if created_at_ms > 0 {
        created_at_ms as u64
    } else {
        current_epoch_ms().max(0) as u64
    };
    let seq = JUNCTION_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    format!("jnc-{ts}-{pid}-{seq}")
}

/// Computes the deterministic Step 2/3 staging path: `<target>.diskpulse_staging`.
pub fn junction_staging_path(target: &Path) -> Result<PathBuf, ActionError> {
    append_path_suffix(target, JUNCTION_STAGING_SUFFIX)
}

/// Computes the deterministic Step 4 atomic backup path: `<source>.diskpulse_bak`.
pub fn junction_backup_path(source: &Path) -> Result<PathBuf, ActionError> {
    append_path_suffix(source, JUNCTION_BACKUP_SUFFIX)
}

/// Computes the atomic Step 5b deletion path for `<source>.diskpulse_bak`:
/// `<source>.diskpulse_bak_deleting`.
pub fn junction_backup_deleting_path(source: &Path) -> Result<PathBuf, ActionError> {
    append_path_suffix(source, JUNCTION_BACKUP_DELETING_SUFFIX)
}

/// Computes the deterministic cross-volume one-click restore staging path:
/// `<source>.diskpulse_restore_staging`.
pub fn junction_restore_staging_path(source: &Path) -> Result<PathBuf, ActionError> {
    append_path_suffix(source, JUNCTION_RESTORE_STAGING_SUFFIX)
}

fn validate_no_temp_path_collision(
    source: &Path,
    target: &Path,
    staging: &Path,
    backup: &Path,
) -> Result<(), ActionError> {
    let norm = |p: &Path| normalize_display_path(p).to_ascii_lowercase();
    let s = norm(source);
    let t = norm(target);
    let st = norm(staging);
    let bk = norm(backup);
    let restore_st = junction_restore_staging_path(source).ok().map(|p| norm(&p));
    let deleting_bk = junction_backup_deleting_path(source).ok().map(|p| norm(&p));

    if t == bk
        || t == st
        || restore_st.as_deref() == Some(t.as_str())
        || deleting_bk.as_deref() == Some(t.as_str())
    {
        return Err(ActionError::InvalidJunctionPair {
            source: source.display().to_string(),
            target: target.display().to_string(),
            reason:
                "target path collides with reserved DiskPulse transactional staging/backup suffix"
                    .to_string(),
        });
    }
    if st == s || st == bk {
        return Err(ActionError::InvalidJunctionPair {
            source: source.display().to_string(),
            target: target.display().to_string(),
            reason: "staging path collides with source or backup path".to_string(),
        });
    }
    Ok(())
}

fn append_path_suffix(path: &Path, suffix: &str) -> Result<PathBuf, ActionError> {
    let norm = normalize_display_path(path);
    let clean = Path::new(&norm);
    let parent = clean.parent().ok_or_else(|| ActionError::InvalidPath {
        path: path.display().to_string(),
        reason: format!("cannot build '{suffix}' sibling path without parent directory"),
    })?;
    let leaf = clean
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| ActionError::InvalidPath {
            path: path.display().to_string(),
            reason: format!("cannot build '{suffix}' sibling path without valid directory name"),
        })?;
    Ok(parent.join(format!("{leaf}{suffix}")))
}

/// SQLite-backed transactional ledger store for `junction_ledger` (co-located with immutable
/// `audit_logs` in `diskpulse.db`).
pub struct JunctionStore {
    conn: Connection,
}

impl JunctionStore {
    /// Opens (or creates) `db_path` and initializes both `junction_ledger` and `audit_logs`.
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

    /// Opens an ephemeral in-memory SQLite database initialized with `junction_ledger` & `audit_logs`.
    pub fn open_in_memory() -> Result<Self, ActionError> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.configure_and_init(true)?;
        Ok(store)
    }

    /// Exposes a shared reference to the underlying `rusqlite::Connection`.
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
        init_junction_schema(&self.conn)?;
        init_audit_schema(&self.conn)?;
        Ok(())
    }

    /// Fetches a single ledger entry by `id`.
    pub fn get(&self, id: &str) -> Result<Option<JunctionLedgerEntry>, ActionError> {
        get_junction_entry_on_conn(&self.conn, id)
    }

    /// Fetches a single ledger entry by `source_path` (Windows case-insensitive).
    pub fn get_by_source(
        &self,
        source_path: &str,
    ) -> Result<Option<JunctionLedgerEntry>, ActionError> {
        get_junction_by_source_on_conn(&self.conn, source_path)
    }

    /// Queries ledger entries matching `filter` (ordered newest-first: `updated_at DESC, id DESC`).
    pub fn list(
        &self,
        filter: &JunctionLedgerFilter,
    ) -> Result<Vec<JunctionLedgerEntry>, ActionError> {
        let mut sql = String::from(
            "SELECT id, source_path, target_path, size_bytes, state, sha256_root, created_at, updated_at
             FROM junction_ledger",
        );
        let mut clauses: Vec<String> = Vec::new();
        let mut bind_values: Vec<Value> = Vec::new();

        if let Some(state) = filter.state {
            bind_values.push(Value::Text(state.as_str().to_string()));
            clauses.push(format!("state = ?{}", bind_values.len()));
        }
        if filter.interrupted_only {
            clauses.push(
                "state IN ('preflight', 'copying', 'verified', 'swapped', 'rolling_back')"
                    .to_string(),
            );
        }
        if let Some(ref vol) = filter.source_volume {
            if let Some(norm_vol) = normalize_drive_upper(vol) {
                bind_values.push(Value::Text(norm_vol.to_ascii_lowercase()));
                clauses.push(format!(
                    "LOWER(SUBSTR(source_path, 1, 2)) = ?{}",
                    bind_values.len()
                ));
            }
        }

        if !clauses.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&clauses.join(" AND "));
        }
        sql.push_str(" ORDER BY updated_at DESC, id DESC");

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
            row_to_junction_entry,
        )?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    /// Returns all entries currently in a transient interrupted state
    /// (`preflight | copying | verified | swapped | rolling_back`).
    pub fn list_interrupted(&self) -> Result<Vec<JunctionLedgerEntry>, ActionError> {
        self.list(&JunctionLedgerFilter {
            interrupted_only: true,
            ..Default::default()
        })
    }

    /// Computes aggregate statistics over `junction_ledger`.
    pub fn summary(&self) -> Result<JunctionLedgerSummary, ActionError> {
        let (active_count, active_bytes, interrupted_count, restored_count): (i64, i64, i64, i64) =
            self.conn.query_row(
                "SELECT
                    COALESCE(SUM(CASE WHEN state = 'active' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN state = 'active' THEN size_bytes ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN state IN ('preflight', 'copying', 'verified', 'swapped', 'rolling_back') THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN state = 'restored' THEN 1 ELSE 0 END), 0)
                 FROM junction_ledger",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;

        Ok(JunctionLedgerSummary {
            active_count: sqlite_nonneg_to_u64(active_count, "active_count")?,
            active_total_bytes: sqlite_nonneg_to_u64(active_bytes, "active_total_bytes")?,
            interrupted_count: sqlite_nonneg_to_u64(interrupted_count, "interrupted_count")?,
            restored_count: sqlite_nonneg_to_u64(restored_count, "restored_count")?,
        })
    }

    fn begin_preflight_entry(
        &mut self,
        entry: &JunctionLedgerEntry,
        superseded_restored_id: Option<&str>,
    ) -> Result<(), ActionError> {
        let tx = self.conn.transaction()?;
        if let Some(old_id) = superseded_restored_id {
            tx.execute(
                "DELETE FROM junction_ledger WHERE id = ?1 AND state = 'restored'",
                params![old_id],
            )?;
        }
        insert_junction_entry_on_conn(&tx, entry)?;
        tx.commit()?;
        Ok(())
    }

    fn transition_state(
        &mut self,
        id: &str,
        new_state: JunctionState,
        sha256_root: Option<&str>,
        updated_at: i64,
    ) -> Result<(), ActionError> {
        update_junction_state_on_conn(&self.conn, id, new_state, sha256_root, updated_at)
    }

    fn commit_state_with_audit(
        &mut self,
        id: &str,
        new_state: JunctionState,
        size_bytes_override: Option<u64>,
        sha256_root: Option<&str>,
        updated_at: i64,
        audit: &NewAuditLog,
    ) -> Result<i64, ActionError> {
        let tx = self.conn.transaction()?;
        if let Some(size) = size_bytes_override {
            let changed = match sha256_root {
                Some(hash) => tx.execute(
                    "UPDATE junction_ledger
                     SET state = ?1, size_bytes = ?2, sha256_root = ?3, updated_at = ?4
                     WHERE id = ?5",
                    params![
                        new_state.as_str(),
                        u64_to_sqlite_nonneg(size),
                        hash,
                        updated_at,
                        id
                    ],
                )?,
                None => tx.execute(
                    "UPDATE junction_ledger
                     SET state = ?1, size_bytes = ?2, updated_at = ?3
                     WHERE id = ?4",
                    params![
                        new_state.as_str(),
                        u64_to_sqlite_nonneg(size),
                        updated_at,
                        id
                    ],
                )?,
            };
            if changed == 0 {
                return Err(ActionError::JunctionLedgerNotFound { id: id.to_string() });
            }
        } else {
            update_junction_state_on_conn(&tx, id, new_state, sha256_root, updated_at)?;
        }
        let audit_entry = append_audit_log_on_conn(&tx, audit)?;
        tx.commit()?;
        Ok(audit_entry.id)
    }

    fn append_audit_best_effort(&self, entry: &NewAuditLog) {
        let _ = append_audit_log_on_conn(&self.conn, entry);
    }

    /// UI-side helper for privileged Junction RPC: persists `Preflight -> Copying` in `diskpulse.db`
    /// before dispatching `PrivilegedJunctionOp::CopyAndVerifyStaging` to Helper/Service.
    pub fn begin_privileged_copying(
        &mut self,
        plan: &JunctionPlan,
        now_ms: i64,
    ) -> Result<JunctionLedgerEntry, ActionError> {
        let superseded_restored_id = match self.get_by_source(&plan.source_path)? {
            Some(existing) if existing.state == JunctionState::Restored => Some(existing.id),
            Some(existing) => {
                return Err(ActionError::JunctionTransactionInProgress {
                    source_path: plan.source_path.clone(),
                    existing_id: existing.id,
                    current_state: existing.state.as_str().to_string(),
                });
            }
            None => None,
        };
        let mut entry = JunctionLedgerEntry {
            id: generate_junction_id(now_ms),
            source_path: plan.source_path.clone(),
            target_path: plan.target_path.clone(),
            size_bytes: plan.size_bytes,
            state: JunctionState::Preflight,
            sha256_root: None,
            created_at: now_ms,
            updated_at: now_ms,
        };
        self.begin_preflight_entry(&entry, superseded_restored_id.as_deref())?;
        self.transition_state(&entry.id, JunctionState::Copying, None, now_ms)?;
        entry.state = JunctionState::Copying;
        Ok(entry)
    }

    /// UI-side helper: commits `Verified` + `sha256_root` after `CopyAndVerifyStaging` succeeds.
    pub fn mark_privileged_verified(
        &mut self,
        id: &str,
        sha256_root: &str,
        now_ms: i64,
    ) -> Result<(), ActionError> {
        self.transition_state(id, JunctionState::Verified, Some(sha256_root), now_ms)
    }

    /// UI-side helper: updates a privileged ledger entry's transient state (e.g. `Swapped`).
    pub fn mark_privileged_state(
        &mut self,
        id: &str,
        new_state: JunctionState,
        sha256_root: Option<&str>,
        now_ms: i64,
    ) -> Result<(), ActionError> {
        self.transition_state(id, new_state, sha256_root, now_ms)
    }

    /// UI-side helper: atomically commits `Active` + `AuditActionType::JunctionMigrate` after
    /// `SwapAndActivate` or `RecoverInterrupted(Resumed)` succeeds on the privileged backend.
    #[allow(clippy::too_many_arguments)]
    pub fn record_privileged_active(
        &mut self,
        id: &str,
        size_bytes: u64,
        sha256_root: &str,
        file_count: u64,
        dir_count: u64,
        logical_bytes: u64,
        is_cross_volume: bool,
        reclaimed_source_volume_bytes: u64,
        now_ms: i64,
    ) -> Result<JunctionMigrateReport, ActionError> {
        let entry = self
            .get(id)?
            .ok_or_else(|| ActionError::JunctionLedgerNotFound { id: id.to_string() })?;
        let detail = format!(
            "completed privileged 6-step Junction migration '{}' ('{}' -> '{}', cross_volume={}, files={}, bytes={}, sha256_root={})",
            entry.id,
            entry.source_path,
            entry.target_path,
            is_cross_volume,
            file_count,
            logical_bytes,
            sha256_root
        );
        let audit = NewAuditLog::success(
            AuditActionType::JunctionMigrate,
            &entry.source_path,
            detail,
            reclaimed_source_volume_bytes,
        )
        .with_created_at(now_ms);
        let audit_log_id = self.commit_state_with_audit(
            id,
            JunctionState::Active,
            Some(size_bytes),
            Some(sha256_root),
            now_ms,
            &audit,
        )?;
        let updated = self
            .get(id)?
            .ok_or_else(|| ActionError::JunctionLedgerNotFound { id: id.to_string() })?;
        Ok(JunctionMigrateReport {
            entry: updated,
            file_count,
            dir_count,
            logical_bytes,
            sha256_root: sha256_root.to_string(),
            reclaimed_source_volume_bytes,
            audit_log_id,
        })
    }

    /// UI-side helper: atomically commits `Restored` + `AuditActionType::JunctionRollback` after
    /// privileged cancellation, swap rollback, or `RecoverInterrupted(RolledBack)`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_privileged_rollback(
        &mut self,
        id: &str,
        rolled_back_from: JunctionState,
        cleaned_staging: bool,
        cleaned_target: bool,
        restored_backup: bool,
        removed_junction: bool,
        cause: &str,
        now_ms: i64,
    ) -> Result<JunctionRollbackReport, ActionError> {
        let entry = self
            .get(id)?
            .ok_or_else(|| ActionError::JunctionLedgerNotFound { id: id.to_string() })?;
        let detail = format!(
            "rolled back privileged Junction transaction '{}' from '{}' (cause: {}; restored_backup={}, removed_junction={}, cleaned_staging={}, cleaned_target={})",
            entry.id,
            rolled_back_from,
            cause,
            restored_backup,
            removed_junction,
            cleaned_staging,
            cleaned_target
        );
        let audit = NewAuditLog::success(
            AuditActionType::JunctionRollback,
            &entry.source_path,
            detail,
            0,
        )
        .with_created_at(now_ms);
        let audit_log_id =
            self.commit_state_with_audit(id, JunctionState::Restored, None, None, now_ms, &audit)?;
        let updated = self
            .get(id)?
            .ok_or_else(|| ActionError::JunctionLedgerNotFound { id: id.to_string() })?;
        Ok(JunctionRollbackReport {
            entry: updated,
            rolled_back_from,
            cleaned_staging,
            cleaned_target,
            restored_backup,
            removed_junction,
            audit_log_id,
        })
    }

    /// UI-side helper: atomically commits `Restored` + `AuditActionType::JunctionRestore` after
    /// `PrivilegedJunctionOp::RestoreActive` completes on the privileged backend.
    pub fn record_privileged_restore(
        &mut self,
        id: &str,
        outcome: &JunctionRestoreFsOutcome,
        now_ms: i64,
    ) -> Result<JunctionRestoreReport, ActionError> {
        let entry = self
            .get(id)?
            .ok_or_else(|| ActionError::JunctionLedgerNotFound { id: id.to_string() })?;
        let mode_label = if outcome.was_cross_volume {
            "cross-volume"
        } else {
            "same-volume"
        };
        let detail = format!(
            "restored privileged {mode_label} Junction '{}' back to '{}' from '{}' (files={}, bytes={}, sha256_root={})",
            entry.id,
            entry.source_path,
            entry.target_path,
            outcome.file_count,
            outcome.logical_bytes,
            outcome.sha256_root
        );
        let audit = NewAuditLog::success(
            AuditActionType::JunctionRestore,
            &entry.source_path,
            detail,
            0,
        )
        .with_created_at(now_ms);
        let audit_log_id = self.commit_state_with_audit(
            id,
            JunctionState::Restored,
            Some(outcome.physical_bytes),
            Some(&outcome.sha256_root),
            now_ms,
            &audit,
        )?;
        let updated = self
            .get(id)?
            .ok_or_else(|| ActionError::JunctionLedgerNotFound { id: id.to_string() })?;
        Ok(JunctionRestoreReport {
            entry: updated,
            file_count: outcome.file_count,
            dir_count: outcome.dir_count,
            logical_bytes: outcome.logical_bytes,
            sha256_root: outcome.sha256_root.clone(),
            was_cross_volume: outcome.was_cross_volume,
            restored_at_ms: now_ms,
            audit_log_id,
            warnings: outcome.warnings.clone(),
        })
    }

    /// Best-effort immutable audit recording for privileged Junction failures or interruptions.
    pub fn append_privileged_failure_audit(
        &self,
        action_type: AuditActionType,
        target: &str,
        detail: &str,
        now_ms: i64,
    ) {
        self.append_audit_best_effort(
            &NewAuditLog::failure(action_type, target, detail).with_created_at(now_ms),
        );
    }
}

/// 6-step recoverable transactional NTFS Junction migration engine.
///
/// Enforces every invariant from `docs/specs/02-V1核心规格与规则契约.md §4`:
/// 1. `preflight`: hardcoded Junction blacklist, non-reparse directory check, target free space
///    `> source * 1.1`, and Windows Restart Manager occupancy check.
/// 2. `copying`: streaming copy from `<source>` to `<target>.diskpulse_staging`.
/// 3. `verified`: independent disk read-back verifying file count, dir count, byte count, and
///    deterministic SHA-256 verification tree (`sha256_root`).
/// 4. `swapped`: atomic rename `<target>.diskpulse_staging` -> `<target>`, atomic rename
///    `<source>` -> `<source>.diskpulse_bak`, and native `FSCTL_SET_REPARSE_POINT` creating
///    `IO_REPARSE_TAG_MOUNT_POINT` at `<source>`.
/// 5. `active`: verify reading the full SHA-256 tree through the new Junction `<source>` ->
///    safely delete `<source>.diskpulse_bak` -> commit `active` + immutable `audit_logs`.
/// 6. Automatic rollback & startup recovery: failures before Step 4 clean staging; Step 4/5
///    failures remove half-created Junction and restore `.diskpulse_bak` (`rolling_back` -> `restored`).
pub struct JunctionManager<'a, L: LockInspector, V: VolumeProbe> {
    guard: &'a PathGuard,
    lock_inspector: &'a L,
    volume_probe: &'a V,
    config: JunctionConfig,
}

impl<'a, L: LockInspector, V: VolumeProbe> JunctionManager<'a, L, V> {
    pub fn new(
        guard: &'a PathGuard,
        lock_inspector: &'a L,
        volume_probe: &'a V,
        config: JunctionConfig,
    ) -> Self {
        Self {
            guard,
            lock_inspector,
            volume_probe,
            config,
        }
    }

    pub fn config(&self) -> &JunctionConfig {
        &self.config
    }

    /// Runs full Step 1 (`preflight`) validation without touching disk or SQLite.
    pub fn plan_migrate(
        &self,
        source: &Path,
        target: &Path,
        options: &JunctionMigrateOptions,
    ) -> Result<JunctionPlan, ActionError> {
        let (canonical_source, canonical_target) = self
            .guard
            .ensure_junction_pair_allowed_on_disk(source, target)?;

        let staging_path = junction_staging_path(target)?;
        let backup_path = junction_backup_path(source)?;
        validate_no_temp_path_collision(source, target, &staging_path, &backup_path)?;

        ensure_junction_target_available(target)?;
        ensure_path_absent(&staging_path)?;
        ensure_path_absent(&backup_path)?;

        let stats = measure_junction_source_tree(source)?;
        let source_volume =
            extract_drive_upper_str(&canonical_source).ok_or_else(|| ActionError::InvalidPath {
                path: canonical_source.clone(),
                reason: "source must be on a local Windows drive".to_string(),
            })?;
        let target_volume =
            extract_drive_upper_str(&canonical_target).ok_or_else(|| ActionError::InvalidPath {
                path: canonical_target.clone(),
                reason: "target must be on a local Windows drive".to_string(),
            })?;

        let copy_budget = stats.physical_bytes.max(stats.logical_bytes);
        let required_target_free_bytes = self.config.strict_min_free_bytes(copy_budget);
        let target_available_bytes = self.volume_probe.available_space(target)?;
        if !self
            .config
            .has_sufficient_space(copy_budget, target_available_bytes)
        {
            return Err(ActionError::InsufficientSpace {
                path: target.to_path_buf(),
                required_bytes: required_target_free_bytes,
                available_bytes: target_available_bytes,
            });
        }

        let lock_report = self
            .lock_inspector
            .inspect_path(source, &options.lock_options)?;
        lock_report.ensure_unlocked()?;

        let is_cross_volume = !source_volume.eq_ignore_ascii_case(&target_volume);
        let reclaim_on_source_volume_bytes = if is_cross_volume {
            stats.physical_bytes
        } else {
            0
        };

        Ok(JunctionPlan {
            source_path: normalize_display_path(source),
            canonical_source_path: canonical_source,
            target_path: normalize_display_path(target),
            canonical_target_path: canonical_target,
            staging_path: normalize_display_path(&staging_path),
            backup_path: normalize_display_path(&backup_path),
            source_volume,
            target_volume,
            is_cross_volume,
            size_bytes: stats.physical_bytes,
            logical_bytes: stats.logical_bytes,
            file_count: stats.file_count,
            dir_count: stats.dir_count,
            required_target_free_bytes,
            target_available_bytes,
            reclaim_on_source_volume_bytes,
        })
    }

    /// Executes the full 6-step recoverable transactional Junction migration.
    pub fn migrate(
        &self,
        store: &mut JunctionStore,
        source: &Path,
        target: &Path,
        options: &JunctionMigrateOptions,
    ) -> Result<JunctionMigrateReport, ActionError> {
        self.migrate_with_hook_progress_and_cancel(
            store,
            source,
            target,
            options,
            None,
            |_| JunctionHookAction::Continue,
            |_| {},
        )
    }

    /// Executes the 6-step transactional Junction migration with streaming [`ActionProgress`]
    /// callbacks and cooperative [`CancelToken`] rollback (Spec 05 §5.4).
    ///
    /// - Cancellable during `preflight`, `copying` (checked every 64 KiB chunk & file), and
    ///   `verifying_sha256` (checked every file & 64 KiB chunk).
    /// - Once `swapping` starts, `cancellable` drops to `false` and the atomic swap completes
    ///   uninterrupted.
    pub fn migrate_with_progress_and_cancel<P>(
        &self,
        store: &mut JunctionStore,
        source: &Path,
        target: &Path,
        options: &JunctionMigrateOptions,
        cancel: Option<&CancelToken>,
        on_progress: P,
    ) -> Result<JunctionMigrateReport, ActionError>
    where
        P: FnMut(ActionProgress),
    {
        self.migrate_with_hook_progress_and_cancel(
            store,
            source,
            target,
            options,
            cancel,
            |_| JunctionHookAction::Continue,
            on_progress,
        )
    }

    /// Executes the 6-step transactional Junction migration while invoking `hook` at each
    /// persisted state boundary (used for progress reporting or deterministic crash/fault tests).
    pub fn migrate_with_hook<F>(
        &self,
        store: &mut JunctionStore,
        source: &Path,
        target: &Path,
        options: &JunctionMigrateOptions,
        hook: F,
    ) -> Result<JunctionMigrateReport, ActionError>
    where
        F: FnMut(JunctionHookPoint) -> JunctionHookAction,
    {
        self.migrate_with_hook_progress_and_cancel(
            store,
            source,
            target,
            options,
            None,
            hook,
            |_| {},
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn migrate_with_hook_progress_and_cancel<F, P>(
        &self,
        store: &mut JunctionStore,
        source: &Path,
        target: &Path,
        options: &JunctionMigrateOptions,
        cancel: Option<&CancelToken>,
        mut hook: F,
        mut on_progress: P,
    ) -> Result<JunctionMigrateReport, ActionError>
    where
        F: FnMut(JunctionHookPoint) -> JunctionHookAction,
        P: FnMut(ActionProgress),
    {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "preflight".to_string(),
                message: "搬家在预检开始前已取消，源目录未做任何改动".to_string(),
            });
        }
        on_progress(ActionProgress {
            phase: "preflight".to_string(),
            phase_label: "1/6 安全预检（黑名单、空间余量与占用检测）".to_string(),
            files_done: 0,
            files_total: None,
            bytes_done: 0,
            bytes_total: None,
            percent: None,
            cancellable: true,
            current_item: None,
        });

        let now_ms = options.now_ms.unwrap_or_else(current_epoch_ms);
        let display_source = normalize_display_path(source);
        let display_target = normalize_display_path(target);

        // Step 1a: Engine-level Junction blacklist + pair validation + on-disk reparse check.
        if let Err(err) = self
            .guard
            .ensure_junction_pair_allowed_on_disk(source, target)
        {
            store.append_audit_best_effort(
                &NewAuditLog::failure(
                    AuditActionType::GuardBlocked,
                    &display_source,
                    err.to_string(),
                )
                .with_created_at(now_ms),
            );
            return Err(err);
        }

        // Step 1b: Check existing ledger row for `source_path` (handle `UNIQUE` safely on re-migration).
        let superseded_restored_id = match store.get_by_source(&display_source)? {
            Some(existing) if existing.state == JunctionState::Restored => Some(existing.id),
            Some(existing) => {
                return Err(ActionError::JunctionTransactionInProgress {
                    source_path: display_source,
                    existing_id: existing.id,
                    current_state: existing.state.as_str().to_string(),
                });
            }
            None => None,
        };

        let staging_path = junction_staging_path(target)?;
        let backup_path = junction_backup_path(source)?;
        validate_no_temp_path_collision(source, target, &staging_path, &backup_path)?;

        ensure_junction_target_available(target)?;
        ensure_path_absent(&staging_path)?;
        ensure_path_absent(&backup_path)?;

        // Step 1c: Measure source tree & verify target free space > source * 1.1.
        let stats = measure_junction_source_tree(source)?;
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "preflight".to_string(),
                message: "搬家在预检阶段已取消，源目录未做任何改动".to_string(),
            });
        }
        let copy_budget = stats.physical_bytes.max(stats.logical_bytes);
        let required_free = self.config.strict_min_free_bytes(copy_budget);
        let available_free = self.volume_probe.available_space(target)?;
        if !self
            .config
            .has_sufficient_space(copy_budget, available_free)
        {
            return Err(ActionError::InsufficientSpace {
                path: target.to_path_buf(),
                required_bytes: required_free,
                available_bytes: available_free,
            });
        }

        // Step 1d: Restart Manager lock detection on `<source>`.
        let lock_report = self
            .lock_inspector
            .inspect_path(source, &options.lock_options)?;
        if let Err(err) = lock_report.ensure_unlocked() {
            store.append_audit_best_effort(
                &NewAuditLog::failure(
                    AuditActionType::LockCheckBlocked,
                    &display_source,
                    err.to_string(),
                )
                .with_created_at(now_ms),
            );
            return Err(err);
        }

        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "preflight".to_string(),
                message: "搬家在预检阶段已取消，源目录未做任何改动".to_string(),
            });
        }

        // Step 1 persisted: insert `preflight` row into `junction_ledger`.
        let entry = JunctionLedgerEntry {
            id: generate_junction_id(now_ms),
            source_path: display_source,
            target_path: display_target,
            size_bytes: stats.physical_bytes,
            state: JunctionState::Preflight,
            sha256_root: None,
            created_at: now_ms,
            updated_at: now_ms,
        };
        store.begin_preflight_entry(&entry, superseded_restored_id.as_deref())?;

        if let Some(outcome) = eval_hook(
            hook(JunctionHookPoint::AfterPreflight),
            self.guard,
            store,
            &entry.id,
            now_ms,
        )? {
            return Err(outcome);
        }

        self.execute_from_state_with_progress(
            store,
            &entry.id,
            options,
            Some(stats),
            cancel,
            &mut hook,
            &mut on_progress,
        )
    }

    /// Inspects all interrupted `junction_ledger` rows against real on-disk artifacts to guide
    /// startup prompts ("续跑" vs "回滚").
    pub fn inspect_interrupted(
        &self,
        store: &JunctionStore,
    ) -> Result<Vec<InterruptedJunctionTask>, ActionError> {
        let interrupted = store.list_interrupted()?;
        let mut tasks = Vec::with_capacity(interrupted.len());
        for entry in interrupted {
            tasks.push(diagnose_interrupted_entry(&entry)?);
        }
        Ok(tasks)
    }

    /// Recovers a single interrupted transaction using the requested [`RecoveryStrategy`]
    /// (`Auto`, `Resume`, or `Rollback`).
    pub fn recover_interrupted(
        &self,
        store: &mut JunctionStore,
        id: &str,
        strategy: RecoveryStrategy,
        options: &JunctionMigrateOptions,
    ) -> Result<JunctionRecoveryOutcome, ActionError> {
        self.recover_interrupted_with_progress_and_cancel(
            store,
            id,
            strategy,
            options,
            None,
            |_| {},
        )
    }

    /// Variant of [`Self::recover_interrupted`] forwarding streaming [`ActionProgress`] and
    /// cooperative [`CancelToken`] cancellation when resuming interrupted migrations.
    pub fn recover_interrupted_with_progress_and_cancel<P>(
        &self,
        store: &mut JunctionStore,
        id: &str,
        strategy: RecoveryStrategy,
        options: &JunctionMigrateOptions,
        cancel: Option<&CancelToken>,
        mut on_progress: P,
    ) -> Result<JunctionRecoveryOutcome, ActionError>
    where
        P: FnMut(ActionProgress),
    {
        let entry = store
            .get(id)?
            .ok_or_else(|| ActionError::JunctionLedgerNotFound { id: id.to_string() })?;
        if !entry.state.is_interrupted() {
            return Err(ActionError::InvalidJunctionState {
                id: id.to_string(),
                current_state: entry.state.as_str().to_string(),
                expected: "preflight|copying|verified|swapped|rolling_back",
            });
        }

        // Re-validate both lexical and on-disk resolved paths against PathGuard before resuming
        // or rolling back (protects against tampered `junction_ledger` rows and 8.3/symlink aliases).
        self.guard.validate_junction_pair_on_disk_paths(
            Path::new(&entry.source_path),
            Path::new(&entry.target_path),
        )?;

        let task = diagnose_interrupted_entry(&entry)?;
        let effective = match strategy {
            RecoveryStrategy::Auto => task.recommended_action,
            explicit => explicit,
        };

        let now_ms = options.now_ms.unwrap_or_else(current_epoch_ms);
        match effective {
            RecoveryStrategy::Resume => {
                if !task.can_resume {
                    return Err(ActionError::JunctionRecoveryFailed {
                        id: entry.id,
                        state: entry.state.as_str().to_string(),
                        reason: format!("cannot resume interrupted transaction: {}", task.reason),
                    });
                }
                let mut noop_hook = |_| JunctionHookAction::Continue;
                let report = self.execute_from_state_with_progress(
                    store,
                    &entry.id,
                    options,
                    None,
                    cancel,
                    &mut noop_hook,
                    &mut on_progress,
                )?;
                Ok(JunctionRecoveryOutcome::Resumed(report))
            }
            RecoveryStrategy::Rollback => {
                if !task.can_rollback {
                    return Err(ActionError::JunctionRecoveryFailed {
                        id: entry.id,
                        state: entry.state.as_str().to_string(),
                        reason: format!("cannot rollback interrupted transaction: {}", task.reason),
                    });
                }
                on_progress(ActionProgress {
                    phase: "rolling_back".to_string(),
                    phase_label: "正在安全回滚中断事务并清理临时目录".to_string(),
                    files_done: 0,
                    files_total: None,
                    bytes_done: 0,
                    bytes_total: None,
                    percent: None,
                    cancellable: false,
                    current_item: Some(entry.source_path.clone()),
                });
                let report = rollback_entry_on_disk(
                    self.guard,
                    store,
                    &entry.id,
                    "interrupted transaction rolled back during startup recovery",
                    now_ms,
                )?;
                on_progress(ActionProgress {
                    phase: "done".to_string(),
                    phase_label: "中断事务已安全回滚".to_string(),
                    files_done: 0,
                    files_total: None,
                    bytes_done: 0,
                    bytes_total: None,
                    percent: Some(100),
                    cancellable: false,
                    current_item: None,
                });
                Ok(JunctionRecoveryOutcome::RolledBack(report))
            }
            RecoveryStrategy::Auto => unreachable!("Auto resolved above"),
        }
    }

    /// Automatically recovers all interrupted transactions found in `junction_ledger`.
    pub fn recover_all_interrupted(
        &self,
        store: &mut JunctionStore,
        strategy: RecoveryStrategy,
        options: &JunctionMigrateOptions,
    ) -> Result<BatchRecoveryReport, ActionError> {
        let interrupted = store.list_interrupted()?;
        let mut outcomes = Vec::new();
        let mut failed = Vec::new();

        for entry in interrupted {
            match self.recover_interrupted(store, &entry.id, strategy, options) {
                Ok(outcome) => outcomes.push(outcome),
                Err(err) => failed.push(JunctionRecoveryFailure {
                    id: entry.id,
                    source_path: entry.source_path,
                    state: entry.state,
                    error_code: err.code().to_string(),
                    message: err.to_string(),
                }),
            }
        }

        Ok(BatchRecoveryReport { outcomes, failed })
    }

    /// One-click migrate-back ("一键迁回"): restores an `active` Junction back into a real
    /// directory at `source_path`, verifying SHA-256 integrity before removing `target_path`.
    pub fn restore(
        &self,
        store: &mut JunctionStore,
        id: &str,
        options: &JunctionRestoreOptions,
    ) -> Result<JunctionRestoreReport, ActionError> {
        let now_ms = options.now_ms.unwrap_or_else(current_epoch_ms);
        let entry = store
            .get(id)?
            .ok_or_else(|| ActionError::JunctionLedgerNotFound { id: id.to_string() })?;
        if entry.state != JunctionState::Active {
            return Err(ActionError::InvalidJunctionState {
                id: id.to_string(),
                current_state: entry.state.as_str().to_string(),
                expected: JunctionState::Active.as_str(),
            });
        }

        let source = PathBuf::from(&entry.source_path);
        let target = PathBuf::from(&entry.target_path);

        // 1. Re-validate lexical and on-disk resolved paths (guard against tampered DB paths / 8.3 aliases).
        self.guard
            .validate_junction_pair_on_disk_paths(&source, &target)?;

        // 2. Verify `<source>` is indeed an NTFS Junction pointing to `<target>`, and `<target>` is real.
        verify_junction_points_to(&source, &target)?;
        let target_meta = fs::symlink_metadata(&target).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                ActionError::PathNotFound {
                    path: target.clone(),
                }
            } else {
                ActionError::Io(err)
            }
        })?;
        if is_metadata_reparse_point(&target_meta) || !target_meta.is_dir() {
            return Err(ActionError::JunctionIntegrityMismatch {
                source: source.clone(),
                expected_target: target.clone(),
                reason: "target path is missing, not a directory, or unexpectedly a reparse point"
                    .to_string(),
            });
        }

        // 3. Restart Manager lock check on BOTH `<source>` (following the verified root Junction
        //    so processes holding handles via `<source>` are caught) and `<target>`.
        let source_lock_opts = LockCheckOptions {
            follow_root_reparse_point: true,
            ..options.lock_options.clone()
        };
        for (check_path, check_opts) in [
            (&source, &source_lock_opts),
            (&target, &options.lock_options),
        ] {
            let lock_report = self.lock_inspector.inspect_path(check_path, check_opts)?;
            if let Err(err) = lock_report.ensure_unlocked() {
                store.append_audit_best_effort(
                    &NewAuditLog::failure(
                        AuditActionType::LockCheckBlocked,
                        check_path.display().to_string(),
                        err.to_string(),
                    )
                    .with_created_at(now_ms),
                );
                return Err(err);
            }
        }

        // 4. Compute live SHA-256 verification tree on `<target>` (contents may have legitimately
        //    evolved while the Junction was active).
        let live_tree = compute_sha256_tree(&target)?;
        let was_cross_volume = !paths_on_same_drive(&source, &target);

        if was_cross_volume {
            let copy_budget = live_tree.physical_bytes.max(live_tree.logical_bytes);
            let required = self.config.strict_min_free_bytes(copy_budget);
            let available = self.volume_probe.available_space(&source)?;
            if !self.config.has_sufficient_space(copy_budget, available) {
                return Err(ActionError::InsufficientSpace {
                    path: source,
                    required_bytes: required,
                    available_bytes: available,
                });
            }

            let restore_staging = junction_restore_staging_path(&source)?;
            // Clean any stale restore staging from an earlier aborted restore attempt.
            if path_exists_symlink(&restore_staging)? {
                remove_path_cleanly(&restore_staging)?;
            }

            if let Err(err) = copy_dir_streaming_no_reparse(&target, &restore_staging) {
                let _ = remove_path_cleanly(&restore_staging);
                return Err(err);
            }

            let staging_tree = match compute_sha256_tree(&restore_staging) {
                Ok(t) => t,
                Err(err) => {
                    let _ = remove_path_cleanly(&restore_staging);
                    return Err(err);
                }
            };
            if let Err(err) =
                verify_sha256_trees(&target, &restore_staging, &live_tree, &staging_tree)
            {
                let _ = remove_path_cleanly(&restore_staging);
                return Err(err);
            }

            // REV-R1-031: Persist transitional `rolling_back` state BEFORE mutating the Junction
            // on disk so an abrupt crash between `remove_junction` and `Restored` commit is
            // visible to `list_interrupted()` and automatically recoverable.
            store.transition_state(
                &entry.id,
                JunctionState::RollingBack,
                Some(&live_tree.sha256_root),
                now_ms,
            )?;

            // Atomic swap: remove Junction at `<source>` and place verified directory back in-place.
            if let Err(err) = remove_junction(&source) {
                let _ = store.transition_state(&entry.id, JunctionState::Active, None, now_ms);
                let _ = remove_path_cleanly(&restore_staging);
                return Err(err);
            }
            if let Err(rename_err) = fs::rename(&restore_staging, &source) {
                // Compensate immediately: restore the Junction so user path never breaks!
                let _ = create_junction(&source, &target);
                let _ = remove_path_cleanly(&restore_staging);
                let _ = store.transition_state(&entry.id, JunctionState::Active, None, now_ms);
                return Err(ActionError::Io(rename_err));
            }

            // Confirm restored `<source>` is a real non-reparse directory matching `live_tree`.
            let restored_tree = match compute_sha256_tree(&source)
                .and_then(|t| verify_sha256_trees(&target, &source, &live_tree, &t).map(|_| t))
            {
                Ok(t) => t,
                Err(err) => {
                    // `<target>` is still untouched; revert `<source>` back to Junction cleanly.
                    if fs::rename(&source, &restore_staging).is_ok() {
                        let _ = create_junction(&source, &target);
                        let _ = remove_path_cleanly(&restore_staging);
                        let _ =
                            store.transition_state(&entry.id, JunctionState::Active, None, now_ms);
                    }
                    return Err(err);
                }
            };

            let detail = format!(
                "restored cross-volume Junction '{}' back to '{}' from '{}' (files={}, bytes={}, sha256_root={})",
                entry.id,
                entry.source_path,
                entry.target_path,
                restored_tree.file_count,
                restored_tree.logical_bytes,
                restored_tree.sha256_root
            );
            let audit = NewAuditLog::success(
                AuditActionType::JunctionRestore,
                &entry.source_path,
                detail,
                0,
            )
            .with_created_at(now_ms);

            let audit_log_id = match store.commit_state_with_audit(
                &entry.id,
                JunctionState::Restored,
                Some(restored_tree.physical_bytes),
                Some(&restored_tree.sha256_root),
                now_ms,
                &audit,
            ) {
                Ok(aid) => aid,
                Err(db_err) => {
                    if fs::rename(&source, &restore_staging).is_ok() {
                        let _ = create_junction(&source, &target);
                        let _ = remove_path_cleanly(&restore_staging);
                        let _ =
                            store.transition_state(&entry.id, JunctionState::Active, None, now_ms);
                    }
                    return Err(db_err);
                }
            };

            // DB committed and `<source>` verified; now remove `<target>` and surface any
            // cleanup failure via `warnings` instead of swallowing it silently.
            let mut warnings = Vec::new();
            if let Err(clean_err) = remove_path_cleanly(&target) {
                warnings.push(format!(
                    "已将 '{}' 完整校验迁回并提交台账，但清理旧目标 '{}' 失败（请手动删除）：{}",
                    source.display(),
                    target.display(),
                    clean_err
                ));
            }

            let updated =
                store
                    .get(&entry.id)?
                    .ok_or_else(|| ActionError::JunctionLedgerNotFound {
                        id: entry.id.clone(),
                    })?;
            Ok(JunctionRestoreReport {
                entry: updated,
                file_count: restored_tree.file_count,
                dir_count: restored_tree.dir_count,
                logical_bytes: restored_tree.logical_bytes,
                sha256_root: restored_tree.sha256_root,
                was_cross_volume: true,
                restored_at_ms: now_ms,
                audit_log_id,
                warnings,
            })
        } else {
            // REV-R1-031: Persist transitional `rolling_back` state BEFORE removing Junction.
            store.transition_state(
                &entry.id,
                JunctionState::RollingBack,
                Some(&live_tree.sha256_root),
                now_ms,
            )?;

            // Same-volume fast atomic restore: remove Junction and rename `<target>` -> `<source>`.
            if let Err(err) = remove_junction(&source) {
                let _ = store.transition_state(&entry.id, JunctionState::Active, None, now_ms);
                return Err(err);
            }
            if let Err(rename_err) = fs::rename(&target, &source) {
                let _ = create_junction(&source, &target);
                let _ = store.transition_state(&entry.id, JunctionState::Active, None, now_ms);
                return Err(ActionError::Io(rename_err));
            }

            let restored_tree = match compute_sha256_tree(&source).and_then(|tree| {
                verify_sha256_trees(&target, &source, &live_tree, &tree)?;
                Ok(tree)
            }) {
                Ok(tree) => tree,
                Err(verify_err) => {
                    if fs::rename(&source, &target).is_ok() {
                        let _ = create_junction(&source, &target);
                        let _ =
                            store.transition_state(&entry.id, JunctionState::Active, None, now_ms);
                    }
                    return Err(verify_err);
                }
            };

            let detail = format!(
                "restored same-volume Junction '{}' back to '{}' from '{}' (files={}, bytes={}, sha256_root={})",
                entry.id,
                entry.source_path,
                entry.target_path,
                restored_tree.file_count,
                restored_tree.logical_bytes,
                restored_tree.sha256_root
            );
            let audit = NewAuditLog::success(
                AuditActionType::JunctionRestore,
                &entry.source_path,
                detail,
                0,
            )
            .with_created_at(now_ms);

            let audit_log_id = match store.commit_state_with_audit(
                &entry.id,
                JunctionState::Restored,
                Some(restored_tree.physical_bytes),
                Some(&restored_tree.sha256_root),
                now_ms,
                &audit,
            ) {
                Ok(aid) => aid,
                Err(db_err) => {
                    if fs::rename(&source, &target).is_ok() {
                        let _ = create_junction(&source, &target);
                        let _ =
                            store.transition_state(&entry.id, JunctionState::Active, None, now_ms);
                    }
                    return Err(db_err);
                }
            };

            let updated =
                store
                    .get(&entry.id)?
                    .ok_or_else(|| ActionError::JunctionLedgerNotFound {
                        id: entry.id.clone(),
                    })?;
            Ok(JunctionRestoreReport {
                entry: updated,
                file_count: restored_tree.file_count,
                dir_count: restored_tree.dir_count,
                logical_bytes: restored_tree.logical_bytes,
                sha256_root: restored_tree.sha256_root,
                was_cross_volume: false,
                restored_at_ms: now_ms,
                audit_log_id,
                warnings: Vec::new(),
            })
        }
    }

    /// Drives a transaction forward from its persisted `junction_ledger.state` (`preflight`,
    /// `copying`, `verified`, or `swapped`) all the way to `active`, executing automatic Step 6
    /// rollback on any runtime error or cooperative cancellation before Step 4 (`swapping`).
    #[allow(clippy::too_many_arguments)]
    fn execute_from_state_with_progress<F, P>(
        &self,
        store: &mut JunctionStore,
        id: &str,
        options: &JunctionMigrateOptions,
        measured_stats: Option<SourceMeasureStats>,
        cancel: Option<&CancelToken>,
        hook: &mut F,
        on_progress: &mut P,
    ) -> Result<JunctionMigrateReport, ActionError>
    where
        F: FnMut(JunctionHookPoint) -> JunctionHookAction,
        P: FnMut(ActionProgress),
    {
        let mut entry = store
            .get(id)?
            .ok_or_else(|| ActionError::JunctionLedgerNotFound { id: id.to_string() })?;
        let now_ms = options.now_ms.unwrap_or_else(current_epoch_ms);
        let source = PathBuf::from(&entry.source_path);
        let target = PathBuf::from(&entry.target_path);
        let staging = junction_staging_path(&target)?;
        let backup = junction_backup_path(&source)?;

        let mut just_verified_in_this_call = false;
        let mut just_swapped_in_this_call = false;

        // ---- Step 2 (`copying`) & Step 3 (`verified`) ----
        if matches!(
            entry.state,
            JunctionState::Preflight | JunctionState::Copying
        ) {
            let expected_stats = match measured_stats {
                Some(s) => s,
                None => measure_junction_source_tree(&source).unwrap_or(SourceMeasureStats {
                    physical_bytes: entry.size_bytes,
                    logical_bytes: entry.size_bytes,
                    file_count: 0,
                    dir_count: 1,
                }),
            };

            if cancel.is_some_and(CancelToken::is_cancelled) {
                on_progress(ActionProgress {
                    phase: "rolling_back".to_string(),
                    phase_label: "正在安全回滚并清理临时暂存".to_string(),
                    files_done: 0,
                    files_total: Some(expected_stats.file_count),
                    bytes_done: 0,
                    bytes_total: Some(expected_stats.logical_bytes),
                    percent: None,
                    cancellable: false,
                    current_item: None,
                });
                let _ = rollback_entry_on_disk(
                    self.guard,
                    store,
                    &entry.id,
                    "user cancelled before copying",
                    now_ms,
                );
                on_progress(ActionProgress {
                    phase: "cancelled".to_string(),
                    phase_label: "已取消搬家并安全回滚，原目录保持完整".to_string(),
                    files_done: 0,
                    files_total: Some(expected_stats.file_count),
                    bytes_done: 0,
                    bytes_total: Some(expected_stats.logical_bytes),
                    percent: None,
                    cancellable: false,
                    current_item: None,
                });
                return Err(ActionError::Cancelled {
                    phase: "preflight".to_string(),
                    message: "已取消搬家并安全回滚，原目录保持完整".to_string(),
                });
            }

            // Re-validate source is still unlocked & target still has headroom when resuming.
            if let Err(err) = self
                .lock_inspector
                .inspect_path(&source, &options.lock_options)
                .and_then(|r| r.ensure_unlocked())
            {
                let _ = rollback_entry_on_disk(
                    self.guard,
                    store,
                    &entry.id,
                    &format!("lock check blocked before copying: {err}"),
                    now_ms,
                );
                return Err(err);
            }

            store.transition_state(&entry.id, JunctionState::Copying, None, now_ms)?;
            entry.state = JunctionState::Copying;

            on_progress(ActionProgress {
                phase: "copying".to_string(),
                phase_label: "2/6 流式复制文件至目标盘暂存目录".to_string(),
                files_done: 0,
                files_total: Some(expected_stats.file_count),
                bytes_done: 0,
                bytes_total: Some(expected_stats.logical_bytes),
                percent: Some(0),
                cancellable: true,
                current_item: None,
            });

            let copy_res: Result<(), ActionError> = (|| {
                if path_exists_symlink(&staging)? {
                    remove_path_cleanly(&staging)?;
                }
                if let Some(parent) = staging.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
                copy_dir_streaming_no_reparse_with_progress_and_cancel(
                    &source,
                    &staging,
                    expected_stats.file_count,
                    expected_stats.logical_bytes,
                    cancel,
                    on_progress,
                )
            })();

            if let Err(err) = copy_res {
                let is_cancelled = matches!(err, ActionError::Cancelled { .. });
                if is_cancelled {
                    on_progress(ActionProgress {
                        phase: "rolling_back".to_string(),
                        phase_label: "正在安全回滚并清理目标盘暂存目录".to_string(),
                        files_done: 0,
                        files_total: Some(expected_stats.file_count),
                        bytes_done: 0,
                        bytes_total: Some(expected_stats.logical_bytes),
                        percent: None,
                        cancellable: false,
                        current_item: None,
                    });
                }
                let cause = if is_cancelled {
                    "user cancelled during copying".to_string()
                } else {
                    format!("step 2 (copying) failed: {err}")
                };
                let _ = rollback_entry_on_disk(self.guard, store, &entry.id, &cause, now_ms);
                if is_cancelled {
                    on_progress(ActionProgress {
                        phase: "cancelled".to_string(),
                        phase_label: "已取消搬家并清理暂存，原目录保持完整".to_string(),
                        files_done: 0,
                        files_total: Some(expected_stats.file_count),
                        bytes_done: 0,
                        bytes_total: Some(expected_stats.logical_bytes),
                        percent: None,
                        cancellable: false,
                        current_item: None,
                    });
                }
                return Err(err);
            }

            if let Some(hook_err) = eval_hook(
                hook(JunctionHookPoint::AfterCopying),
                self.guard,
                store,
                &entry.id,
                now_ms,
            )? {
                return Err(hook_err);
            }

            // Step 3: independent SHA-256 verification tree over BOTH `<source>` and `<staging>`.
            let verify_total_files = expected_stats.file_count.saturating_mul(2);
            let verify_total_bytes = expected_stats.logical_bytes.saturating_mul(2);
            on_progress(ActionProgress {
                phase: "verifying_sha256".to_string(),
                phase_label: "3/6 校验源目录与目标暂存的 SHA-256 完整性".to_string(),
                files_done: 0,
                files_total: Some(verify_total_files),
                bytes_done: 0,
                bytes_total: Some(verify_total_bytes),
                percent: Some(0),
                cancellable: true,
                current_item: None,
            });

            let verify_res: Result<Sha256TreeManifest, ActionError> = (|| {
                let mut verified_files = 0u64;
                let mut verified_bytes = 0u64;
                let src_tree = compute_sha256_tree_with_progress_and_cancel(
                    &source,
                    false,
                    cancel,
                    &mut |inc_files, inc_bytes, item| {
                        verified_files = verified_files.saturating_add(inc_files);
                        verified_bytes = verified_bytes.saturating_add(inc_bytes);
                        let pct = compute_percent(
                            verified_bytes,
                            verify_total_bytes,
                            verified_files,
                            verify_total_files,
                        );
                        on_progress(ActionProgress {
                            phase: "verifying_sha256".to_string(),
                            phase_label: "3/6 校验源目录与目标暂存的 SHA-256 完整性".to_string(),
                            files_done: verified_files,
                            files_total: Some(verify_total_files),
                            bytes_done: verified_bytes,
                            bytes_total: Some(verify_total_bytes),
                            percent: pct,
                            cancellable: true,
                            current_item: item,
                        });
                    },
                )?;
                let staging_tree = compute_sha256_tree_with_progress_and_cancel(
                    &staging,
                    false,
                    cancel,
                    &mut |inc_files, inc_bytes, item| {
                        verified_files = verified_files.saturating_add(inc_files);
                        verified_bytes = verified_bytes.saturating_add(inc_bytes);
                        let pct = compute_percent(
                            verified_bytes,
                            verify_total_bytes,
                            verified_files,
                            verify_total_files,
                        );
                        on_progress(ActionProgress {
                            phase: "verifying_sha256".to_string(),
                            phase_label: "3/6 校验源目录与目标暂存的 SHA-256 完整性".to_string(),
                            files_done: verified_files,
                            files_total: Some(verify_total_files),
                            bytes_done: verified_bytes,
                            bytes_total: Some(verify_total_bytes),
                            percent: pct,
                            cancellable: true,
                            current_item: item,
                        });
                    },
                )?;
                verify_sha256_trees(&source, &staging, &src_tree, &staging_tree)?;
                Ok(src_tree)
            })();

            let verified_tree = match verify_res {
                Ok(t) => t,
                Err(err) => {
                    let is_cancelled = matches!(err, ActionError::Cancelled { .. });
                    if is_cancelled {
                        on_progress(ActionProgress {
                            phase: "rolling_back".to_string(),
                            phase_label: "正在安全回滚并清理目标盘暂存目录".to_string(),
                            files_done: 0,
                            files_total: Some(expected_stats.file_count),
                            bytes_done: 0,
                            bytes_total: Some(expected_stats.logical_bytes),
                            percent: None,
                            cancellable: false,
                            current_item: None,
                        });
                    }
                    let cause = if is_cancelled {
                        "user cancelled during verifying_sha256".to_string()
                    } else {
                        format!("step 3 (SHA-256 verification) failed: {err}")
                    };
                    let _ = rollback_entry_on_disk(self.guard, store, &entry.id, &cause, now_ms);
                    if is_cancelled {
                        on_progress(ActionProgress {
                            phase: "cancelled".to_string(),
                            phase_label: "已取消搬家并清理暂存，原目录保持完整".to_string(),
                            files_done: 0,
                            files_total: Some(expected_stats.file_count),
                            bytes_done: 0,
                            bytes_total: Some(expected_stats.logical_bytes),
                            percent: None,
                            cancellable: false,
                            current_item: None,
                        });
                    }
                    return Err(err);
                }
            };

            store.transition_state(
                &entry.id,
                JunctionState::Verified,
                Some(&verified_tree.sha256_root),
                now_ms,
            )?;
            entry.state = JunctionState::Verified;
            entry.sha256_root = Some(verified_tree.sha256_root);
            just_verified_in_this_call = true;

            if let Some(hook_err) = eval_hook(
                hook(JunctionHookPoint::AfterVerified),
                self.guard,
                store,
                &entry.id,
                now_ms,
            )? {
                return Err(hook_err);
            }

            // Final safe cancellation boundary BEFORE entering non-cancellable Step 4 (`swapping`).
            if cancel.is_some_and(CancelToken::is_cancelled) {
                on_progress(ActionProgress {
                    phase: "rolling_back".to_string(),
                    phase_label: "正在安全回滚并清理目标盘暂存目录".to_string(),
                    files_done: expected_stats.file_count,
                    files_total: Some(expected_stats.file_count),
                    bytes_done: expected_stats.logical_bytes,
                    bytes_total: Some(expected_stats.logical_bytes),
                    percent: None,
                    cancellable: false,
                    current_item: None,
                });
                let _ = rollback_entry_on_disk(
                    self.guard,
                    store,
                    &entry.id,
                    "user cancelled before atomic swap",
                    now_ms,
                );
                on_progress(ActionProgress {
                    phase: "cancelled".to_string(),
                    phase_label: "已取消搬家并清理暂存，原目录保持完整".to_string(),
                    files_done: 0,
                    files_total: Some(expected_stats.file_count),
                    bytes_done: 0,
                    bytes_total: Some(expected_stats.logical_bytes),
                    percent: None,
                    cancellable: false,
                    current_item: None,
                });
                return Err(ActionError::Cancelled {
                    phase: "verifying_sha256".to_string(),
                    message: "搬家在切换前已取消并清理暂存，原目录保持完整".to_string(),
                });
            }
        }

        // ---- Step 4 (`swapped`, NON-CANCELLABLE ATOMIC SEGMENT) ----
        if entry.state == JunctionState::Verified {
            on_progress(ActionProgress {
                phase: "swapping".to_string(),
                phase_label: "4/6 正在执行原子切换与创建 NTFS Junction（不可中断）".to_string(),
                files_done: 0,
                files_total: None,
                bytes_done: entry.size_bytes,
                bytes_total: Some(entry.size_bytes),
                percent: None,
                cancellable: false,
                current_item: Some(entry.source_path.clone()),
            });
            let expected_hash =
                entry
                    .sha256_root
                    .clone()
                    .ok_or_else(|| ActionError::CorruptedData {
                        message: format!(
                            "junction_ledger '{}' in 'verified' state is missing sha256_root",
                            entry.id
                        ),
                    })?;

            // Sub-step 4a: ensure `<target>` exists by verifying & renaming `<staging>` -> `<target>`
            // (idempotent if resuming after a crash right after 4a, and safely replaces a
            // user-created pre-existing empty real directory at `<target>`).
            let target_exists = path_exists_symlink(&target)?;
            let staging_exists = path_exists_symlink(&staging)?;
            let live_junction_already_intact = target_exists
                && is_junction(&source).unwrap_or(false)
                && verify_junction_points_to(&source, &target).is_ok();

            if live_junction_already_intact {
                // REV-R1-026: If a crash happened right after Step 4c (Junction already live at
                // `<source>` pointing to `<target>`, before `Swapped` was persisted), an app may
                // have legitimately written new files through `<source>` into `<target>`.
                // NEVER auto-rollback and delete `<target>`! Transition to `Swapped` so Step 5
                // handles evolved live content safely.
                store.transition_state(&entry.id, JunctionState::Swapped, None, now_ms)?;
                entry.state = JunctionState::Swapped;
            } else if !target_exists || staging_exists {
                if !staging_exists {
                    let err = ActionError::JunctionVerificationFailed {
                        source: source.clone(),
                        target: staging.clone(),
                        reason: "staging directory missing before Step 4 swap".to_string(),
                    };
                    let _ = rollback_entry_on_disk(
                        self.guard,
                        store,
                        &entry.id,
                        &format!("step 4a staging missing: {err}"),
                        now_ms,
                    );
                    return Err(err);
                }

                // If `<target>` already exists while `<staging>` is still waiting to be placed,
                // only a real, non-reparse, STILL-EMPTY directory may be replaced. Any file,
                // reparse point, or newly populated directory aborts without touching `<target>`.
                let replacing_empty_target = if target_exists {
                    match is_real_empty_directory(&target) {
                        Ok(true) => true,
                        Ok(false) => {
                            let err = ActionError::JunctionTargetOccupied {
                                path: target.clone(),
                            };
                            let _ = rollback_entry_on_disk(
                                self.guard,
                                store,
                                &entry.id,
                                &format!("step 4a target occupied before swap: {err}"),
                                now_ms,
                            );
                            return Err(err);
                        }
                        Err(err) => {
                            let _ = rollback_entry_on_disk(
                                self.guard,
                                store,
                                &entry.id,
                                &format!("step 4a target inspect failed: {err}"),
                                now_ms,
                            );
                            return Err(err);
                        }
                    }
                } else {
                    false
                };

                // Re-verify staging against persisted `sha256_root` on crash resume (skip redundant
                // double-hash when Step 3 just verified `<staging>` in the same run).
                if !just_verified_in_this_call {
                    let staging_tree = match compute_sha256_tree(&staging) {
                        Ok(t) => t,
                        Err(err) => {
                            let _ = rollback_entry_on_disk(
                                self.guard,
                                store,
                                &entry.id,
                                &format!("step 4a staging inspect failed: {err}"),
                                now_ms,
                            );
                            return Err(err);
                        }
                    };
                    if staging_tree.sha256_root != expected_hash {
                        let err = ActionError::JunctionVerificationFailed {
                            source: source.clone(),
                            target: staging.clone(),
                            reason: format!(
                                "staging sha256_root mismatch before swap (expected {expected_hash}, got {})",
                                staging_tree.sha256_root
                            ),
                        };
                        let _ = rollback_entry_on_disk(
                            self.guard,
                            store,
                            &entry.id,
                            &format!("step 4a sha256 mismatch: {err}"),
                            now_ms,
                        );
                        return Err(err);
                    }
                }

                if replacing_empty_target {
                    // Use OS-empty-only `fs::remove_dir` (NEVER `remove_dir_all`) so Windows
                    // refuses if another process created a file inside `<target>` after our check.
                    if let Err(err) = fs::remove_dir(&target) {
                        let mapped = if err.kind() == io::ErrorKind::DirectoryNotEmpty
                            || err.raw_os_error() == Some(145)
                        {
                            ActionError::JunctionTargetOccupied {
                                path: target.clone(),
                            }
                        } else {
                            ActionError::Io(err)
                        };
                        let _ = rollback_entry_on_disk(
                            self.guard,
                            store,
                            &entry.id,
                            &format!("step 4a remove empty target before swap failed: {mapped}"),
                            now_ms,
                        );
                        return Err(mapped);
                    }
                }

                if let Err(err) = fs::rename(&staging, &target) {
                    if replacing_empty_target {
                        let _ = fs::create_dir(&target);
                    }
                    let _ = rollback_entry_on_disk(
                        self.guard,
                        store,
                        &entry.id,
                        &format!("step 4a rename staging->target failed: {err}"),
                        now_ms,
                    );
                    return Err(ActionError::Io(err));
                }
            } else {
                // Resuming after a crash between 4a and 4b/4c (no live Junction yet and staging
                // was already renamed into target): confirm `<target>` still matches `sha256_root`.
                let target_tree = match compute_sha256_tree(&target) {
                    Ok(t) => t,
                    Err(err) => {
                        let _ = rollback_entry_on_disk(
                            self.guard,
                            store,
                            &entry.id,
                            &format!("step 4a target inspect failed: {err}"),
                            now_ms,
                        );
                        return Err(err);
                    }
                };
                if target_tree.sha256_root != expected_hash {
                    let err = ActionError::JunctionVerificationFailed {
                        source: source.clone(),
                        target: target.clone(),
                        reason: format!(
                            "target sha256_root mismatch during Step 4 resume (expected {expected_hash}, got {})",
                            target_tree.sha256_root
                        ),
                    };
                    let _ = rollback_entry_on_disk(
                        self.guard,
                        store,
                        &entry.id,
                        &format!("step 4a target sha256 mismatch: {err}"),
                        now_ms,
                    );
                    return Err(err);
                }
            }

            if entry.state == JunctionState::Verified {
                if let Some(hook_err) = eval_hook(
                    hook(JunctionHookPoint::AfterStagingRenamedToTarget),
                    self.guard,
                    store,
                    &entry.id,
                    now_ms,
                )? {
                    return Err(hook_err);
                }

                // Sub-step 4b: atomically rename `<source>` -> `<source>.diskpulse_bak`
                // (idempotent if resuming after a crash right after 4b!).
                let backup_exists = path_exists_symlink(&backup)?;
                if !backup_exists {
                    if !just_verified_in_this_call {
                        let lock_report = self
                            .lock_inspector
                            .inspect_path(&source, &options.lock_options)?;
                        if let Err(err) = lock_report.ensure_unlocked() {
                            store.append_audit_best_effort(
                                &NewAuditLog::failure(
                                    AuditActionType::LockCheckBlocked,
                                    &entry.source_path,
                                    err.to_string(),
                                )
                                .with_created_at(now_ms),
                            );
                            let _ = rollback_entry_on_disk(
                                self.guard,
                                store,
                                &entry.id,
                                &format!("step 4b source locked before rename: {err}"),
                                now_ms,
                            );
                            return Err(err);
                        }
                    }
                    if let Err(err) = fs::rename(&source, &backup) {
                        let _ = rollback_entry_on_disk(
                            self.guard,
                            store,
                            &entry.id,
                            &format!("step 4b rename source->backup failed: {err}"),
                            now_ms,
                        );
                        return Err(ActionError::Io(err));
                    }
                }

                // Re-verify `<backup>` matches `expected_hash` before creating Junction or deleting
                // backup in Step 5b (closes Step 3 -> Step 4b and Verified-Resume TOCTOU windows).
                let backup_tree = match compute_sha256_tree(&backup) {
                    Ok(t) => t,
                    Err(err) => {
                        let _ = rollback_entry_on_disk(
                            self.guard,
                            store,
                            &entry.id,
                            &format!("step 4b backup inspect failed: {err}"),
                            now_ms,
                        );
                        return Err(err);
                    }
                };
                if backup_tree.sha256_root != expected_hash {
                    let err = ActionError::JunctionVerificationFailed {
                        source: source.clone(),
                        target: target.clone(),
                        reason: format!(
                            "source changed after Step 3 verification before swap (expected {expected_hash}, observed {}); aborted and rolled back to preserve new writes",
                            backup_tree.sha256_root
                        ),
                    };
                    let _ = rollback_entry_on_disk(
                        self.guard,
                        store,
                        &entry.id,
                        &format!("step 4b source TOCTOU mismatch: {err}"),
                        now_ms,
                    );
                    return Err(err);
                }

                if let Some(hook_err) = eval_hook(
                    hook(JunctionHookPoint::AfterSourceRenamedToBackup),
                    self.guard,
                    store,
                    &entry.id,
                    now_ms,
                )? {
                    return Err(hook_err);
                }

                // Sub-step 4c: create native NTFS Junction (`IO_REPARSE_TAG_MOUNT_POINT`) at `<source>`.
                let junction_already_ready = is_junction(&source).unwrap_or(false)
                    && verify_junction_points_to(&source, &target).is_ok();
                if !junction_already_ready {
                    if let Some(src_meta) = symlink_metadata_opt(&source)? {
                        if !is_metadata_reparse_point(&src_meta)
                            && src_meta.is_dir()
                            && is_dir_empty(&source)?
                        {
                            fs::remove_dir(&source)?;
                        }
                    }
                    if let Err(err) = create_junction(&source, &target) {
                        let _ = rollback_entry_on_disk(
                            self.guard,
                            store,
                            &entry.id,
                            &format!("step 4c FSCTL_SET_REPARSE_POINT failed: {err}"),
                            now_ms,
                        );
                        return Err(err);
                    }
                }

                if let Some(hook_err) = eval_hook(
                    hook(JunctionHookPoint::AfterJunctionCreated),
                    self.guard,
                    store,
                    &entry.id,
                    now_ms,
                )? {
                    return Err(hook_err);
                }

                store.transition_state(&entry.id, JunctionState::Swapped, None, now_ms)?;
                entry.state = JunctionState::Swapped;
                just_swapped_in_this_call = true;

                if let Some(hook_err) = eval_hook(
                    hook(JunctionHookPoint::AfterSwappedPersisted),
                    self.guard,
                    store,
                    &entry.id,
                    now_ms,
                )? {
                    return Err(hook_err);
                }
            }
        }

        // ---- Step 5 (`active`, NON-CANCELLABLE) ----
        if entry.state == JunctionState::Swapped {
            on_progress(ActionProgress {
                phase: "read_verify".to_string(),
                phase_label: "5/6 正在经由 Junction 复读验证数据完整性".to_string(),
                files_done: 0,
                files_total: None,
                bytes_done: entry.size_bytes,
                bytes_total: Some(entry.size_bytes),
                percent: None,
                cancellable: false,
                current_item: Some(entry.source_path.clone()),
            });
            let expected_hash =
                entry
                    .sha256_root
                    .clone()
                    .ok_or_else(|| ActionError::CorruptedData {
                        message: format!(
                            "junction_ledger '{}' in 'swapped' state is missing sha256_root",
                            entry.id
                        ),
                    })?;

            let backup_exists = path_exists_symlink(&backup)?;

            // REV-R1-026: Separate structural/readability failures from legitimate content evolution.
            // 1. If the Junction link is broken or `<target>` is missing/unreadable -> roll back
            //    to `.diskpulse_bak` when present.
            // 2. If the Junction validly points to `<target>` AND `<target>` is readable, NEVER
            //    auto-rollback and delete `<target>` on SHA-256 divergence (apps may have written
            //    new files through the live Junction after crash!). On explicit Resume with intact
            //    evolved files, promote `<target>` to `Active` and clean stale `.diskpulse_bak`.
            let link_and_read: Result<Sha256TreeManifest, ActionError> = (|| {
                verify_junction_points_to(&source, &target)?;
                compute_sha256_tree_following_root(&source)
            })();

            let live_tree = match link_and_read {
                Ok(t) => t,
                Err(err) => {
                    if backup_exists {
                        let _ = rollback_entry_on_disk(
                            self.guard,
                            store,
                            &entry.id,
                            &format!("step 5 junction/target unreadable: {err}"),
                            now_ms,
                        );
                    }
                    return Err(err);
                }
            };

            if backup_exists && live_tree.sha256_root != expected_hash {
                // Never destroy `<target>` via auto-rollback when the live Junction is healthy!
                let live_looks_empty_unexpectedly =
                    live_tree.file_count == 0 && entry.size_bytes > 0;
                if just_swapped_in_this_call || live_looks_empty_unexpectedly {
                    return Err(ActionError::JunctionVerificationFailed {
                        source: source.clone(),
                        target: target.clone(),
                        reason: format!(
                            "live Junction target diverged from pre-swap SHA-256 (expected {expected_hash}, got {}); refused destructive rollback to preserve target data",
                            live_tree.sha256_root
                        ),
                    });
                }
                // Explicit crash recovery Resume with healthy live Junction & evolved non-empty
                // target: preserve `<target>` (updating ledger hash) and continue to clean stale
                // `.diskpulse_bak` so user writes are never lost.
                store.transition_state(
                    &entry.id,
                    JunctionState::Swapped,
                    Some(&live_tree.sha256_root),
                    now_ms,
                )?;
                entry.sha256_root = Some(live_tree.sha256_root.clone());
            }

            if let Some(hook_err) = eval_hook(
                hook(JunctionHookPoint::AfterReadVerified),
                self.guard,
                store,
                &entry.id,
                now_ms,
            )? {
                return Err(hook_err);
            }

            // Step 5b: Junction read-through succeeded -> atomically rename `<source>.diskpulse_bak`
            // to `<source>.diskpulse_bak_deleting` BEFORE recursive deletion.
            on_progress(ActionProgress {
                phase: "cleanup_backup".to_string(),
                phase_label: "6/6 正在清理临时备份并写入搬家台账".to_string(),
                files_done: live_tree.file_count,
                files_total: Some(live_tree.file_count),
                bytes_done: live_tree.logical_bytes,
                bytes_total: Some(live_tree.logical_bytes),
                percent: Some(98),
                cancellable: false,
                current_item: None,
            });
            //
            // Why atomic rename first (P0 data-loss prevention):
            // 1. Once renamed, `.diskpulse_bak` no longer exists, so neither manual Rollback nor a
            //    later Resume (even after apps write new files through the live Junction) can ever
            //    roll back a half-deleted `.diskpulse_bak` over `<source>` and destroy `<target>`.
            // 2. If `remove_path_cleanly(&deleting_backup)` fails midway (e.g. antivirus handle),
            //    the ledger stays in `swapped` (honest accounting: no reclaimed bytes claimed yet),
            //    and resuming cleans `.diskpulse_bak_deleting` before committing `active`.
            let deleting_backup = junction_backup_deleting_path(&source)?;
            if path_exists_symlink(&backup)? {
                if path_exists_symlink(&deleting_backup)? {
                    remove_path_cleanly(&deleting_backup)?;
                }
                fs::rename(&backup, &deleting_backup)?;
            }
            if path_exists_symlink(&deleting_backup)? {
                remove_path_cleanly(&deleting_backup)?;
            }

            // Step 5c: `.diskpulse_bak` removed -> durably commit `active` + immutable `audit_logs`.
            let is_cross_volume = !paths_on_same_drive(&source, &target);
            let reclaimed_source_volume_bytes = if is_cross_volume { entry.size_bytes } else { 0 };

            let detail = format!(
                "completed 6-step Junction migration '{}' ('{}' -> '{}', cross_volume={}, files={}, bytes={}, sha256_root={})",
                entry.id,
                entry.source_path,
                entry.target_path,
                is_cross_volume,
                live_tree.file_count,
                live_tree.logical_bytes,
                live_tree.sha256_root
            );
            let audit = NewAuditLog::success(
                AuditActionType::JunctionMigrate,
                &entry.source_path,
                detail,
                reclaimed_source_volume_bytes,
            )
            .with_created_at(now_ms);

            let audit_log_id = store.commit_state_with_audit(
                &entry.id,
                JunctionState::Active,
                None,
                Some(&live_tree.sha256_root),
                now_ms,
                &audit,
            )?;

            let updated =
                store
                    .get(&entry.id)?
                    .ok_or_else(|| ActionError::JunctionLedgerNotFound {
                        id: entry.id.clone(),
                    })?;
            on_progress(ActionProgress {
                phase: "done".to_string(),
                phase_label: "无损搬家已完成".to_string(),
                files_done: live_tree.file_count,
                files_total: Some(live_tree.file_count),
                bytes_done: live_tree.logical_bytes,
                bytes_total: Some(live_tree.logical_bytes),
                percent: Some(100),
                cancellable: false,
                current_item: None,
            });
            return Ok(JunctionMigrateReport {
                entry: updated,
                file_count: live_tree.file_count,
                dir_count: live_tree.dir_count,
                logical_bytes: live_tree.logical_bytes,
                sha256_root: live_tree.sha256_root,
                reclaimed_source_volume_bytes,
                audit_log_id,
            });
        }

        Err(ActionError::InvalidJunctionState {
            id: entry.id,
            current_state: entry.state.as_str().to_string(),
            expected: "preflight|copying|verified|swapped",
        })
    }
}

fn eval_hook(
    action: JunctionHookAction,
    guard: &PathGuard,
    store: &mut JunctionStore,
    id: &str,
    now_ms: i64,
) -> Result<Option<ActionError>, ActionError> {
    match action {
        JunctionHookAction::Continue => Ok(None),
        JunctionHookAction::FailWithRollback(msg) => {
            let err = ActionError::Io(io::Error::other(msg.clone()));
            let _ = rollback_entry_on_disk(
                guard,
                store,
                id,
                &format!("injected runtime failure: {msg}"),
                now_ms,
            );
            Ok(Some(err))
        }
        JunctionHookAction::SimulateCrash(msg) => Ok(Some(ActionError::Io(io::Error::new(
            io::ErrorKind::Interrupted,
            format!("simulated abrupt crash: {msg}"),
        )))),
    }
}

/// Diagnoses an interrupted `junction_ledger` entry by inspecting on-disk artifacts.
fn diagnose_interrupted_entry(
    entry: &JunctionLedgerEntry,
) -> Result<InterruptedJunctionTask, ActionError> {
    let source = PathBuf::from(&entry.source_path);
    let target = PathBuf::from(&entry.target_path);
    let staging = junction_staging_path(&target)?;
    let backup = junction_backup_path(&source)?;

    let source_meta = symlink_metadata_opt(&source)?;
    let source_exists = source_meta.is_some();
    let source_is_junction = if source_exists {
        is_junction(&source).unwrap_or(false)
    } else {
        false
    };
    let source_junction_target = if source_is_junction {
        read_junction_target(&source)
            .ok()
            .map(|p| normalize_display_path(&p))
    } else {
        None
    };
    let backup_exists = path_exists_symlink(&backup)?;
    let target_exists = path_exists_symlink(&target)?;
    let staging_exists = path_exists_symlink(&staging)?;

    let disk_state = JunctionDiskSnapshot {
        source_exists,
        source_is_junction,
        source_junction_target,
        backup_exists,
        target_exists,
        staging_exists,
    };

    let (can_resume, can_rollback, recommended_action, reason) = match entry.state {
        JunctionState::Preflight | JunctionState::Copying => {
            let source_real_dir = source_meta
                .as_ref()
                .is_some_and(|m| m.is_dir() && !is_metadata_reparse_point(m));
            let reason = if staging_exists {
                "interrupted before swap; source is intact and temporary staging can be cleaned or restarted"
            } else {
                "interrupted before swap; source is intact"
            };
            (
                source_real_dir,
                source_real_dir,
                RecoveryStrategy::Rollback,
                reason.to_string(),
            )
        }
        JunctionState::Verified => {
            let has_hash = entry.sha256_root.is_some();
            let source_real_dir = source_meta
                .as_ref()
                .is_some_and(|m| m.is_dir() && !is_metadata_reparse_point(m));
            let valid_live_junction =
                source_is_junction && verify_junction_points_to(&source, &target).is_ok();
            let can_res = has_hash
                && ((staging_exists && source_real_dir)
                    || (target_exists
                        && (source_real_dir || backup_exists || valid_live_junction)));
            let can_rb = source_real_dir || backup_exists;
            let rec = if can_res {
                RecoveryStrategy::Resume
            } else {
                RecoveryStrategy::Rollback
            };
            let reason = if backup_exists {
                "interrupted mid-Step 4 after source was renamed to .diskpulse_bak; can finish Junction creation or restore .diskpulse_bak"
            } else if staging_exists {
                "interrupted after SHA-256 verification; verified staging ready to resume Step 4 or roll back"
            } else if target_exists {
                "interrupted mid-Step 4 after staging was renamed to target; can finish swap or clean target"
            } else {
                "staging artifact missing after verification; rollback recommended"
            };
            (can_res, can_rb, rec, reason.to_string())
        }
        JunctionState::Swapped => {
            let valid_link =
                source_is_junction && verify_junction_points_to(&source, &target).is_ok();
            let can_res = valid_link && target_exists && entry.sha256_root.is_some();
            let can_rb = backup_exists;
            let rec = if can_res {
                RecoveryStrategy::Resume
            } else {
                RecoveryStrategy::Rollback
            };
            let reason = if can_res && backup_exists {
                "Junction already active with .diskpulse_bak awaiting Step 5 verification & cleanup; resume recommended"
            } else if can_res {
                "Junction already active and .diskpulse_bak already removed; resume to finalize ledger & audit log"
            } else if backup_exists {
                "Junction link is incomplete or broken while .diskpulse_bak is intact; rollback recommended"
            } else {
                "Junction link broken and .diskpulse_bak missing; manual inspection required"
            };
            (can_res, can_rb, rec, reason.to_string())
        }
        JunctionState::RollingBack => {
            let source_real_dir = source_meta
                .as_ref()
                .is_some_and(|m| m.is_dir() && !is_metadata_reparse_point(m));
            let restore_staging = junction_restore_staging_path(&source)?;
            let restore_staging_exists = path_exists_symlink(&restore_staging)?;
            let live_junction_valid = source_is_junction
                && verify_junction_points_to(&source, &target).is_ok()
                && target_exists;
            let same_vol_live_junction =
                live_junction_valid && paths_on_same_drive(&source, &target);
            // P0-01: When an interrupted cross-volume restore (or rollback) left a live Junction
            // pointing at `<target>` alongside a stale staging/backup copy, verify `<target>` has
            // NOT evolved since the snapshot hash before allowing destructive rollback.
            let live_target_evolved =
                if live_junction_valid && (restore_staging_exists || backup_exists) {
                    match entry.sha256_root.as_deref() {
                        Some(expected_hash) => match compute_sha256_tree(&target) {
                            Ok(live_tree) => live_tree.sha256_root != expected_hash,
                            Err(_) => true,
                        },
                        None => true,
                    }
                } else {
                    false
                };
            let can_rb = !live_target_evolved
                && (backup_exists
                    || source_real_dir
                    || restore_staging_exists
                    || same_vol_live_junction
                    || (!source_exists && target_exists && paths_on_same_drive(&source, &target)));
            let reason = if live_target_evolved {
                "interrupted restore/rollback detected new writes or unreadable changes in live Junction target; automatic destructive rollback disabled to protect new data (manual reconciliation required)"
            } else {
                "interrupted during rollback or restore; completing recovery to restore original source state"
            };
            (
                false,
                can_rb,
                RecoveryStrategy::Rollback,
                reason.to_string(),
            )
        }
        JunctionState::Active | JunctionState::Restored => (
            false,
            false,
            RecoveryStrategy::Rollback,
            "entry is already settled".to_string(),
        ),
    };

    Ok(InterruptedJunctionTask {
        entry: entry.clone(),
        disk_state,
        can_resume,
        can_rollback,
        recommended_action,
        reason,
    })
}

/// Step 6 idempotent rollback executor: transitions `junction_ledger` to `rolling_back`,
/// safely restores `<source>` from `<source>.diskpulse_bak` if needed, cleans half-created
/// Junction / `<target>.diskpulse_staging` / `<target>` (only when the transaction actually
/// reached Step 4), commits `restored` + immutable audit log.
fn rollback_entry_on_disk(
    guard: &PathGuard,
    store: &mut JunctionStore,
    id: &str,
    cause: &str,
    now_ms: i64,
) -> Result<JunctionRollbackReport, ActionError> {
    let entry = store
        .get(id)?
        .ok_or_else(|| ActionError::JunctionLedgerNotFound { id: id.to_string() })?;
    let rolled_back_from = entry.state;

    let source = PathBuf::from(&entry.source_path);
    let target = PathBuf::from(&entry.target_path);

    // Re-validate stored paths lexically and on-disk against PathGuard before touching disk
    // (guards against tampered DB rows, 8.3 short names, and symlinked ancestor aliases).
    guard.validate_junction_pair_on_disk_paths(&source, &target)?;

    let staging = junction_staging_path(&target)?;
    let backup = junction_backup_path(&source)?;
    let restore_staging = junction_restore_staging_path(&source)?;

    // Also guard staging & backup paths against symlink/blacklist aliasing before any removal.
    if let Some(staging_str) = staging.to_str() {
        guard.ensure_junction_allowed(staging_str)?;
    }
    if let Some(backup_str) = backup.to_str() {
        guard.ensure_junction_allowed(backup_str)?;
    }
    if let Some(restore_staging_str) = restore_staging.to_str() {
        guard.ensure_junction_allowed(restore_staging_str)?;
    }

    // REV-R1-026 & P0-01: Before rolling back a live Junction (`Swapped`, post-4c `Verified`, or
    // interrupted `RollingBack` cross-volume restore), refuse destructive rollback whenever
    // `<target>` has evolved beyond `expected_hash` (or cannot be verified when a stale backup or
    // restore staging copy would otherwise overwrite `<source>` and delete `<target>`).
    if matches!(
        rolled_back_from,
        JunctionState::Swapped | JunctionState::Verified | JunctionState::RollingBack
    ) && is_junction(&source).unwrap_or(false)
        && verify_junction_points_to(&source, &target).is_ok()
    {
        let uses_staged_copy =
            path_exists_symlink(&backup)? || path_exists_symlink(&restore_staging)?;
        let same_vol_direct_rename = rolled_back_from == JunctionState::RollingBack
            && !uses_staged_copy
            && paths_on_same_drive(&source, &target);
        if !same_vol_direct_rename {
            match entry.sha256_root.as_deref() {
                Some(expected_hash) => match compute_sha256_tree(&target) {
                    Ok(live_target_tree) => {
                        if live_target_tree.sha256_root != expected_hash {
                            return Err(ActionError::JunctionRecoveryFailed {
                                id: entry.id,
                                state: rolled_back_from.as_str().to_string(),
                                reason: format!(
                                    "refusing destructive rollback because live Junction target '{}' has evolved since snapshot (expected {}, observed {}); preserving live target to prevent data loss",
                                    target.display(),
                                    expected_hash,
                                    live_target_tree.sha256_root
                                ),
                            });
                        }
                    }
                    Err(err)
                        if rolled_back_from == JunctionState::RollingBack && uses_staged_copy =>
                    {
                        return Err(ActionError::JunctionRecoveryFailed {
                            id: entry.id,
                            state: rolled_back_from.as_str().to_string(),
                            reason: format!(
                                "refusing destructive restore recovery because live Junction target '{}' could not be verified ({}); preserving both target and staging copy",
                                target.display(),
                                err
                            ),
                        });
                    }
                    Err(_) => {}
                },
                None if rolled_back_from == JunctionState::RollingBack && uses_staged_copy => {
                    return Err(ActionError::JunctionRecoveryFailed {
                        id: entry.id,
                        state: rolled_back_from.as_str().to_string(),
                        reason: format!(
                            "refusing destructive restore recovery without recorded SHA-256 baseline while live Junction target '{}' exists; preserving both target and staging copy",
                            target.display()
                        ),
                    });
                }
                None => {}
            }
        }
    }

    // Persist `rolling_back` before mutating disk so even a crash mid-rollback is recoverable.
    if entry.state != JunctionState::RollingBack {
        store.transition_state(&entry.id, JunctionState::RollingBack, None, now_ms)?;
    }

    let mut cleaned_staging = false;
    let mut cleaned_target = false;
    let mut restored_backup = false;
    let mut removed_junction = false;

    // 1. Always safe to remove `<target>.diskpulse_staging`.
    //    Capture whether `<staging>` existed BEFORE cleanup: if the transaction was still in
    //    `Verified` and `<staging>` was still on disk, Step 4a (`staging -> target`) NEVER ran,
    //    so any directory currently at `<target>` belongs to someone else and MUST NOT be deleted!
    let staging_existed_before_cleanup = path_exists_symlink(&staging)?;
    if staging_existed_before_cleanup {
        remove_path_cleanly(&staging)?;
        cleaned_staging = true;
    }

    // 2. If `<source>.diskpulse_bak` exists, verify its integrity before touching a working
    //    Junction / `<target>`, then restore it to `<source>` carefully.
    if path_exists_symlink(&backup)? {
        if matches!(
            rolled_back_from,
            JunctionState::Swapped | JunctionState::RollingBack
        ) {
            if let Some(expected_hash) = entry.sha256_root.as_deref() {
                let backup_intact = compute_sha256_tree(&backup)
                    .map(|t| t.sha256_root == expected_hash)
                    .unwrap_or(false);
                if !backup_intact {
                    return Err(ActionError::JunctionRecoveryFailed {
                        id: entry.id,
                        state: JunctionState::RollingBack.as_str().to_string(),
                        reason: format!(
                            "refusing rollback because backup '{}' failed SHA-256 verification against '{}' (preserving live Junction & target '{}')",
                            backup.display(),
                            expected_hash,
                            target.display()
                        ),
                    });
                }
            }
        }
        if let Some(src_meta) = symlink_metadata_opt(&source)? {
            if is_metadata_reparse_point(&src_meta) && is_junction(&source).unwrap_or(false) {
                remove_junction(&source)?;
                removed_junction = true;
            } else if src_meta.is_dir() && is_dir_empty(&source)? {
                // Half-created empty directory from `create_junction` before `DeviceIoControl`.
                fs::remove_dir(&source)?;
            } else {
                return Err(ActionError::JunctionRecoveryFailed {
                    id: entry.id,
                    state: JunctionState::RollingBack.as_str().to_string(),
                    reason: format!(
                        "refusing to overwrite non-empty path at '{}' while '{}' exists",
                        source.display(),
                        backup.display()
                    ),
                });
            }
        }
        fs::rename(&backup, &source)?;
        restored_backup = true;
    } else if rolled_back_from == JunctionState::RollingBack {
        // REV-R1-031: Recover from an interrupted `JunctionManager::restore` (cross-volume
        // `.diskpulse_restore_staging` or same-volume target rename).
        if path_exists_symlink(&restore_staging)? {
            if let Some(expected_hash) = entry.sha256_root.as_deref() {
                let staging_intact = compute_sha256_tree(&restore_staging)
                    .map(|t| t.sha256_root == expected_hash)
                    .unwrap_or(false);
                if !staging_intact {
                    return Err(ActionError::JunctionRecoveryFailed {
                        id: entry.id,
                        state: JunctionState::RollingBack.as_str().to_string(),
                        reason: format!(
                            "refusing restore recovery because staging '{}' failed SHA-256 verification against '{}' (preserving target '{}')",
                            restore_staging.display(),
                            expected_hash,
                            target.display()
                        ),
                    });
                }
            }
            if let Some(src_meta) = symlink_metadata_opt(&source)? {
                if is_metadata_reparse_point(&src_meta) && is_junction(&source).unwrap_or(false) {
                    remove_junction(&source)?;
                    removed_junction = true;
                    fs::rename(&restore_staging, &source)?;
                    restored_backup = true;
                } else if src_meta.is_dir() && !is_metadata_reparse_point(&src_meta) {
                    // `<source>` is already a real directory; clean leftover restore staging.
                    remove_path_cleanly(&restore_staging)?;
                    cleaned_staging = true;
                }
            } else {
                fs::rename(&restore_staging, &source)?;
                restored_backup = true;
            }
        } else if paths_on_same_drive(&source, &target) && path_exists_symlink(&target)? {
            if let Some(src_meta) = symlink_metadata_opt(&source)? {
                if is_metadata_reparse_point(&src_meta)
                    && is_junction(&source).unwrap_or(false)
                    && verify_junction_points_to(&source, &target).is_ok()
                {
                    remove_junction(&source)?;
                    removed_junction = true;
                    fs::rename(&target, &source)?;
                    restored_backup = true;
                }
            } else {
                fs::rename(&target, &source)?;
                restored_backup = true;
            }
        }
    }

    // 3. Verify `<source>` is now a real non-reparse directory BEFORE touching `<target>`!
    let src_real_ok = match symlink_metadata_opt(&source)? {
        Some(m) => m.is_dir() && !is_metadata_reparse_point(&m),
        None => false,
    };
    if !src_real_ok {
        return Err(ActionError::JunctionRecoveryFailed {
            id: entry.id,
            state: JunctionState::RollingBack.as_str().to_string(),
            reason: format!(
                "source '{}' is not a real directory and backup '{}' is absent; refusing to delete target '{}'",
                source.display(),
                backup.display(),
                target.display()
            ),
        });
    }

    // 4. Only clean `<target>` if this transaction had provably created `<target>` AND `<target>`
    //    cannot contain newer writes than what now resides at `<source>`:
    //    - `Preflight`/`Copying` never created `<target>`.
    //    - `Verified` with `staging_existed_before_cleanup == true` had NOT yet renamed `<staging>`
    //      to `<target>`, so an unrelated directory placed at `<target>` MUST NEVER be deleted!
    //    - `RollingBack` MUST always re-verify `<target>` against `entry.sha256_root` AND the
    //      restored `<source>` before deleting `<target>` (P0-01); if `<target>` diverged or
    //      cannot be verified, preserve BOTH copies and fail recovery for manual reconciliation.
    let target_exists_now = path_exists_symlink(&target)?;
    let safe_to_clean_target = if !target_exists_now
        || (staging_existed_before_cleanup && rolled_back_from == JunctionState::Verified)
    {
        false
    } else if rolled_back_from == JunctionState::RollingBack {
        let expected_hash = entry.sha256_root.as_deref().ok_or_else(|| {
                ActionError::JunctionRecoveryFailed {
                    id: entry.id.clone(),
                    state: JunctionState::RollingBack.as_str().to_string(),
                    reason: format!(
                        "refusing to delete target '{}' during RollingBack recovery without verified SHA-256 baseline; both '{}' and '{}' have been preserved",
                        target.display(),
                        source.display(),
                        target.display()
                    ),
                }
            })?;
        let target_tree = compute_sha256_tree(&target).map_err(|err| {
                ActionError::JunctionRecoveryFailed {
                    id: entry.id.clone(),
                    state: JunctionState::RollingBack.as_str().to_string(),
                    reason: format!(
                        "refusing to delete target '{}' because it could not be verified ({}); both '{}' and '{}' have been preserved",
                        target.display(),
                        err,
                        source.display(),
                        target.display()
                    ),
                }
            })?;
        let source_tree = compute_sha256_tree(&source).map_err(|err| {
                ActionError::JunctionRecoveryFailed {
                    id: entry.id.clone(),
                    state: JunctionState::RollingBack.as_str().to_string(),
                    reason: format!(
                        "refusing to delete target '{}' because restored source '{}' could not be verified ({}); both copies have been preserved",
                        target.display(),
                        source.display(),
                        err
                    ),
                }
            })?;
        if target_tree.sha256_root != expected_hash
            || target_tree.sha256_root != source_tree.sha256_root
        {
            return Err(ActionError::JunctionRecoveryFailed {
                    id: entry.id,
                    state: JunctionState::RollingBack.as_str().to_string(),
                    reason: format!(
                        "refusing to delete target '{}' because its content ({}) diverged from restored source '{}' ({}) or baseline ({}); both copies have been preserved for manual reconciliation",
                        target.display(),
                        target_tree.sha256_root,
                        source.display(),
                        source_tree.sha256_root,
                        expected_hash
                    ),
                });
        }
        true
    } else if restored_backup
        || removed_junction
        || matches!(rolled_back_from, JunctionState::Swapped)
    {
        entry.sha256_root.is_some()
    } else if matches!(rolled_back_from, JunctionState::Verified) {
        match entry.sha256_root.as_deref() {
            Some(expected_hash) => compute_sha256_tree(&target)
                .map(|t| t.sha256_root == expected_hash)
                .unwrap_or(false),
            None => false,
        }
    } else {
        false
    };

    if safe_to_clean_target {
        remove_path_cleanly(&target)?;
        cleaned_target = true;
    }

    let detail = format!(
        "rolled back Junction transaction '{}' from '{}' (cause: {}; restored_backup={}, removed_junction={}, cleaned_staging={}, cleaned_target={})",
        entry.id,
        rolled_back_from,
        cause,
        restored_backup,
        removed_junction,
        cleaned_staging,
        cleaned_target
    );
    let audit = NewAuditLog::success(
        AuditActionType::JunctionRollback,
        &entry.source_path,
        detail,
        0,
    )
    .with_created_at(now_ms);

    let audit_log_id = store.commit_state_with_audit(
        &entry.id,
        JunctionState::Restored,
        None,
        None,
        now_ms,
        &audit,
    )?;

    let updated = store
        .get(&entry.id)?
        .ok_or_else(|| ActionError::JunctionLedgerNotFound {
            id: entry.id.clone(),
        })?;
    Ok(JunctionRollbackReport {
        entry: updated,
        rolled_back_from,
        cleaned_staging,
        cleaned_target,
        restored_backup,
        removed_junction,
        audit_log_id,
    })
}

/// Computes a deterministic SHA-256 verification tree for a real directory `root`.
///
/// Rejects if `root` itself or any nested descendant is a reparse point (Junction / symlink).
pub fn compute_sha256_tree(root: &Path) -> Result<Sha256TreeManifest, ActionError> {
    compute_sha256_tree_inner(root, false)
}

/// Computes a deterministic SHA-256 verification tree by following `root` itself (e.g. reading
/// through an active NTFS Junction), while STILL rejecting any nested reparse points inside.
pub fn compute_sha256_tree_following_root(root: &Path) -> Result<Sha256TreeManifest, ActionError> {
    compute_sha256_tree_inner(root, true)
}

fn compute_sha256_tree_inner(
    root: &Path,
    allow_root_reparse: bool,
) -> Result<Sha256TreeManifest, ActionError> {
    compute_sha256_tree_with_progress_and_cancel(root, allow_root_reparse, None, &mut |_, _, _| {})
}

fn compute_sha256_tree_with_progress_and_cancel<F>(
    root: &Path,
    allow_root_reparse: bool,
    cancel: Option<&CancelToken>,
    on_delta: &mut F,
) -> Result<Sha256TreeManifest, ActionError>
where
    F: FnMut(u64, u64, Option<String>),
{
    if cancel.is_some_and(CancelToken::is_cancelled) {
        return Err(ActionError::Cancelled {
            phase: "verifying_sha256".to_string(),
            message: "搬家在 SHA-256 校验阶段已取消".to_string(),
        });
    }
    let root_meta = fs::symlink_metadata(root).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            ActionError::PathNotFound {
                path: root.to_path_buf(),
            }
        } else {
            ActionError::Io(err)
        }
    })?;

    if !allow_root_reparse && is_metadata_reparse_point(&root_meta) {
        return Err(ActionError::UnsupportedJunctionContent {
            path: root.to_path_buf(),
            reason: "directory root is already a reparse point".to_string(),
        });
    }

    let resolved_meta = if allow_root_reparse {
        fs::metadata(root)?
    } else {
        root_meta
    };
    if !resolved_meta.is_dir() {
        return Err(ActionError::UnsupportedJunctionContent {
            path: root.to_path_buf(),
            reason: "SHA-256 verification tree requires a directory".to_string(),
        });
    }

    let mut dirs = BTreeSet::new();
    let mut files = BTreeMap::new();
    let mut logical_bytes = 0u64;
    let mut physical_bytes = 0u64;
    let mut buf = vec![0u8; STREAM_COPY_BUFFER_BYTES];

    walk_hash_dir(
        root,
        "",
        &mut dirs,
        &mut files,
        &mut logical_bytes,
        &mut physical_bytes,
        &mut buf,
        cancel,
        on_delta,
    )?;

    let mut root_hasher = Sha256::new();
    root_hasher.update(SHA256_TREE_DOMAIN_HEADER);
    for rel_dir in &dirs {
        root_hasher.update(b"D\t");
        root_hasher.update(rel_dir.as_bytes());
        root_hasher.update(b"\n");
    }
    for (rel_file, digest) in &files {
        root_hasher.update(b"F\t");
        root_hasher.update(rel_file.as_bytes());
        root_hasher.update(b"\t");
        root_hasher.update(digest.logical_bytes.to_string().as_bytes());
        root_hasher.update(b"\t");
        root_hasher.update(digest.sha256_hex.as_bytes());
        root_hasher.update(b"\n");
    }
    let sha256_root = encode_hex_lower(&root_hasher.finalize());

    let dir_list: Vec<String> = dirs.into_iter().collect();
    let dir_count = 1u64.saturating_add(dir_list.len() as u64);
    let file_count = files.len() as u64;

    Ok(Sha256TreeManifest {
        sha256_root,
        file_count,
        dir_count,
        logical_bytes,
        physical_bytes,
        dirs: dir_list,
        files,
    })
}

#[allow(clippy::too_many_arguments)]
fn walk_hash_dir<F>(
    dir: &Path,
    rel_prefix: &str,
    dirs: &mut BTreeSet<String>,
    files: &mut BTreeMap<String, Sha256FileDigest>,
    logical_bytes: &mut u64,
    physical_bytes: &mut u64,
    buf: &mut [u8],
    cancel: Option<&CancelToken>,
    on_delta: &mut F,
) -> Result<(), ActionError>
where
    F: FnMut(u64, u64, Option<String>),
{
    if cancel.is_some_and(CancelToken::is_cancelled) {
        return Err(ActionError::Cancelled {
            phase: "verifying_sha256".to_string(),
            message: "搬家在 SHA-256 校验阶段已取消".to_string(),
        });
    }
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let name = entry.file_name().to_string_lossy().to_string();
        entries.push((name, entry.path()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, entry_path) in entries {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "verifying_sha256".to_string(),
                message: "搬家在 SHA-256 校验阶段已取消".to_string(),
            });
        }
        let meta = fs::symlink_metadata(&entry_path)?;
        if !is_reparse_entry_allowed(&entry_path, &meta, ReparseOperation::MigrationCopyAndHash) {
            return Err(ActionError::UnsupportedJunctionContent {
                path: entry_path,
                reason: "source directory contains a nested reparse point (Junction or symlink); refusing unsafe migration".to_string(),
            });
        }
        let rel = if rel_prefix.is_empty() {
            name
        } else {
            format!("{rel_prefix}/{name}")
        };

        if meta.is_file() {
            let logical = meta.len();
            let physical = physical_file_size(&entry_path, logical);
            let sha256_hex =
                hash_file_streaming_with_cancel(&entry_path, &rel, buf, cancel, on_delta)?;
            *logical_bytes = logical_bytes.saturating_add(logical);
            *physical_bytes = physical_bytes.saturating_add(physical);
            on_delta(1, 0, Some(rel.clone()));
            files.insert(
                rel.clone(),
                Sha256FileDigest {
                    relative_path: rel,
                    logical_bytes: logical,
                    physical_bytes: physical,
                    sha256_hex,
                },
            );
        } else if meta.is_dir() {
            dirs.insert(rel.clone());
            walk_hash_dir(
                &entry_path,
                &rel,
                dirs,
                files,
                logical_bytes,
                physical_bytes,
                buf,
                cancel,
                on_delta,
            )?;
        }
    }
    Ok(())
}

fn hash_file_streaming_with_cancel<F>(
    path: &Path,
    rel: &str,
    buf: &mut [u8],
    cancel: Option<&CancelToken>,
    on_delta: &mut F,
) -> Result<String, ActionError>
where
    F: FnMut(u64, u64, Option<String>),
{
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    loop {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "verifying_sha256".to_string(),
                message: "搬家在 SHA-256 校验阶段已取消".to_string(),
            });
        }
        let read = file.read(buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
        on_delta(0, read as u64, Some(rel.to_string()));
    }
    Ok(encode_hex_lower(&hasher.finalize()))
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Compares two [`Sha256TreeManifest`] instances and returns a pinpointed error on any mismatch.
pub fn verify_sha256_trees(
    source: &Path,
    target: &Path,
    expected: &Sha256TreeManifest,
    actual: &Sha256TreeManifest,
) -> Result<(), ActionError> {
    if expected.file_count != actual.file_count
        || expected.dir_count != actual.dir_count
        || expected.logical_bytes != actual.logical_bytes
        || expected.sha256_root != actual.sha256_root
    {
        let detail = describe_tree_mismatch(expected, actual);
        return Err(ActionError::JunctionVerificationFailed {
            source: source.to_path_buf(),
            target: target.to_path_buf(),
            reason: detail,
        });
    }
    Ok(())
}

fn describe_tree_mismatch(expected: &Sha256TreeManifest, actual: &Sha256TreeManifest) -> String {
    if expected.file_count != actual.file_count || expected.dir_count != actual.dir_count {
        return format!(
            "entry count mismatch (expected files={}, dirs={}, bytes={}; actual files={}, dirs={}, bytes={})",
            expected.file_count,
            expected.dir_count,
            expected.logical_bytes,
            actual.file_count,
            actual.dir_count,
            actual.logical_bytes
        );
    }
    for (rel, exp_file) in &expected.files {
        match actual.files.get(rel) {
            None => return format!("missing file '{rel}' in copied tree"),
            Some(act_file) if act_file.logical_bytes != exp_file.logical_bytes => {
                return format!(
                    "file size mismatch at '{rel}' (expected {} bytes, got {} bytes)",
                    exp_file.logical_bytes, act_file.logical_bytes
                );
            }
            Some(act_file) if act_file.sha256_hex != exp_file.sha256_hex => {
                return format!(
                    "SHA-256 content mismatch at '{rel}' (expected {}, got {})",
                    exp_file.sha256_hex, act_file.sha256_hex
                );
            }
            Some(_) => {}
        }
    }
    if expected.dirs != actual.dirs {
        return "subdirectory structure mismatch between source and target trees".to_string();
    }
    format!(
        "sha256_root mismatch (expected {}, got {})",
        expected.sha256_root, actual.sha256_root
    )
}

#[derive(Debug, Clone, Copy)]
struct SourceMeasureStats {
    physical_bytes: u64,
    logical_bytes: u64,
    file_count: u64,
    dir_count: u64,
}

fn measure_junction_source_tree(root: &Path) -> Result<SourceMeasureStats, ActionError> {
    let meta = fs::symlink_metadata(root).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            ActionError::PathNotFound {
                path: root.to_path_buf(),
            }
        } else {
            ActionError::Io(err)
        }
    })?;
    if is_metadata_reparse_point(&meta) {
        return Err(ActionError::UnsupportedJunctionContent {
            path: root.to_path_buf(),
            reason: "source directory is already a reparse point".to_string(),
        });
    }
    if !meta.is_dir() {
        return Err(ActionError::UnsupportedJunctionContent {
            path: root.to_path_buf(),
            reason: "NTFS Junction migration source must be a directory".to_string(),
        });
    }

    let mut stats = SourceMeasureStats {
        physical_bytes: 0,
        logical_bytes: 0,
        file_count: 0,
        dir_count: 1,
    };
    walk_measure_junction_dir(root, &mut stats)?;
    Ok(stats)
}

fn walk_measure_junction_dir(
    dir: &Path,
    stats: &mut SourceMeasureStats,
) -> Result<(), ActionError> {
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if !is_reparse_entry_allowed(&path, &meta, ReparseOperation::MigrationCopyAndHash) {
            return Err(ActionError::UnsupportedJunctionContent {
                path,
                reason: "source directory contains a nested reparse point (Junction or symlink); refusing unsafe migration".to_string(),
            });
        }
        if meta.is_file() {
            let logical = meta.len();
            let physical = physical_file_size(&path, logical);
            stats.file_count = stats.file_count.saturating_add(1);
            stats.logical_bytes = stats.logical_bytes.saturating_add(logical);
            stats.physical_bytes = stats.physical_bytes.saturating_add(physical);
        } else if meta.is_dir() {
            stats.dir_count = stats.dir_count.saturating_add(1);
            walk_measure_junction_dir(&path, stats)?;
        }
    }
    Ok(())
}

fn compute_percent(
    bytes_done: u64,
    bytes_total: u64,
    files_done: u64,
    files_total: u64,
) -> Option<u8> {
    if let Some(pct) = bytes_done.saturating_mul(100).checked_div(bytes_total) {
        return Some(pct.min(100) as u8);
    }
    files_done
        .saturating_mul(100)
        .checked_div(files_total)
        .map(|v| v.min(100) as u8)
}

fn copy_dir_streaming_no_reparse(src_dir: &Path, dst_dir: &Path) -> Result<(), ActionError> {
    let mut noop = |_| {};
    copy_dir_streaming_no_reparse_with_progress_and_cancel(src_dir, dst_dir, 0, 0, None, &mut noop)
}

fn copy_dir_streaming_no_reparse_with_progress_and_cancel<P>(
    src_dir: &Path,
    dst_dir: &Path,
    total_files: u64,
    total_bytes: u64,
    cancel: Option<&CancelToken>,
    on_progress: &mut P,
) -> Result<(), ActionError>
where
    P: FnMut(ActionProgress),
{
    let mut buf = vec![0u8; STREAM_COPY_BUFFER_BYTES];
    let mut files_done = 0u64;
    let mut bytes_done = 0u64;
    copy_dir_streaming_inner(
        src_dir,
        dst_dir,
        "",
        &mut buf,
        total_files,
        total_bytes,
        &mut files_done,
        &mut bytes_done,
        cancel,
        on_progress,
    )
}

#[allow(clippy::too_many_arguments)]
fn copy_dir_streaming_inner<P>(
    src_dir: &Path,
    dst_dir: &Path,
    rel_prefix: &str,
    buf: &mut [u8],
    total_files: u64,
    total_bytes: u64,
    files_done: &mut u64,
    bytes_done: &mut u64,
    cancel: Option<&CancelToken>,
    on_progress: &mut P,
) -> Result<(), ActionError>
where
    P: FnMut(ActionProgress),
{
    if cancel.is_some_and(CancelToken::is_cancelled) {
        return Err(ActionError::Cancelled {
            phase: "copying".to_string(),
            message: "搬家在复制阶段已取消，已清理目标暂存，原目录保持完整".to_string(),
        });
    }
    fs::create_dir_all(dst_dir)?;
    for entry_res in fs::read_dir(src_dir)? {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "copying".to_string(),
                message: "搬家在复制阶段已取消，已清理目标暂存，原目录保持完整".to_string(),
            });
        }
        let entry = entry_res?;
        let src_entry = entry.path();
        let meta = fs::symlink_metadata(&src_entry)?;
        if !is_reparse_entry_allowed(&src_entry, &meta, ReparseOperation::MigrationCopyAndHash) {
            return Err(ActionError::UnsupportedJunctionContent {
                path: src_entry,
                reason: "encountered nested reparse point during streaming copy".to_string(),
            });
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let rel = if rel_prefix.is_empty() {
            name
        } else {
            format!("{rel_prefix}/{name}")
        };
        let dst_entry = dst_dir.join(entry.file_name());
        if meta.is_file() {
            stream_copy_file(
                &src_entry,
                &dst_entry,
                &rel,
                &meta,
                buf,
                total_files,
                total_bytes,
                files_done,
                bytes_done,
                cancel,
                on_progress,
            )?;
            *files_done = files_done.saturating_add(1);
            on_progress(ActionProgress {
                phase: "copying".to_string(),
                phase_label: "2/6 流式复制文件至目标盘暂存目录".to_string(),
                files_done: *files_done,
                files_total: Some(total_files),
                bytes_done: *bytes_done,
                bytes_total: Some(total_bytes),
                percent: compute_percent(*bytes_done, total_bytes, *files_done, total_files),
                cancellable: true,
                current_item: Some(rel),
            });
        } else if meta.is_dir() {
            copy_dir_streaming_inner(
                &src_entry,
                &dst_entry,
                &rel,
                buf,
                total_files,
                total_bytes,
                files_done,
                bytes_done,
                cancel,
                on_progress,
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn stream_copy_file<P>(
    src: &Path,
    dst: &Path,
    rel: &str,
    src_meta: &fs::Metadata,
    buf: &mut [u8],
    total_files: u64,
    total_bytes: u64,
    files_done: &mut u64,
    bytes_done: &mut u64,
    cancel: Option<&CancelToken>,
    on_progress: &mut P,
) -> Result<(), ActionError>
where
    P: FnMut(ActionProgress),
{
    let mut reader = File::open(src)?;
    let mut writer = File::create(dst)?;
    loop {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "copying".to_string(),
                message: "搬家在复制阶段已取消，已清理目标暂存，原目录保持完整".to_string(),
            });
        }
        let n = reader.read(buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
        *bytes_done = bytes_done.saturating_add(n as u64);
        on_progress(ActionProgress {
            phase: "copying".to_string(),
            phase_label: "2/6 流式复制文件至目标盘暂存目录".to_string(),
            files_done: *files_done,
            files_total: Some(total_files),
            bytes_done: *bytes_done,
            bytes_total: Some(total_bytes),
            percent: compute_percent(*bytes_done, total_bytes, *files_done, total_files),
            cancellable: true,
            current_item: Some(rel.to_string()),
        });
    }
    writer.flush()?;
    drop(writer);

    if src_meta.permissions().readonly() {
        let mut perms = fs::metadata(dst)?.permissions();
        perms.set_readonly(true);
        fs::set_permissions(dst, perms)?;
    }
    Ok(())
}

/// Returns `Ok(true)` iff `path` exists as a real, non-reparse, empty directory.
fn is_real_empty_directory(path: &Path) -> Result<bool, ActionError> {
    let Some(meta) = symlink_metadata_opt(path)? else {
        return Ok(false);
    };
    if is_metadata_reparse_point(&meta) || !meta.is_dir() {
        return Ok(false);
    }
    is_dir_empty(path)
}

/// Ensures `target` is safe to receive a Junction migration: either absent on disk, or an
/// existing real (non-reparse) **empty** directory. Refuses non-empty directories, regular files,
/// or symlinks/Junctions to prevent overwriting user data.
fn ensure_junction_target_available(target: &Path) -> Result<(), ActionError> {
    let Some(meta) = symlink_metadata_opt(target)? else {
        return Ok(());
    };
    if is_metadata_reparse_point(&meta) || !meta.is_dir() || !is_dir_empty(target)? {
        return Err(ActionError::JunctionTargetOccupied {
            path: target.to_path_buf(),
        });
    }
    Ok(())
}

fn ensure_path_absent(path: &Path) -> Result<(), ActionError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(ActionError::JunctionTargetOccupied {
            path: path.to_path_buf(),
        }),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(ActionError::Io(err)),
    }
}

fn path_exists_symlink(path: &Path) -> Result<bool, ActionError> {
    Ok(symlink_metadata_opt(path)?.is_some())
}

fn symlink_metadata_opt(path: &Path) -> Result<Option<fs::Metadata>, ActionError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(ActionError::Io(err)),
    }
}

fn is_dir_empty(path: &Path) -> Result<bool, ActionError> {
    let mut iter = fs::read_dir(path)?;
    Ok(iter.next().transpose()?.is_none())
}

/// Verifies that `link_path` is an NTFS Junction whose resolved target matches `expected_target`.
pub fn verify_junction_points_to(
    link_path: &Path,
    expected_target: &Path,
) -> Result<(), ActionError> {
    if !is_junction(link_path)? {
        return Err(ActionError::JunctionIntegrityMismatch {
            source: link_path.to_path_buf(),
            expected_target: expected_target.to_path_buf(),
            reason: "source path is not an NTFS Junction (IO_REPARSE_TAG_MOUNT_POINT)".to_string(),
        });
    }

    let actual_target = read_junction_target(link_path)?;
    if paths_equivalent_on_windows(&actual_target, expected_target) {
        return Ok(());
    }

    Err(ActionError::JunctionIntegrityMismatch {
        source: link_path.to_path_buf(),
        expected_target: expected_target.to_path_buf(),
        reason: format!(
            "Junction points to '{}' instead of expected '{}'",
            actual_target.display(),
            expected_target.display()
        ),
    })
}

fn paths_equivalent_on_windows(a: &Path, b: &Path) -> bool {
    if let (Some(sa), Some(sb)) = (a.to_str(), b.to_str()) {
        if let (Ok(ca), Ok(cb)) = (canonicalize_action_path(sa), canonicalize_action_path(sb)) {
            if ca == cb {
                return true;
            }
        }
    }
    if let (Ok(ra), Ok(rb)) = (fs::canonicalize(a), fs::canonicalize(b)) {
        if let (Some(sa), Some(sb)) = (ra.to_str(), rb.to_str()) {
            if let (Ok(ca), Ok(cb)) = (canonicalize_action_path(sa), canonicalize_action_path(sb)) {
                return ca == cb;
            }
        }
        return ra == rb;
    }
    false
}

/// Creates a native Windows NTFS Junction (`IO_REPARSE_TAG_MOUNT_POINT`) at `link_path` pointing
/// to `target_path` via Win32 `DeviceIoControl(FSCTL_SET_REPARSE_POINT)`.
///
/// Requires `link_path` not to exist yet. Does NOT shell out to `mklink` and does NOT require
/// Administrator elevation on NTFS volumes.
pub fn create_junction(link_path: &Path, target_path: &Path) -> Result<(), ActionError> {
    #[cfg(windows)]
    {
        win_junction::create_junction_windows(link_path, target_path)
    }
    #[cfg(not(windows))]
    {
        let _ = (link_path, target_path);
        Err(ActionError::JunctionReparseFailed {
            operation: "FSCTL_SET_REPARSE_POINT",
            path: link_path.to_path_buf(),
            reason: "NTFS Junction creation is only supported on Windows".to_string(),
        })
    }
}

/// Reads the target path of an NTFS Junction (`IO_REPARSE_TAG_MOUNT_POINT`) via Win32
/// `DeviceIoControl(FSCTL_GET_REPARSE_POINT)`.
pub fn read_junction_target(link_path: &Path) -> Result<PathBuf, ActionError> {
    #[cfg(windows)]
    {
        win_junction::read_junction_target_windows(link_path)
    }
    #[cfg(not(windows))]
    {
        let _ = link_path;
        Err(ActionError::JunctionReparseFailed {
            operation: "FSCTL_GET_REPARSE_POINT",
            path: link_path.to_path_buf(),
            reason: "NTFS Junction inspection is only supported on Windows".to_string(),
        })
    }
}

/// Returns `true` iff `path` exists on disk as a directory reparse point tagged
/// `IO_REPARSE_TAG_MOUNT_POINT` (NTFS Junction).
pub fn is_junction(path: &Path) -> Result<bool, ActionError> {
    let Some(meta) = symlink_metadata_opt(path)? else {
        return Ok(false);
    };
    if !is_metadata_reparse_point(&meta) {
        return Ok(false);
    }
    #[cfg(windows)]
    {
        win_junction::is_mount_point_reparse_windows(path)
    }
    #[cfg(not(windows))]
    {
        Ok(false)
    }
}

/// Safely removes an NTFS Junction link WITHOUT touching or recursing into its target directory.
///
/// Refuses to remove regular directories that are not `IO_REPARSE_TAG_MOUNT_POINT`.
pub fn remove_junction(link_path: &Path) -> Result<(), ActionError> {
    if !is_junction(link_path)? {
        return Err(ActionError::JunctionReparseFailed {
            operation: "remove_junction",
            path: link_path.to_path_buf(),
            reason: "refusing to remove path because it is not an NTFS Junction".to_string(),
        });
    }
    #[cfg(windows)]
    {
        win_junction::remove_junction_windows(link_path)
    }
    #[cfg(not(windows))]
    {
        let _ = link_path;
        Err(ActionError::JunctionReparseFailed {
            operation: "remove_junction",
            path: link_path.to_path_buf(),
            reason: "NTFS Junction removal is only supported on Windows".to_string(),
        })
    }
}

fn row_to_junction_entry(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<JunctionLedgerEntry, ActionError>> {
    let id: String = row.get(0)?;
    let source_path: String = row.get(1)?;
    let target_path: String = row.get(2)?;
    let size_raw: i64 = row.get(3)?;
    let state_raw: String = row.get(4)?;
    let sha256_root: Option<String> = row.get(5)?;
    let created_at: i64 = row.get(6)?;
    let updated_at: i64 = row.get(7)?;

    Ok((|| {
        Ok(JunctionLedgerEntry {
            id,
            source_path,
            target_path,
            size_bytes: sqlite_nonneg_to_u64(size_raw, "size_bytes")?,
            state: JunctionState::from_str(&state_raw)?,
            sha256_root,
            created_at,
            updated_at,
        })
    })())
}

#[cfg(windows)]
mod win_junction {
    use std::ffi::OsStr;
    use std::fs;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GENERIC_WRITE, HANDLE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };
    use windows::Win32::System::Ioctl::{FSCTL_GET_REPARSE_POINT, FSCTL_SET_REPARSE_POINT};
    use windows::Win32::System::IO::DeviceIoControl;

    use super::{
        extract_drive_upper_from_path, normalize_display_path, IO_REPARSE_TAG_MOUNT_POINT,
    };
    use crate::error::ActionError;

    const MAXIMUM_REPARSE_DATA_BUFFER_SIZE: usize = 16 * 1024;
    const REPARSE_HEADER_LEN: usize = 8;
    const MOUNT_POINT_HEADER_LEN: usize = 8;

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: `self.0` is a valid Win32 handle exclusively owned by this guard.
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
    }

    pub(super) fn create_junction_windows(
        link_path: &Path,
        target_path: &Path,
    ) -> Result<(), ActionError> {
        let resolved_target = match fs::canonicalize(target_path) {
            Ok(canon) => normalize_display_path(&canon),
            Err(_) => normalize_display_path(target_path),
        };
        if extract_drive_upper_from_path(Path::new(&resolved_target)).is_none() {
            return Err(ActionError::JunctionReparseFailed {
                operation: "FSCTL_SET_REPARSE_POINT",
                path: link_path.to_path_buf(),
                reason: format!(
                    "Junction target '{resolved_target}' must be an absolute local drive path"
                ),
            });
        }

        let payload = build_mount_point_reparse_buffer(&resolved_target).map_err(|reason| {
            ActionError::JunctionReparseFailed {
                operation: "FSCTL_SET_REPARSE_POINT",
                path: link_path.to_path_buf(),
                reason,
            }
        })?;

        fs::create_dir(link_path)?;

        let result = (|| -> Result<(), ActionError> {
            let handle = open_reparse_dir_handle(link_path, GENERIC_WRITE.0)?;
            let mut bytes_returned = 0u32;
            // SAFETY: `handle.0` is an open directory handle with `FILE_FLAG_BACKUP_SEMANTICS |
            // FILE_FLAG_OPEN_REPARSE_POINT`, and `payload` is a valid `REPARSE_DATA_BUFFER`
            // conforming to MS-FSCC §2.1.2.5 (`IO_REPARSE_TAG_MOUNT_POINT`).
            unsafe {
                DeviceIoControl(
                    handle.0,
                    FSCTL_SET_REPARSE_POINT,
                    Some(payload.as_ptr().cast()),
                    payload.len() as u32,
                    None,
                    0,
                    Some(&mut bytes_returned),
                    None,
                )
            }
            .map_err(|err| ActionError::JunctionReparseFailed {
                operation: "FSCTL_SET_REPARSE_POINT",
                path: link_path.to_path_buf(),
                reason: format!("Win32 DeviceIoControl failed: {err}"),
            })?;
            Ok(())
        })();

        if result.is_err() {
            // Remove the empty directory we just created so we never leave a stray dir behind.
            let _ = fs::remove_dir(link_path);
        }
        result
    }

    pub(super) fn read_junction_target_windows(link_path: &Path) -> Result<PathBuf, ActionError> {
        let buf = read_raw_reparse_buffer(link_path)?;
        parse_mount_point_target(&buf).map_err(|reason| ActionError::JunctionReparseFailed {
            operation: "FSCTL_GET_REPARSE_POINT",
            path: link_path.to_path_buf(),
            reason,
        })
    }

    pub(super) fn is_mount_point_reparse_windows(path: &Path) -> Result<bool, ActionError> {
        let buf = match read_raw_reparse_buffer(path) {
            Ok(b) => b,
            Err(_) => return Ok(false),
        };
        if buf.len() < 4 {
            return Ok(false);
        }
        let tag = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        Ok(tag == IO_REPARSE_TAG_MOUNT_POINT)
    }

    #[allow(clippy::permissions_set_readonly_false)]
    pub(super) fn remove_junction_windows(link_path: &Path) -> Result<(), ActionError> {
        if let Ok(meta) = fs::symlink_metadata(link_path) {
            let mut perms = meta.permissions();
            if perms.readonly() {
                perms.set_readonly(false);
                let _ = fs::set_permissions(link_path, perms);
            }
        }
        // `RemoveDirectoryW` (`fs::remove_dir`) atomically removes an NTFS Junction reparse point
        // itself without touching or recursing into its target directory.
        fs::remove_dir(link_path).map_err(ActionError::Io)
    }

    fn read_raw_reparse_buffer(link_path: &Path) -> Result<Vec<u8>, ActionError> {
        let handle = open_reparse_dir_handle(link_path, 0)?;
        let mut buf = vec![0u8; MAXIMUM_REPARSE_DATA_BUFFER_SIZE];
        let mut bytes_returned = 0u32;

        // SAFETY: `handle.0` is open with `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS`
        // and `buf` provides `MAXIMUM_REPARSE_DATA_BUFFER_SIZE` writable bytes.
        unsafe {
            DeviceIoControl(
                handle.0,
                FSCTL_GET_REPARSE_POINT,
                None,
                0,
                Some(buf.as_mut_ptr().cast()),
                buf.len() as u32,
                Some(&mut bytes_returned),
                None,
            )
        }
        .map_err(|err| ActionError::JunctionReparseFailed {
            operation: "FSCTL_GET_REPARSE_POINT",
            path: link_path.to_path_buf(),
            reason: format!("Win32 DeviceIoControl failed: {err}"),
        })?;

        buf.truncate(bytes_returned as usize);
        Ok(buf)
    }

    fn open_reparse_dir_handle(
        path: &Path,
        desired_access: u32,
    ) -> Result<OwnedHandle, ActionError> {
        let wide = to_wide_null(path.as_os_str());
        // SAFETY: `wide` is NUL-terminated UTF-16; returned handle is wrapped in `OwnedHandle`.
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                desired_access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(
                    FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0,
                ),
                None,
            )
        }
        .map_err(|err| ActionError::Io(io::Error::from_raw_os_error(err.code().0)))?;
        Ok(OwnedHandle(handle))
    }

    /// Builds a Win32 `REPARSE_DATA_BUFFER` payload for `IO_REPARSE_TAG_MOUNT_POINT`.
    pub(super) fn build_mount_point_reparse_buffer(target_win32: &str) -> Result<Vec<u8>, String> {
        let print_name = target_win32
            .strip_prefix(r"\\?\")
            .unwrap_or(target_win32)
            .replace('/', "\\");
        let print_clean = print_name.trim_end_matches('\\');
        let print_final = if print_clean.len() == 2 && print_clean.as_bytes()[1] == b':' {
            format!(r"{print_clean}\")
        } else {
            print_clean.to_string()
        };
        let substitute_name = format!(r"\??\{print_final}");

        let sub_u16: Vec<u16> = OsStr::new(&substitute_name).encode_wide().collect();
        let print_u16: Vec<u16> = OsStr::new(&print_final).encode_wide().collect();

        let sub_byte_len = sub_u16
            .len()
            .checked_mul(2)
            .ok_or_else(|| "SubstituteName byte length overflow".to_string())?;
        let print_byte_len = print_u16
            .len()
            .checked_mul(2)
            .ok_or_else(|| "PrintName byte length overflow".to_string())?;

        // PathBuffer: SubstituteName + NUL + PrintName + NUL
        let path_buffer_len = sub_byte_len + 2 + print_byte_len + 2;
        let reparse_data_len = MOUNT_POINT_HEADER_LEN + path_buffer_len;
        let total_len = REPARSE_HEADER_LEN + reparse_data_len;

        if total_len > MAXIMUM_REPARSE_DATA_BUFFER_SIZE {
            return Err(format!(
                "REPARSE_DATA_BUFFER exceeds 16 KiB limit ({total_len} bytes)"
            ));
        }

        let reparse_data_len_u16 = u16::try_from(reparse_data_len)
            .map_err(|_| "ReparseDataLength exceeds u16".to_string())?;
        let sub_len_u16 = u16::try_from(sub_byte_len)
            .map_err(|_| "SubstituteNameLength exceeds u16".to_string())?;
        let print_offset_u16 = u16::try_from(sub_byte_len + 2)
            .map_err(|_| "PrintNameOffset exceeds u16".to_string())?;
        let print_len_u16 =
            u16::try_from(print_byte_len).map_err(|_| "PrintNameLength exceeds u16".to_string())?;

        let mut buf = Vec::with_capacity(total_len);
        // Header (8 bytes)
        buf.extend_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
        buf.extend_from_slice(&reparse_data_len_u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes()); // Reserved
                                                    // MountPointReparseBuffer header (8 bytes)
        buf.extend_from_slice(&0u16.to_le_bytes()); // SubstituteNameOffset
        buf.extend_from_slice(&sub_len_u16.to_le_bytes());
        buf.extend_from_slice(&print_offset_u16.to_le_bytes());
        buf.extend_from_slice(&print_len_u16.to_le_bytes());
        // PathBuffer
        for unit in &sub_u16 {
            buf.extend_from_slice(&unit.to_le_bytes());
        }
        buf.extend_from_slice(&0u16.to_le_bytes());
        for unit in &print_u16 {
            buf.extend_from_slice(&unit.to_le_bytes());
        }
        buf.extend_from_slice(&0u16.to_le_bytes());

        debug_assert_eq!(buf.len(), total_len);
        Ok(buf)
    }

    pub(super) fn parse_mount_point_target(buf: &[u8]) -> Result<PathBuf, String> {
        let min_len = REPARSE_HEADER_LEN + MOUNT_POINT_HEADER_LEN;
        if buf.len() < min_len {
            return Err(format!(
                "reparse buffer too short ({} bytes, need at least {min_len})",
                buf.len()
            ));
        }

        let tag = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if tag != IO_REPARSE_TAG_MOUNT_POINT {
            return Err(format!(
                "unexpected reparse tag 0x{tag:08X} (expected IO_REPARSE_TAG_MOUNT_POINT 0x{IO_REPARSE_TAG_MOUNT_POINT:08X})"
            ));
        }

        let sub_off = u16::from_le_bytes([buf[8], buf[9]]) as usize;
        let sub_len = u16::from_le_bytes([buf[10], buf[11]]) as usize;
        let print_off = u16::from_le_bytes([buf[12], buf[13]]) as usize;
        let print_len = u16::from_le_bytes([buf[14], buf[15]]) as usize;

        let path_buf = &buf[min_len..];

        let raw_target = if sub_len > 0 && sub_off.saturating_add(sub_len) <= path_buf.len() {
            decode_utf16_le(&path_buf[sub_off..sub_off + sub_len])?
        } else if print_len > 0 && print_off.saturating_add(print_len) <= path_buf.len() {
            decode_utf16_le(&path_buf[print_off..print_off + print_len])?
        } else {
            return Err(
                "MountPoint reparse buffer contains empty or out-of-bounds target name".to_string(),
            );
        };

        let cleaned = raw_target
            .strip_prefix(r"\??\")
            .or_else(|| raw_target.strip_prefix(r"\\?\"))
            .unwrap_or(&raw_target);
        Ok(PathBuf::from(cleaned))
    }

    fn decode_utf16_le(bytes: &[u8]) -> Result<String, String> {
        let (chunks, remainder) = bytes.as_chunks::<2>();
        if !remainder.is_empty() {
            return Err("UTF-16 reparse target byte length is odd".to_string());
        }
        let units: Vec<u16> = chunks.iter().map(|&c| u16::from_le_bytes(c)).collect();
        String::from_utf16(&units).map_err(|e| format!("invalid UTF-16 in reparse target: {e}"))
    }

    fn to_wide_null(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }
}

/// Strongly-typed stateless privileged Junction phase primitive dispatched over
/// `IpcCommand::ExecuteJunctionAction` (Spec 09 §3.3, E5.1b).
///
/// The normal-privilege UI exclusively owns SQLite `junction_ledger` and `audit_logs`;
/// Helper/Service only executes authorized filesystem phases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PrivilegedJunctionOp {
    /// Read-only Step 1 preflight: whitelist + PathGuard + source size + target space (>1.1x) + Restart Manager.
    PlanMigrate {
        source_path: PathBuf,
        target_path: PathBuf,
    },
    /// Step 2+3: streaming copy `source -> staging` (supports `0x04` progress & `CancelToken`) +
    /// dual-side SHA-256 verification tree; NEVER mutates `source_path`.
    CopyAndVerifyStaging {
        source_path: PathBuf,
        target_path: PathBuf,
    },
    /// Step 4+5: re-verify RM unlocked + staging SHA-256 == `expected_sha256_root` -> atomic place
    /// `target` / backup `source.diskpulse_bak` / create NTFS Junction / read-through verify /
    /// remove backup (with automatic rollback on failure).
    SwapAndActivate {
        source_path: PathBuf,
        target_path: PathBuf,
        expected_sha256_root: String,
    },
    /// Interrupted transaction recovery/rollback (independently re-validates both entry paths).
    RecoverInterrupted {
        entry: JunctionLedgerEntry,
        strategy: RecoveryStrategy,
    },
    /// Active privileged Junction one-click migrate-back (independently re-validates both paths & source space).
    RestoreActive { entry: JunctionLedgerEntry },
}

impl PrivilegedJunctionOp {
    /// Returns `true` for any mutating phase (`false` strictly for `PlanMigrate`).
    pub const fn is_mutating(&self) -> bool {
        !matches!(self, Self::PlanMigrate { .. })
    }
}

/// Stateless filesystem result for `PrivilegedJunctionOp::CopyAndVerifyStaging`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JunctionStagingFsOutcome {
    pub source_path: String,
    pub target_path: String,
    pub staging_path: String,
    pub file_count: u64,
    pub dir_count: u64,
    pub logical_bytes: u64,
    pub physical_bytes: u64,
    pub sha256_root: String,
}

/// Exact terminal or interrupted state returned by `PrivilegedJunctionOp::SwapAndActivate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum JunctionSwapFsOutcome {
    /// Step 4+5 completed cleanly: NTFS Junction is active and `.diskpulse_bak` was removed.
    Active {
        source_path: String,
        target_path: String,
        file_count: u64,
        dir_count: u64,
        logical_bytes: u64,
        physical_bytes: u64,
        sha256_root: String,
        is_cross_volume: bool,
        reclaimed_source_volume_bytes: u64,
    },
    /// Step 4/5 failed before final commit and cleanly rolled back to the original real `source_path`.
    RolledBack {
        rolled_back_from: JunctionState,
        cleaned_staging: bool,
        cleaned_target: bool,
        restored_backup: bool,
        removed_junction: bool,
        error_code: String,
        message: String,
    },
    /// Step 4c activated a live Junction (`Swapped`) or entered `RollingBack`, but final cleanup/verification
    /// did not finish; caller MUST persist `state` in `junction_ledger` for subsequent `RecoverInterrupted`.
    InterruptedAt {
        state: JunctionState,
        sha256_root: Option<String>,
        error_code: String,
        message: String,
    },
}

/// Stateless filesystem result for `PrivilegedJunctionOp::RecoverInterrupted`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum JunctionRecoverFsOutcome {
    Resumed {
        file_count: u64,
        dir_count: u64,
        logical_bytes: u64,
        physical_bytes: u64,
        sha256_root: String,
        is_cross_volume: bool,
        reclaimed_source_volume_bytes: u64,
    },
    RolledBack {
        rolled_back_from: JunctionState,
        cleaned_staging: bool,
        cleaned_target: bool,
        restored_backup: bool,
        removed_junction: bool,
    },
}

/// Stateless filesystem result for `PrivilegedJunctionOp::RestoreActive`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JunctionRestoreFsOutcome {
    pub file_count: u64,
    pub dir_count: u64,
    pub logical_bytes: u64,
    pub physical_bytes: u64,
    pub sha256_root: String,
    pub was_cross_volume: bool,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Structured response envelope returned by Helper/Service for [`PrivilegedJunctionOp`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum PrivilegedJunctionResponse {
    PlanMigrate(JunctionPlan),
    CopyAndVerifyStaging(JunctionStagingFsOutcome),
    SwapAndActivate(JunctionSwapFsOutcome),
    RecoverInterrupted(JunctionRecoverFsOutcome),
    RestoreActive(JunctionRestoreFsOutcome),
    LockedByProcesses {
        path: String,
        processes: Vec<LockingProcess>,
    },
    ActionBlocked {
        code: String,
        message: String,
    },
}

/// Returns `true` when `err` is an authorization/security-boundary rejection that MUST be returned
/// as `IpcErrorCode::InvalidRequest` by privileged IPC servers (fail-closed gate).
pub fn is_privileged_junction_auth_error(err: &ActionError) -> bool {
    matches!(
        err,
        ActionError::BlacklistBlocked { .. }
            | ActionError::InvalidJunctionPair { .. }
            | ActionError::InvalidPath { .. }
            | ActionError::UnsupportedFilesystem { .. }
            | ActionError::InvalidCommandParameter { .. }
    )
}

/// Heuristic indicating whether `path` should route through the whitelisted privileged Junction RPC
/// (`ExecuteJunctionAction`) instead of unprivileged local filesystem calls.
///
/// NOTE: This is ONLY a client-side routing hint; the privileged server independently enforces
/// `PathGuard::from_privileged_ipc_context` + `privileged_junction_source_roots`.
pub fn path_should_route_privileged_junction(
    path: &Path,
    user_ctx: &core_protocol::UserContext,
) -> bool {
    if path_requires_elevation_for_mutation(path, user_ctx) {
        return true;
    }
    let raw = path.to_string_lossy();
    let Ok(canon) = canonicalize_action_path(&raw) else {
        return false;
    };
    let system_drive = std::env::var("SYSTEMDRIVE")
        .ok()
        .and_then(|v| normalize_drive_upper(&v))
        .unwrap_or_else(|| "C:".to_string());
    let program_data =
        std::env::var("ProgramData").unwrap_or_else(|_| format!(r"{system_drive}\ProgramData"));
    if let Ok(pd_canon) = canonicalize_action_path(&program_data) {
        if canon.starts_with(&pd_canon) && canon.as_bytes().get(pd_canon.len()) == Some(&b'\\') {
            return true;
        }
    }
    false
}

/// Target ACL policy derived strictly from the source directory's security domain (P0-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivilegedTargetAclPolicy {
    /// Machine-wide read-only program root (`Program Files` / `Program Files (x86)` /
    /// `ProgramData`): apply a Protected DACL (`SYSTEM`/`Administrators` Full, `Users` and
    /// `ALL APPLICATION PACKAGES` Read+Execute) and NEVER grant non-admin `client_sid` write access.
    SystemProtectedReadOnly,
    /// Per-user owned application root (`<verified_profile>\AppData\Local\Programs`): preserve
    /// existing DACL and grant `client_sid` inheritable Modify (`R/W/X/D`) via handle-level
    /// `SetSecurityInfo` (non-reparse verified).
    GrantClientSidModify,
}

/// Authoritative Protected DACL SDDL applied to migrated `Program Files` / `ProgramData` targets:
/// `SYSTEM` & `Administrators` Full Control, `Users` & `ALL APPLICATION PACKAGES` Read+Execute,
/// inheritance from target-volume parent blocked (`D:P`).
pub const SYSTEM_PROTECTED_DIR_SDDL: &str =
    "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)(A;OICI;FRFX;;;S-1-15-2-1)";

/// Deterministically maps a privileged Junction source domain to its required target ACL policy.
pub const fn resolve_privileged_target_acl_policy(
    domain: PrivilegedJunctionSourceDomain,
) -> PrivilegedTargetAclPolicy {
    match domain {
        PrivilegedJunctionSourceDomain::SystemProtected => {
            PrivilegedTargetAclPolicy::SystemProtectedReadOnly
        }
        PrivilegedJunctionSourceDomain::UserOwnedPrograms => {
            PrivilegedTargetAclPolicy::GrantClientSidModify
        }
    }
}

/// Grants `client_sid` inheritable Modify (`R/W/X/D`) access on a **user-owned** target directory
/// created by an elevated admin or `LocalSystem` service while preserving existing DACL ACEs.
///
/// Hardened (P0-1): opens the directory with `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS`,
/// verifies no reparse attribute and no final-path escape, and updates the DACL strictly by HANDLE
/// via `SetSecurityInfo` (never by path with `SetNamedSecurityInfoW`).
pub fn ensure_sid_read_write_access(path: &Path, client_sid: &str) -> Result<(), ActionError> {
    #[cfg(windows)]
    {
        win_acl::grant_sid_modify_preserving_dacl(path, client_sid)
    }
    #[cfg(not(windows))]
    {
        let _ = (path, client_sid);
        Ok(())
    }
}

/// Applies the domain-appropriate target ACL policy on `path` using handle-level, reparse-safe
/// Win32 security APIs (P0-1 + P0-2).
pub fn apply_privileged_target_acl(
    path: &Path,
    domain: PrivilegedJunctionSourceDomain,
    client_sid: Option<&str>,
) -> Result<(), ActionError> {
    match resolve_privileged_target_acl_policy(domain) {
        PrivilegedTargetAclPolicy::SystemProtectedReadOnly => {
            #[cfg(windows)]
            {
                win_acl::harden_system_protected_dir_dacl(path)
            }
            #[cfg(not(windows))]
            {
                let _ = path;
                Ok(())
            }
        }
        PrivilegedTargetAclPolicy::GrantClientSidModify => {
            if let Some(sid) = client_sid {
                ensure_sid_read_write_access(path, sid)
            } else {
                Ok(())
            }
        }
    }
}

/// Verifies that no existing non-volume-root ancestor directory of `target` is owned by or
/// writable/deletable by non-admin users (`client_sid`, `Users`, `Everyone`, `Authenticated Users`)
/// before migrating a `SystemProtected` (`Program Files` / `ProgramData`) directory (P0-2).
pub fn ensure_system_protected_target_ancestors_safe(
    target: &Path,
    client_sid: Option<&str>,
) -> Result<(), ActionError> {
    #[cfg(windows)]
    {
        win_acl::ensure_existing_ancestors_not_user_writable(target, client_sid)
    }
    #[cfg(not(windows))]
    {
        let _ = (target, client_sid);
        Ok(())
    }
}

#[cfg(windows)]
mod win_acl {
    use std::ffi::{OsStr, OsString};
    use std::io;
    use std::mem::size_of;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::Path;

    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL, WIN32_ERROR};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
        GetSecurityInfo, SetEntriesInAclW, SetSecurityInfo, EXPLICIT_ACCESS_W, GRANT_ACCESS,
        SDDL_REVISION_1, SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
    };
    use windows::Win32::Security::{
        AclSizeInformation, EqualSid, GetAce, GetAclInformation, GetSecurityDescriptorDacl,
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        PSID, SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FileAttributeTagInfo, GetFileInformationByHandleEx, GetFinalPathNameByHandleW,
        GetLongPathNameW, DELETE, FILE_ADD_SUBDIRECTORY, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_DELETE_CHILD,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE,
        FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_NAME_NORMALIZED, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA,
        OPEN_EXISTING, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
    };

    use super::SYSTEM_PROTECTED_DIR_SDDL;
    use crate::error::ActionError;
    use crate::guardrails::{canonicalize_action_path, ensure_path_and_ancestors_no_reparse};

    const ACCESS_ALLOWED_ACE_TYPE_U8: u8 = 0;
    const GENERIC_ALL_MASK: u32 = 0x1000_0000;
    const GENERIC_WRITE_MASK: u32 = 0x4000_0000;
    const SYSTEM_SID: &str = "S-1-5-18";
    const BUILTIN_ADMINS_SID: &str = "S-1-5-32-544";
    const TRUSTED_INSTALLER_SID: &str =
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    const CREATOR_OWNER_SID: &str = "S-1-3-0";
    const INHERIT_ONLY_ACE_FLAG: u8 = 0x08;

    struct LocalFreeGuard(*mut core::ffi::c_void);
    impl Drop for LocalFreeGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Pointer was allocated by Win32 `LocalAlloc`-family APIs
                // (`ConvertStringSidToSidW`, `ConvertStringSecurityDescriptorToSecurityDescriptorW`,
                // `GetSecurityInfo`, `SetEntriesInAclW`).
                let _ = unsafe { LocalFree(Some(HLOCAL(self.0))) };
            }
        }
    }

    pub(super) struct OwnedWinHandle(HANDLE);
    impl Drop for OwnedWinHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() && !self.0 .0.is_null() {
                // SAFETY: Handle was returned by `CreateFileW` and is owned exclusively by this guard.
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
    }

    fn string_sid_to_psid(
        sid: &str,
        context_path: &Path,
    ) -> Result<(PSID, LocalFreeGuard), ActionError> {
        let sid_w: Vec<u16> = sid
            .trim()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut psid = PSID::default();
        // SAFETY: `sid_w` is NUL-terminated UTF-16; `psid` is freed by the returned `LocalFreeGuard`.
        unsafe { ConvertStringSidToSidW(PCWSTR(sid_w.as_ptr()), &mut psid) }.map_err(|err| {
            ActionError::InvalidPath {
                path: context_path.display().to_string(),
                reason: format!("invalid SID '{sid}': {err}"),
            }
        })?;
        Ok((psid, LocalFreeGuard(psid.0)))
    }

    fn get_final_path_for_handle(handle: HANDLE) -> Result<String, ActionError> {
        let mut buf = vec![0u16; 512];
        loop {
            // SAFETY: `handle` is an open directory handle and `buf` is a writable UTF-16 buffer.
            let len = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, FILE_NAME_NORMALIZED) };
            if len == 0 {
                return Err(ActionError::Io(io::Error::last_os_error()));
            }
            let len_usize = len as usize;
            if len_usize < buf.len() {
                let os = OsString::from_wide(&buf[..len_usize]);
                return Ok(os.to_string_lossy().into_owned());
            }
            buf.resize(len_usize + 1, 0);
        }
    }

    /// Expands 8.3 short path components into long names via `GetLongPathNameW` WITHOUT
    /// dereferencing any NTFS reparse points / Junctions (zero TOCTOU drift).
    fn get_long_path_no_reparse(path: &Path) -> Result<String, ActionError> {
        let canonical_input = canonicalize_action_path(&path.to_string_lossy())?;
        let win_input = if canonical_input.starts_with(r"\\") {
            canonical_input.clone()
        } else if canonical_input.len() == 2 {
            format!(r"\\?\{canonical_input}\")
        } else {
            format!(r"\\?\{canonical_input}")
        };
        let path_w: Vec<u16> = OsStr::new(&win_input)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut buf = vec![0u16; 512];
        loop {
            // SAFETY: `path_w` is NUL-terminated UTF-16 and `buf` is a writable UTF-16 buffer.
            // `GetLongPathNameW` enumerates directory entries component-by-component and never
            // follows Junctions or symbolic links to their target path.
            let len = unsafe { GetLongPathNameW(PCWSTR(path_w.as_ptr()), Some(&mut buf)) };
            if len == 0 {
                return Err(ActionError::Io(io::Error::last_os_error()));
            }
            let len_usize = len as usize;
            if len_usize < buf.len() {
                let os = OsString::from_wide(&buf[..len_usize]);
                return Ok(os.to_string_lossy().into_owned());
            }
            buf.resize(len_usize + 1, 0);
        }
    }

    /// Opens an existing directory handle WITHOUT following leaf reparse points, confirms via
    /// kernel handle metadata that it is a real non-reparse directory, and verifies
    /// `GetFinalPathNameByHandleW` matches the non-reparse-dereferenced expected canonical path
    /// (R2-P0-1: zero ancestor Junction TOCTOU).
    pub(super) fn open_dir_handle_no_reparse_inner(
        path: &Path,
        desired_access: u32,
    ) -> Result<OwnedWinHandle, ActionError> {
        let expected_long = get_long_path_no_reparse(path)?;
        let expected_canon = canonicalize_action_path(&expected_long)?;

        let path_w: Vec<u16> = OsStr::new(&expected_long)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        // SAFETY: `path_w` is NUL-terminated UTF-16; `OPEN_EXISTING` + `FILE_FLAG_OPEN_REPARSE_POINT`
        // prevents the OS from traversing a symlink/junction at the leaf.
        let handle = unsafe {
            CreateFileW(
                PCWSTR(path_w.as_ptr()),
                desired_access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
        }
        .map_err(|err| ActionError::Io(io::Error::from_raw_os_error(err.code().0)))?;
        let owned = OwnedWinHandle(handle);

        let mut tag_info = FILE_ATTRIBUTE_TAG_INFO::default();
        // SAFETY: `owned.0` is an open file/directory handle; `tag_info` matches `FileAttributeTagInfo`.
        unsafe {
            GetFileInformationByHandleEx(
                owned.0,
                FileAttributeTagInfo,
                (&mut tag_info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
                size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        }
        .map_err(|err| ActionError::Io(io::Error::from_raw_os_error(err.code().0)))?;

        if (tag_info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0
            || tag_info.ReparseTag != 0
        {
            return Err(ActionError::InvalidJunctionPair {
                source: path.display().to_string(),
                target: String::new(),
                reason: format!(
                    "privileged_junction_reparse_blocked: '{}' is a reparse point (tag=0x{:08X}); refusing handle-level ACL operation",
                    path.display(),
                    tag_info.ReparseTag
                ),
            });
        }
        if (tag_info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) == 0 {
            return Err(ActionError::InvalidJunctionPair {
                source: path.display().to_string(),
                target: String::new(),
                reason: format!(
                    "privileged_junction_not_directory: '{}' is not a real directory",
                    path.display()
                ),
            });
        }

        let final_raw = get_final_path_for_handle(owned.0)?;
        let final_canon = canonicalize_action_path(&final_raw)?;
        if final_canon != expected_canon {
            return Err(ActionError::InvalidJunctionPair {
                source: path.display().to_string(),
                target: final_raw,
                reason: format!(
                    "privileged_junction_path_escape_blocked: handle resolved to '{}' instead of expected '{}'",
                    final_canon, expected_canon
                ),
            });
        }

        Ok(owned)
    }

    /// Opens an existing directory handle WITHOUT following reparse points, first pre-checking
    /// `path` and all existing ancestors, then verifying kernel handle metadata and final path
    /// against the non-reparse-dereferenced expected path.
    pub(super) fn open_dir_handle_no_reparse(
        path: &Path,
        desired_access: u32,
    ) -> Result<OwnedWinHandle, ActionError> {
        ensure_path_and_ancestors_no_reparse(path, true)?;
        open_dir_handle_no_reparse_inner(path, desired_access)
    }

    pub fn grant_sid_modify_preserving_dacl(
        path: &Path,
        client_sid: &str,
    ) -> Result<(), ActionError> {
        let (psid, _sid_guard) = string_sid_to_psid(client_sid, path)?;
        let handle = open_dir_handle_no_reparse(path, READ_CONTROL.0 | WRITE_DAC.0)?;

        let mut existing_dacl: *mut ACL = std::ptr::null_mut();
        let mut raw_sd = PSECURITY_DESCRIPTOR::default();

        // SAFETY: `handle.0` is an open non-reparse directory handle; `raw_sd` is freed by `_sd_guard`.
        let get_err: WIN32_ERROR = unsafe {
            GetSecurityInfo(
                handle.0,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(&mut existing_dacl),
                None,
                Some(&mut raw_sd),
            )
        };
        let _sd_guard = LocalFreeGuard(raw_sd.0);
        if get_err.0 != 0 {
            return Err(ActionError::Io(io::Error::from_raw_os_error(
                get_err.0 as i32,
            )));
        }

        let modify_mask = FILE_GENERIC_READ.0
            | FILE_GENERIC_WRITE.0
            | FILE_GENERIC_EXECUTE.0
            | DELETE.0
            | FILE_DELETE_CHILD.0;
        let ea = EXPLICIT_ACCESS_W {
            grfAccessPermissions: modify_mask,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation: Default::default(),
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_USER,
                ptstrName: PWSTR(psid.0.cast()),
            },
        };

        let mut new_dacl: *mut ACL = std::ptr::null_mut();
        // SAFETY: `ea` references live `psid` and `existing_dacl` lives inside `raw_sd`.
        let acl_err: WIN32_ERROR = unsafe {
            SetEntriesInAclW(
                Some(&[ea]),
                if existing_dacl.is_null() {
                    None
                } else {
                    Some(existing_dacl)
                },
                &mut new_dacl,
            )
        };
        let _acl_guard = LocalFreeGuard(new_dacl.cast());
        if acl_err.0 != 0 {
            return Err(ActionError::Io(io::Error::from_raw_os_error(
                acl_err.0 as i32,
            )));
        }

        // SAFETY: `handle.0` is an open verified non-reparse directory handle; `new_dacl` is valid.
        let set_err: WIN32_ERROR = unsafe {
            SetSecurityInfo(
                handle.0,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(new_dacl),
                None,
            )
        };
        if set_err.0 != 0 {
            return Err(ActionError::Io(io::Error::from_raw_os_error(
                set_err.0 as i32,
            )));
        }
        Ok(())
    }

    /// Applies [`SYSTEM_PROTECTED_DIR_SDDL`] as a Protected DACL (`PROTECTED_DACL_SECURITY_INFORMATION`)
    /// directly onto a verified non-reparse directory handle so inherited write ACEs from target
    /// volumes are blocked and only `SYSTEM`/`Administrators` can write while `Users` remain RX.
    pub fn harden_system_protected_dir_dacl(path: &Path) -> Result<(), ActionError> {
        let handle = open_dir_handle_no_reparse(path, READ_CONTROL.0 | WRITE_DAC.0)?;

        let sddl_w: Vec<u16> = SYSTEM_PROTECTED_DIR_SDDL
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut raw_sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `sddl_w` is NUL-terminated UTF-16; `raw_sd` is freed by `_sd_guard`.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl_w.as_ptr()),
                SDDL_REVISION_1,
                &mut raw_sd,
                None,
            )
        }
        .map_err(|err| ActionError::Io(io::Error::from_raw_os_error(err.code().0)))?;
        let _sd_guard = LocalFreeGuard(raw_sd.0);

        let mut dacl_present = windows::core::BOOL(0);
        let mut p_dacl: *mut ACL = std::ptr::null_mut();
        let mut dacl_defaulted = windows::core::BOOL(0);
        // SAFETY: `raw_sd` is a valid security descriptor built from `SYSTEM_PROTECTED_DIR_SDDL`.
        unsafe {
            GetSecurityDescriptorDacl(raw_sd, &mut dacl_present, &mut p_dacl, &mut dacl_defaulted)
        }
        .map_err(|err| ActionError::Io(io::Error::from_raw_os_error(err.code().0)))?;
        if !dacl_present.as_bool() || p_dacl.is_null() {
            return Err(ActionError::CorruptedData {
                message: "SYSTEM_PROTECTED_DIR_SDDL did not yield a valid DACL".to_string(),
            });
        }

        // SAFETY: `handle.0` is an open verified non-reparse directory handle; `p_dacl` lives in `raw_sd`.
        let set_err: WIN32_ERROR = unsafe {
            SetSecurityInfo(
                handle.0,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(p_dacl),
                None,
            )
        };
        if set_err.0 != 0 {
            return Err(ActionError::Io(io::Error::from_raw_os_error(
                set_err.0 as i32,
            )));
        }
        Ok(())
    }

    /// Rejects migrating a `SystemProtected` source under any pre-existing non-volume-root
    /// directory unless its owner and all write/delete-granting ACEs belong strictly to the
    /// high-privilege system allowlist (`SYSTEM`, `Administrators`, `TrustedInstaller`).
    /// This fail-closed allowlist blocks non-admin `client_sid`, `Users`, `Everyone`,
    /// `Authenticated Users`, and arbitrary user principals from renaming or swapping the target.
    pub fn ensure_existing_ancestors_not_user_writable(
        target: &Path,
        _client_sid: Option<&str>,
    ) -> Result<(), ActionError> {
        let mut trusted_sids: Vec<(PSID, LocalFreeGuard)> = Vec::new();
        for well_known in [SYSTEM_SID, BUILTIN_ADMINS_SID, TRUSTED_INSTALLER_SID] {
            trusted_sids.push(string_sid_to_psid(well_known, target)?);
        }
        let (creator_owner_psid, _co_guard) = string_sid_to_psid(CREATOR_OWNER_SID, target)?;

        let is_trusted_sid = |candidate: PSID| -> bool {
            if candidate.0.is_null() {
                return false;
            }
            trusted_sids.iter().any(|(trusted, _)| {
                // SAFETY: Both `candidate` and `trusted` are valid Win32 SIDs.
                unsafe { EqualSid(candidate, *trusted) }.is_ok()
            })
        };

        let dangerous_mask = FILE_WRITE_DATA.0
            | FILE_ADD_SUBDIRECTORY.0
            | FILE_WRITE_EA.0
            | FILE_WRITE_ATTRIBUTES.0
            | FILE_DELETE_CHILD.0
            | DELETE.0
            | WRITE_DAC.0
            | WRITE_OWNER.0
            | GENERIC_WRITE_MASK
            | GENERIC_ALL_MASK;

        let mut cursor = target.parent();
        while let Some(cur) = cursor {
            if cur.as_os_str().is_empty() || cur.parent().is_none() {
                break;
            }
            match std::fs::symlink_metadata(cur) {
                Ok(_) => {
                    let handle = open_dir_handle_no_reparse(cur, READ_CONTROL.0)?;
                    let mut owner_sid = PSID::default();
                    let mut dacl: *mut ACL = std::ptr::null_mut();
                    let mut raw_sd = PSECURITY_DESCRIPTOR::default();
                    // SAFETY: `handle.0` is an open non-reparse directory handle.
                    let get_err: WIN32_ERROR = unsafe {
                        GetSecurityInfo(
                            handle.0,
                            SE_FILE_OBJECT,
                            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                            Some(&mut owner_sid),
                            None,
                            Some(&mut dacl),
                            None,
                            Some(&mut raw_sd),
                        )
                    };
                    let _sd_guard = LocalFreeGuard(raw_sd.0);
                    if get_err.0 != 0 {
                        return Err(ActionError::Io(io::Error::from_raw_os_error(
                            get_err.0 as i32,
                        )));
                    }

                    if !is_trusted_sid(owner_sid) {
                        return Err(ActionError::InvalidJunctionPair {
                            source: String::new(),
                            target: target.display().to_string(),
                            reason: format!(
                                "privileged_junction_system_target_parent_writable: existing parent '{}' is not owned by SYSTEM/Administrators/TrustedInstaller",
                                cur.display()
                            ),
                        });
                    }

                    if dacl.is_null() {
                        // A NULL DACL grants Everyone Full Control on Windows — strictly reject.
                        return Err(ActionError::InvalidJunctionPair {
                            source: String::new(),
                            target: target.display().to_string(),
                            reason: format!(
                                "privileged_junction_system_target_parent_writable: existing parent '{}' has a NULL DACL (unrestricted write access)",
                                cur.display()
                            ),
                        });
                    }

                    let mut acl_size = ACL_SIZE_INFORMATION::default();
                    // SAFETY: `dacl` lives inside `raw_sd`.
                    unsafe {
                        GetAclInformation(
                            dacl,
                            (&mut acl_size as *mut ACL_SIZE_INFORMATION).cast(),
                            size_of::<ACL_SIZE_INFORMATION>() as u32,
                            AclSizeInformation,
                        )
                    }
                    .map_err(|err| ActionError::Io(io::Error::from_raw_os_error(err.code().0)))?;

                    for idx in 0..acl_size.AceCount {
                        let mut ace_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
                        // SAFETY: `idx < acl_size.AceCount` and `dacl` is valid.
                        if unsafe { GetAce(dacl, idx, &mut ace_ptr) }.is_err() || ace_ptr.is_null()
                        {
                            continue;
                        }
                        // SAFETY: Every ACE starts with `ACE_HEADER`.
                        let header = unsafe { &*(ace_ptr as *const ACE_HEADER) };
                        if header.AceType != ACCESS_ALLOWED_ACE_TYPE_U8 {
                            continue;
                        }
                        // SAFETY: `AceType == ACCESS_ALLOWED_ACE_TYPE` guarantees layout of `ACCESS_ALLOWED_ACE`.
                        let allowed = unsafe { &*(ace_ptr as *const ACCESS_ALLOWED_ACE) };
                        if (allowed.Mask & dangerous_mask) == 0 {
                            continue;
                        }
                        let ace_sid =
                            PSID(&allowed.SidStart as *const u32 as *mut core::ffi::c_void);
                        if is_trusted_sid(ace_sid) {
                            continue;
                        }
                        // `CREATOR OWNER` with `INHERIT_ONLY_ACE` does not grant rights on `cur` itself
                        // (it only applies to objects later created by their respective creator).
                        let is_inherit_only_creator_owner =
                            (header.AceFlags & INHERIT_ONLY_ACE_FLAG) != 0
                                && unsafe { EqualSid(ace_sid, creator_owner_psid) }.is_ok();
                        if is_inherit_only_creator_owner {
                            continue;
                        }
                        return Err(ActionError::InvalidJunctionPair {
                            source: String::new(),
                            target: target.display().to_string(),
                            reason: format!(
                                "privileged_junction_system_target_parent_writable: existing parent '{}' grants write/delete access (mask=0x{:08X}) to a non-admin principal",
                                cur.display(),
                                allowed.Mask
                            ),
                        });
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(ActionError::Io(err)),
            }
            cursor = cur.parent();
        }
        Ok(())
    }
}

fn privileged_junction_response_from_action_error(err: ActionError) -> PrivilegedJunctionResponse {
    match err {
        ActionError::LockedByProcesses { path, processes } => {
            PrivilegedJunctionResponse::LockedByProcesses {
                path: path.display().to_string(),
                processes,
            }
        }
        other => PrivilegedJunctionResponse::ActionBlocked {
            code: other.code().to_string(),
            message: other.to_string(),
        },
    }
}

fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

impl<'a, L: LockInspector, V: VolumeProbe> JunctionManager<'a, L, V> {
    /// Independently enforces `PathGuard` privileged Junction authorization for `op`.
    ///
    /// Returns `Err(auth_err)` for security/authorization violations (`is_privileged_junction_auth_error`).
    pub fn authorize_privileged_op(
        &self,
        op: &PrivilegedJunctionOp,
        allowed_roots_override: Option<&[String]>,
    ) -> Result<(String, String), ActionError> {
        let (source, target, allow_existing_source_junction) = match op {
            PrivilegedJunctionOp::PlanMigrate {
                source_path,
                target_path,
            }
            | PrivilegedJunctionOp::CopyAndVerifyStaging {
                source_path,
                target_path,
            }
            | PrivilegedJunctionOp::SwapAndActivate {
                source_path,
                target_path,
                ..
            } => (source_path.as_path(), target_path.as_path(), false),
            PrivilegedJunctionOp::RecoverInterrupted { entry, .. }
            | PrivilegedJunctionOp::RestoreActive { entry } => (
                Path::new(&entry.source_path),
                Path::new(&entry.target_path),
                true,
            ),
        };

        let (canon_src, canon_dst) = match allowed_roots_override {
            Some(roots) => self
                .guard
                .ensure_privileged_junction_source_allowed_on_disk_with_roots(
                    source,
                    target,
                    allow_existing_source_junction,
                    roots,
                )?,
            None => self
                .guard
                .ensure_privileged_junction_source_allowed_on_disk(
                    source,
                    target,
                    allow_existing_source_junction,
                )?,
        };

        // P0-1: Unconditionally block pre-planted reparse points / symlinks on `source` (unless
        // recovery/restore expects a live source Junction), `target`, `staging`, `backup`,
        // `restore_staging`, and ALL existing ancestor directories before any privileged file or
        // ACL operation executes.
        let staging = junction_staging_path(target)?;
        let backup = junction_backup_path(source)?;
        let restore_staging = junction_restore_staging_path(source)?;
        ensure_path_and_ancestors_no_reparse(source, !allow_existing_source_junction)?;
        ensure_path_and_ancestors_no_reparse(target, true)?;
        ensure_path_and_ancestors_no_reparse(&staging, true)?;
        ensure_path_and_ancestors_no_reparse(&backup, true)?;
        ensure_path_and_ancestors_no_reparse(&restore_staging, true)?;

        Ok((canon_src, canon_dst))
    }

    /// Executes a stateless [`PrivilegedJunctionOp`] inside the privileged backend (never opens
    /// UI's `diskpulse.db`).
    ///
    /// - Returns `Err(err)` when `is_privileged_junction_auth_error(&err)` (IPC server maps to
    ///   `IpcErrorCode::InvalidRequest`) or when `ActionError::Cancelled` (IPC server maps to
    ///   `IpcErrorCode::OperationCancelled`).
    /// - Returns `Ok(PrivilegedJunctionResponse::...)` for all normal outcomes, lock blocks, and
    ///   operational failures.
    pub fn execute_privileged_op_with_progress_and_cancel<P>(
        &self,
        op: &PrivilegedJunctionOp,
        client_sid: Option<&str>,
        allowed_roots_override: Option<&[String]>,
        cancel: Option<&CancelToken>,
        mut on_progress: P,
    ) -> Result<PrivilegedJunctionResponse, ActionError>
    where
        P: FnMut(ActionProgress),
    {
        if let Err(err) = self.authorize_privileged_op(op, allowed_roots_override) {
            if is_privileged_junction_auth_error(&err) {
                return Err(err);
            }
            return Ok(privileged_junction_response_from_action_error(err));
        }

        match op {
            PrivilegedJunctionOp::PlanMigrate {
                source_path,
                target_path,
            } => {
                let source_domain = self
                    .guard
                    .classify_privileged_junction_source_domain(&source_path.to_string_lossy())?;
                if source_domain == PrivilegedJunctionSourceDomain::SystemProtected {
                    ensure_system_protected_target_ancestors_safe(target_path, client_sid)?;
                }
                match self.plan_migrate(
                    source_path,
                    target_path,
                    &JunctionMigrateOptions::default(),
                ) {
                    Ok(plan) => Ok(PrivilegedJunctionResponse::PlanMigrate(plan)),
                    Err(err) if is_privileged_junction_auth_error(&err) => Err(err),
                    Err(err) => Ok(privileged_junction_response_from_action_error(err)),
                }
            }

            PrivilegedJunctionOp::CopyAndVerifyStaging {
                source_path,
                target_path,
            } => self.execute_privileged_copy_and_verify_staging(
                source_path,
                target_path,
                client_sid,
                cancel,
                &mut on_progress,
            ),

            PrivilegedJunctionOp::SwapAndActivate {
                source_path,
                target_path,
                expected_sha256_root,
            } => self.execute_privileged_swap_and_activate(
                source_path,
                target_path,
                expected_sha256_root,
                client_sid,
                &mut on_progress,
            ),

            PrivilegedJunctionOp::RecoverInterrupted { entry, strategy } => self
                .execute_privileged_recover_interrupted(
                    entry,
                    *strategy,
                    client_sid,
                    cancel,
                    &mut on_progress,
                ),

            PrivilegedJunctionOp::RestoreActive { entry } => {
                self.execute_privileged_restore_active(entry, cancel, &mut on_progress)
            }
        }
    }

    fn execute_privileged_copy_and_verify_staging<P>(
        &self,
        source: &Path,
        target: &Path,
        client_sid: Option<&str>,
        cancel: Option<&CancelToken>,
        on_progress: &mut P,
    ) -> Result<PrivilegedJunctionResponse, ActionError>
    where
        P: FnMut(ActionProgress),
    {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "preflight".to_string(),
                message: "搬家在预检开始前已取消，源目录未做任何改动".to_string(),
            });
        }
        on_progress(ActionProgress {
            phase: "preflight".to_string(),
            phase_label: "1/6 白名单提权安全预检（空间余量与占用检测）".to_string(),
            files_done: 0,
            files_total: None,
            bytes_done: 0,
            bytes_total: None,
            percent: None,
            cancellable: true,
            current_item: None,
        });

        let staging = junction_staging_path(target)?;
        let backup = junction_backup_path(source)?;
        validate_no_temp_path_collision(source, target, &staging, &backup)?;

        let source_domain = self
            .guard
            .classify_privileged_junction_source_domain(&source.to_string_lossy())?;
        if source_domain == PrivilegedJunctionSourceDomain::SystemProtected {
            ensure_system_protected_target_ancestors_safe(target, client_sid)?;
        }

        if let Err(err) = ensure_junction_target_available(target)
            .and_then(|()| ensure_path_absent(&staging))
            .and_then(|()| ensure_path_absent(&backup))
        {
            return Ok(privileged_junction_response_from_action_error(err));
        }

        let stats = match measure_junction_source_tree(source) {
            Ok(s) => s,
            Err(err) => return Ok(privileged_junction_response_from_action_error(err)),
        };
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "preflight".to_string(),
                message: "搬家在预检阶段已取消，源目录未做任何改动".to_string(),
            });
        }

        let copy_budget = stats.physical_bytes.max(stats.logical_bytes);
        let required_free = self.config.strict_min_free_bytes(copy_budget);
        let available_free = match self.volume_probe.available_space(target) {
            Ok(v) => v,
            Err(err) => return Ok(privileged_junction_response_from_action_error(err)),
        };
        if !self
            .config
            .has_sufficient_space(copy_budget, available_free)
        {
            return Ok(privileged_junction_response_from_action_error(
                ActionError::InsufficientSpace {
                    path: target.to_path_buf(),
                    required_bytes: required_free,
                    available_bytes: available_free,
                },
            ));
        }

        let lock_opts = LockCheckOptions::default();
        if let Err(err) = self
            .lock_inspector
            .inspect_path(source, &lock_opts)
            .and_then(|r| r.ensure_unlocked())
        {
            return Ok(privileged_junction_response_from_action_error(err));
        }

        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "preflight".to_string(),
                message: "搬家在预检阶段已取消，源目录未做任何改动".to_string(),
            });
        }

        on_progress(ActionProgress {
            phase: "copying".to_string(),
            phase_label: "2/6 流式复制文件至目标盘暂存目录".to_string(),
            files_done: 0,
            files_total: Some(stats.file_count),
            bytes_done: 0,
            bytes_total: Some(stats.logical_bytes),
            percent: Some(0),
            cancellable: true,
            current_item: None,
        });

        let copy_res: Result<(), ActionError> = (|| {
            let mut newly_created_parents: Vec<PathBuf> = Vec::new();
            if let Some(parent) = staging.parent() {
                if !parent.as_os_str().is_empty() {
                    let mut missing_chain: Vec<PathBuf> = Vec::new();
                    let mut cur = parent;
                    while !cur.as_os_str().is_empty()
                        && cur.parent().is_some()
                        && fs::symlink_metadata(cur).is_err()
                    {
                        missing_chain.push(cur.to_path_buf());
                        let Some(p) = cur.parent() else { break };
                        cur = p;
                    }
                    for dir in missing_chain.into_iter().rev() {
                        fs::create_dir(&dir)?;
                        newly_created_parents.push(dir);
                    }
                }
            }
            if source_domain == PrivilegedJunctionSourceDomain::SystemProtected {
                for dir in &newly_created_parents {
                    apply_privileged_target_acl(dir, source_domain, client_sid)?;
                }
            }
            fs::create_dir(&staging)?;
            apply_privileged_target_acl(&staging, source_domain, client_sid)?;
            copy_dir_streaming_no_reparse_with_progress_and_cancel(
                source,
                &staging,
                stats.file_count,
                stats.logical_bytes,
                cancel,
                on_progress,
            )
        })();

        if let Err(err) = copy_res {
            let is_cancelled = matches!(err, ActionError::Cancelled { .. });
            if is_cancelled {
                on_progress(ActionProgress {
                    phase: "rolling_back".to_string(),
                    phase_label: "正在安全回滚并清理目标盘暂存目录".to_string(),
                    files_done: 0,
                    files_total: Some(stats.file_count),
                    bytes_done: 0,
                    bytes_total: Some(stats.logical_bytes),
                    percent: None,
                    cancellable: false,
                    current_item: None,
                });
            }
            let _ = remove_path_cleanly(&staging);
            if is_cancelled {
                on_progress(ActionProgress {
                    phase: "cancelled".to_string(),
                    phase_label: "已取消搬家并清理暂存，原目录保持完整".to_string(),
                    files_done: 0,
                    files_total: Some(stats.file_count),
                    bytes_done: 0,
                    bytes_total: Some(stats.logical_bytes),
                    percent: None,
                    cancellable: false,
                    current_item: None,
                });
                return Err(err);
            }
            if is_privileged_junction_auth_error(&err) {
                return Err(err);
            }
            return Ok(privileged_junction_response_from_action_error(err));
        }

        let verify_total_files = stats.file_count.saturating_mul(2);
        let verify_total_bytes = stats.logical_bytes.saturating_mul(2);
        on_progress(ActionProgress {
            phase: "verifying_sha256".to_string(),
            phase_label: "3/6 校验源目录与目标暂存的 SHA-256 完整性".to_string(),
            files_done: 0,
            files_total: Some(verify_total_files),
            bytes_done: 0,
            bytes_total: Some(verify_total_bytes),
            percent: Some(0),
            cancellable: true,
            current_item: None,
        });

        let verify_res: Result<Sha256TreeManifest, ActionError> = (|| {
            let mut verified_files = 0u64;
            let mut verified_bytes = 0u64;
            let src_tree = compute_sha256_tree_with_progress_and_cancel(
                source,
                false,
                cancel,
                &mut |inc_files, inc_bytes, item| {
                    verified_files = verified_files.saturating_add(inc_files);
                    verified_bytes = verified_bytes.saturating_add(inc_bytes);
                    let pct = compute_percent(
                        verified_bytes,
                        verify_total_bytes,
                        verified_files,
                        verify_total_files,
                    );
                    on_progress(ActionProgress {
                        phase: "verifying_sha256".to_string(),
                        phase_label: "3/6 校验源目录与目标暂存的 SHA-256 完整性".to_string(),
                        files_done: verified_files,
                        files_total: Some(verify_total_files),
                        bytes_done: verified_bytes,
                        bytes_total: Some(verify_total_bytes),
                        percent: pct,
                        cancellable: true,
                        current_item: item,
                    });
                },
            )?;
            let staging_tree = compute_sha256_tree_with_progress_and_cancel(
                &staging,
                false,
                cancel,
                &mut |inc_files, inc_bytes, item| {
                    verified_files = verified_files.saturating_add(inc_files);
                    verified_bytes = verified_bytes.saturating_add(inc_bytes);
                    let pct = compute_percent(
                        verified_bytes,
                        verify_total_bytes,
                        verified_files,
                        verify_total_files,
                    );
                    on_progress(ActionProgress {
                        phase: "verifying_sha256".to_string(),
                        phase_label: "3/6 校验源目录与目标暂存的 SHA-256 完整性".to_string(),
                        files_done: verified_files,
                        files_total: Some(verify_total_files),
                        bytes_done: verified_bytes,
                        bytes_total: Some(verify_total_bytes),
                        percent: pct,
                        cancellable: true,
                        current_item: item,
                    });
                },
            )?;
            verify_sha256_trees(source, &staging, &src_tree, &staging_tree)?;
            Ok(src_tree)
        })();

        let verified_tree = match verify_res {
            Ok(t) => t,
            Err(err) => {
                let is_cancelled = matches!(err, ActionError::Cancelled { .. });
                let _ = remove_path_cleanly(&staging);
                if is_cancelled {
                    on_progress(ActionProgress {
                        phase: "cancelled".to_string(),
                        phase_label: "已取消搬家并清理暂存，原目录保持完整".to_string(),
                        files_done: 0,
                        files_total: Some(stats.file_count),
                        bytes_done: 0,
                        bytes_total: Some(stats.logical_bytes),
                        percent: None,
                        cancellable: false,
                        current_item: None,
                    });
                    return Err(err);
                }
                return Ok(privileged_junction_response_from_action_error(err));
            }
        };

        if cancel.is_some_and(CancelToken::is_cancelled) {
            let _ = remove_path_cleanly(&staging);
            return Err(ActionError::Cancelled {
                phase: "verifying_sha256".to_string(),
                message: "搬家在切换前已取消并清理暂存，原目录保持完整".to_string(),
            });
        }

        Ok(PrivilegedJunctionResponse::CopyAndVerifyStaging(
            JunctionStagingFsOutcome {
                source_path: normalize_display_path(source),
                target_path: normalize_display_path(target),
                staging_path: normalize_display_path(&staging),
                file_count: verified_tree.file_count,
                dir_count: verified_tree.dir_count,
                logical_bytes: verified_tree.logical_bytes,
                physical_bytes: verified_tree.physical_bytes,
                sha256_root: verified_tree.sha256_root,
            },
        ))
    }

    fn execute_privileged_swap_and_activate<P>(
        &self,
        source: &Path,
        target: &Path,
        expected_sha256_root: &str,
        client_sid: Option<&str>,
        on_progress: &mut P,
    ) -> Result<PrivilegedJunctionResponse, ActionError>
    where
        P: FnMut(ActionProgress),
    {
        let expected_hash = expected_sha256_root.trim().to_ascii_lowercase();
        if !is_valid_sha256_hex(&expected_hash) {
            return Err(ActionError::InvalidCommandParameter {
                template_id: "execute_junction_action",
                parameter: "expected_sha256_root",
                reason: "expected_sha256_root must be a 64-character hex SHA-256 digest"
                    .to_string(),
            });
        }

        let staging = junction_staging_path(target)?;
        let backup = junction_backup_path(source)?;
        validate_no_temp_path_collision(source, target, &staging, &backup)?;

        let source_domain = self
            .guard
            .classify_privileged_junction_source_domain(&source.to_string_lossy())?;
        if source_domain == PrivilegedJunctionSourceDomain::SystemProtected {
            ensure_system_protected_target_ancestors_safe(target, client_sid)?;
        }

        // Re-verify Restart Manager lock BEFORE mutating `<staging>` -> `<target>` or `<source>`.
        let lock_opts = LockCheckOptions::default();
        if let Err(err) = self
            .lock_inspector
            .inspect_path(source, &lock_opts)
            .and_then(|r| r.ensure_unlocked())
        {
            let mut cleaned_staging = false;
            let mut cleanup_failed = false;
            if path_exists_symlink(&staging).unwrap_or(false) {
                match remove_path_cleanly(&staging) {
                    Ok(()) => cleaned_staging = true,
                    Err(_) => cleanup_failed = true,
                }
            }
            if cleanup_failed {
                return Ok(PrivilegedJunctionResponse::SwapAndActivate(
                    JunctionSwapFsOutcome::InterruptedAt {
                        state: JunctionState::Verified,
                        sha256_root: Some(expected_hash),
                        error_code: err.code().to_string(),
                        message: format!(
                            "{err} (failed to clean staging directory '{}')",
                            staging.display()
                        ),
                    },
                ));
            }
            return Ok(PrivilegedJunctionResponse::SwapAndActivate(
                JunctionSwapFsOutcome::RolledBack {
                    rolled_back_from: JunctionState::Verified,
                    cleaned_staging,
                    cleaned_target: false,
                    restored_backup: false,
                    removed_junction: false,
                    error_code: err.code().to_string(),
                    message: err.to_string(),
                },
            ));
        }

        let measured_size = measure_junction_source_tree(source)
            .map(|s| s.physical_bytes)
            .unwrap_or(0);

        let now_ms = current_epoch_ms();
        let entry = JunctionLedgerEntry {
            id: generate_junction_id(now_ms),
            source_path: normalize_display_path(source),
            target_path: normalize_display_path(target),
            size_bytes: measured_size,
            state: JunctionState::Verified,
            sha256_root: Some(expected_hash),
            created_at: now_ms,
            updated_at: now_ms,
        };
        let mut mem_store = JunctionStore::open_in_memory()?;
        mem_store.begin_preflight_entry(&entry, None)?;

        let mut noop_hook = |_| JunctionHookAction::Continue;
        match self.execute_from_state_with_progress(
            &mut mem_store,
            &entry.id,
            &JunctionMigrateOptions::default(),
            None,
            None,
            &mut noop_hook,
            on_progress,
        ) {
            Ok(report) => {
                // R2-P1-1: Never silently ignore target ACL hardening/grant errors.
                apply_privileged_target_acl(target, source_domain, client_sid)?;
                let is_cross_volume = !paths_on_same_drive(source, target);
                Ok(PrivilegedJunctionResponse::SwapAndActivate(
                    JunctionSwapFsOutcome::Active {
                        source_path: report.entry.source_path,
                        target_path: report.entry.target_path,
                        file_count: report.file_count,
                        dir_count: report.dir_count,
                        logical_bytes: report.logical_bytes,
                        physical_bytes: report.entry.size_bytes,
                        sha256_root: report.sha256_root,
                        is_cross_volume,
                        reclaimed_source_volume_bytes: report.reclaimed_source_volume_bytes,
                    },
                ))
            }
            Err(err) => {
                let current = mem_store.get(&entry.id).ok().flatten();
                match current {
                    Some(cur) if cur.state == JunctionState::Restored => {
                        Ok(PrivilegedJunctionResponse::SwapAndActivate(
                            JunctionSwapFsOutcome::RolledBack {
                                rolled_back_from: JunctionState::Verified,
                                cleaned_staging: !path_exists_symlink(&staging).unwrap_or(true),
                                cleaned_target: !path_exists_symlink(target).unwrap_or(true),
                                restored_backup: !path_exists_symlink(&backup).unwrap_or(true),
                                removed_junction: !is_junction(source).unwrap_or(false),
                                error_code: err.code().to_string(),
                                message: err.to_string(),
                            },
                        ))
                    }
                    Some(cur)
                        if matches!(
                            cur.state,
                            JunctionState::Swapped | JunctionState::RollingBack
                        ) =>
                    {
                        Ok(PrivilegedJunctionResponse::SwapAndActivate(
                            JunctionSwapFsOutcome::InterruptedAt {
                                state: cur.state,
                                sha256_root: cur.sha256_root,
                                error_code: err.code().to_string(),
                                message: err.to_string(),
                            },
                        ))
                    }
                    _ => Ok(privileged_junction_response_from_action_error(err)),
                }
            }
        }
    }

    fn execute_privileged_recover_interrupted<P>(
        &self,
        entry: &JunctionLedgerEntry,
        strategy: RecoveryStrategy,
        client_sid: Option<&str>,
        cancel: Option<&CancelToken>,
        on_progress: &mut P,
    ) -> Result<PrivilegedJunctionResponse, ActionError>
    where
        P: FnMut(ActionProgress),
    {
        if !entry.state.is_interrupted() {
            return Ok(privileged_junction_response_from_action_error(
                ActionError::InvalidJunctionState {
                    id: entry.id.clone(),
                    current_state: entry.state.as_str().to_string(),
                    expected: "preflight|copying|verified|swapped|rolling_back",
                },
            ));
        }

        let mut mem_store = JunctionStore::open_in_memory()?;
        mem_store.begin_preflight_entry(entry, None)?;

        let source_domain = self
            .guard
            .classify_privileged_junction_source_domain(&entry.source_path)?;
        let task = diagnose_interrupted_entry(entry)?;
        let effective_strategy = match strategy {
            RecoveryStrategy::Auto => task.recommended_action,
            explicit => explicit,
        };

        // R2-P1-1: Enforce SystemProtected parent ACL guard on any Resume path (including Auto
        // resolving to Resume) and refuse direct Resume from Preflight/Copying where unhardened
        // intermediate parents or staging directories would otherwise be created.
        if source_domain == PrivilegedJunctionSourceDomain::SystemProtected
            && effective_strategy == RecoveryStrategy::Resume
        {
            let target = Path::new(&entry.target_path);
            ensure_system_protected_target_ancestors_safe(target, client_sid)?;
            if matches!(
                entry.state,
                JunctionState::Preflight | JunctionState::Copying
            ) {
                return Err(ActionError::InvalidJunctionPair {
                    source: entry.source_path.clone(),
                    target: entry.target_path.clone(),
                    reason: format!(
                        "privileged_junction_system_resume_requires_verified_staging: refusing to resume SystemProtected migration from '{}' state; please roll back and restart hardened CopyAndVerifyStaging",
                        entry.state.as_str()
                    ),
                });
            }
            let staging = junction_staging_path(target)?;
            if path_exists_symlink(&staging)? {
                apply_privileged_target_acl(&staging, source_domain, client_sid)?;
            }
            if path_exists_symlink(target)? {
                apply_privileged_target_acl(target, source_domain, client_sid)?;
            }
        }

        match self.recover_interrupted_with_progress_and_cancel(
            &mut mem_store,
            &entry.id,
            strategy,
            &JunctionMigrateOptions::default(),
            cancel,
            on_progress,
        ) {
            Ok(JunctionRecoveryOutcome::Resumed(report)) => {
                let target = Path::new(&entry.target_path);
                // R2-P1-1: Strictly propagate ACL hardening/grant errors instead of swallowing them.
                apply_privileged_target_acl(target, source_domain, client_sid)?;
                let is_cross_volume = !paths_on_same_drive(
                    Path::new(&entry.source_path),
                    Path::new(&entry.target_path),
                );
                Ok(PrivilegedJunctionResponse::RecoverInterrupted(
                    JunctionRecoverFsOutcome::Resumed {
                        file_count: report.file_count,
                        dir_count: report.dir_count,
                        logical_bytes: report.logical_bytes,
                        physical_bytes: report.entry.size_bytes,
                        sha256_root: report.sha256_root,
                        is_cross_volume,
                        reclaimed_source_volume_bytes: report.reclaimed_source_volume_bytes,
                    },
                ))
            }
            Ok(JunctionRecoveryOutcome::RolledBack(report)) => {
                Ok(PrivilegedJunctionResponse::RecoverInterrupted(
                    JunctionRecoverFsOutcome::RolledBack {
                        rolled_back_from: report.rolled_back_from,
                        cleaned_staging: report.cleaned_staging,
                        cleaned_target: report.cleaned_target,
                        restored_backup: report.restored_backup,
                        removed_junction: report.removed_junction,
                    },
                ))
            }
            Err(err @ ActionError::Cancelled { .. }) => Err(err),
            Err(err) if is_privileged_junction_auth_error(&err) => Err(err),
            Err(err) => Ok(privileged_junction_response_from_action_error(err)),
        }
    }

    fn execute_privileged_restore_active<P>(
        &self,
        entry: &JunctionLedgerEntry,
        cancel: Option<&CancelToken>,
        on_progress: &mut P,
    ) -> Result<PrivilegedJunctionResponse, ActionError>
    where
        P: FnMut(ActionProgress),
    {
        if entry.state != JunctionState::Active {
            return Ok(privileged_junction_response_from_action_error(
                ActionError::InvalidJunctionState {
                    id: entry.id.clone(),
                    current_state: entry.state.as_str().to_string(),
                    expected: JunctionState::Active.as_str(),
                },
            ));
        }
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "preflight".to_string(),
                message: "一键迁回在开始前已取消".to_string(),
            });
        }

        on_progress(ActionProgress {
            phase: "restore_active".to_string(),
            phase_label: "正在通过白名单提权通道将目录校验迁回原盘".to_string(),
            files_done: 0,
            files_total: None,
            bytes_done: 0,
            bytes_total: Some(entry.size_bytes),
            percent: None,
            cancellable: false,
            current_item: Some(entry.source_path.clone()),
        });

        let mut mem_store = JunctionStore::open_in_memory()?;
        mem_store.begin_preflight_entry(entry, None)?;

        match self.restore(
            &mut mem_store,
            &entry.id,
            &JunctionRestoreOptions::default(),
        ) {
            Ok(report) => {
                on_progress(ActionProgress {
                    phase: "done".to_string(),
                    phase_label: "已将目录完整校验迁回原盘".to_string(),
                    files_done: report.file_count,
                    files_total: Some(report.file_count),
                    bytes_done: report.logical_bytes,
                    bytes_total: Some(report.logical_bytes),
                    percent: Some(100),
                    cancellable: false,
                    current_item: None,
                });
                Ok(PrivilegedJunctionResponse::RestoreActive(
                    JunctionRestoreFsOutcome {
                        file_count: report.file_count,
                        dir_count: report.dir_count,
                        logical_bytes: report.logical_bytes,
                        physical_bytes: report.entry.size_bytes,
                        sha256_root: report.sha256_root,
                        was_cross_volume: report.was_cross_volume,
                        warnings: report.warnings,
                    },
                ))
            }
            Err(err) if is_privileged_junction_auth_error(&err) => Err(err),
            Err(err) => Ok(privileged_junction_response_from_action_error(err)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn junction_config_strict_1_1x_space_boundary_is_exact() {
        let cfg = JunctionConfig::default();
        assert_eq!(cfg.strict_min_free_bytes(0), 0);
        assert!(cfg.has_sufficient_space(0, 0));

        // For 1000 bytes, 1.1x = 1100; strictly `>` requires at least 1101 bytes.
        assert_eq!(cfg.strict_min_free_bytes(1000), 1101);
        assert!(!cfg.has_sufficient_space(1000, 1100));
        assert!(cfg.has_sufficient_space(1000, 1101));

        // Non-divisible size: 1001 * 1.1 = 1101.1 -> strict min integer is 1102.
        assert_eq!(cfg.strict_min_free_bytes(1001), 1102);
        assert!(!cfg.has_sufficient_space(1001, 1101));
        assert!(cfg.has_sufficient_space(1001, 1102));
    }

    #[cfg(windows)]
    #[test]
    fn mount_point_reparse_buffer_roundtrip_handles_unicode_paths() {
        let raw = r"D:\DiskPulse\搬家目录\模型权重";
        let buf = win_junction::build_mount_point_reparse_buffer(raw).unwrap();
        let parsed = win_junction::parse_mount_point_target(&buf).unwrap();
        assert_eq!(parsed, PathBuf::from(raw));
    }

    /// Resolves `std::env::temp_dir()` to its real long path without Windows `\\?\` verbatim
    /// prefix so tests stay consistent with `USERPROFILE` and `fs::canonicalize` on runners
    /// whose `%TEMP%` contains an 8.3 short segment (e.g. `%USERPROFILE%` shortened to 8.3 form).
    fn canonical_temp_dir() -> PathBuf {
        let raw = std::env::temp_dir();
        let resolved = std::fs::canonicalize(&raw).unwrap_or(raw);
        #[cfg(windows)]
        if let Some(s) = resolved.to_str() {
            if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
                return PathBuf::from(format!(r"\\{unc}"));
            }
            if let Some(stripped) = s.strip_prefix(r"\\?\") {
                return PathBuf::from(stripped);
            }
        }
        resolved
    }

    #[test]
    fn sha256_tree_is_deterministic_and_detects_single_byte_tamper() {
        let pid = std::process::id();
        let base = canonical_temp_dir().join(format!("diskpulse-jnc-tree-unit-{pid}"));
        let _ = remove_path_cleanly(&base);
        let a = base.join("a");
        let b = base.join("b");
        fs::create_dir_all(a.join("empty_sub")).unwrap();
        fs::create_dir_all(a.join("nested")).unwrap();
        fs::write(a.join("nested").join("weights.bin"), b"0123456789abcdef").unwrap();

        copy_dir_streaming_no_reparse(&a, &b).unwrap();

        let t_a = compute_sha256_tree(&a).unwrap();
        let t_b = compute_sha256_tree(&b).unwrap();
        assert_eq!(t_a.sha256_root.len(), 64);
        assert_eq!(t_a.file_count, 1);
        assert_eq!(t_a.dir_count, 3); // root + empty_sub + nested
        verify_sha256_trees(&a, &b, &t_a, &t_b).unwrap();

        // Flip a single byte in `b` while keeping file length identical!
        fs::write(b.join("nested").join("weights.bin"), b"0123456789abcdeF").unwrap();
        let t_b_tampered = compute_sha256_tree(&b).unwrap();
        assert_eq!(t_b_tampered.logical_bytes, t_a.logical_bytes);
        assert_ne!(t_b_tampered.sha256_root, t_a.sha256_root);
        let err = verify_sha256_trees(&a, &b, &t_a, &t_b_tampered).unwrap_err();
        assert_eq!(err.code(), "junction_verification_failed");
        assert!(err.to_string().contains("SHA-256 content mismatch"));

        let _ = remove_path_cleanly(&base);
    }

    #[cfg(windows)]
    #[test]
    fn p0_swapped_rollback_refuses_corrupted_backup_and_preserves_target() {
        let pid = std::process::id();
        let base = canonical_temp_dir().join(format!("diskpulse-jnc-p0-rb-{pid}"));
        let _ = remove_path_cleanly(&base);
        let source = base.join("src_data");
        let target = base.join("dst_data");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("alpha.bin"), b"alpha-critical").unwrap();
        fs::write(source.join("beta.bin"), b"beta-critical").unwrap();

        let mut store = JunctionStore::open_in_memory().unwrap();
        let guard = match std::env::var("USERPROFILE") {
            Ok(profile) => {
                PathGuard::from_current_process().with_verified_privileged_user_profile(profile)
            }
            Err(_) => PathGuard::from_current_process(),
        };
        let rm = crate::restart_manager::MockLockInspector::unlocked();
        let vol_probe = crate::quarantine::MockVolumeProbe::new(vec![
            crate::quarantine::VolumeCandidate::fixed("C:", 50 * 1024 * 1024 * 1024),
            crate::quarantine::VolumeCandidate::fixed("D:", 50 * 1024 * 1024 * 1024),
        ]);
        let mgr = JunctionManager::new(&guard, &rm, &vol_probe, JunctionConfig::default());

        // Simulate crash right after Step 5 read verification (state == Swapped, backup still exists).
        let err = mgr
            .migrate_with_hook(
                &mut store,
                &source,
                &target,
                &JunctionMigrateOptions::default(),
                |pt| {
                    if pt == JunctionHookPoint::AfterReadVerified {
                        JunctionHookAction::SimulateCrash("simulated crash before Step 5b".into())
                    } else {
                        JunctionHookAction::Continue
                    }
                },
            )
            .unwrap_err();
        assert_eq!(err.code(), "io_error");
        assert!(err.to_string().contains("simulated abrupt crash"));

        let entry = store
            .list(&JunctionLedgerFilter::default())
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(entry.state, JunctionState::Swapped);

        // Corrupt / partially delete `.diskpulse_bak` to simulate a half-deleted backup on disk.
        let backup = junction_backup_path(&source).unwrap();
        fs::remove_file(backup.join("alpha.bin")).unwrap();

        // Rollback MUST refuse to overwrite the live Junction or delete `<target>`!
        let rb_err = mgr
            .recover_interrupted(
                &mut store,
                &entry.id,
                RecoveryStrategy::Rollback,
                &JunctionMigrateOptions::default(),
            )
            .unwrap_err();
        assert_eq!(rb_err.code(), "junction_recovery_failed");
        assert!(
            target.join("alpha.bin").is_file(),
            "target must NEVER be deleted"
        );
        assert!(
            target.join("beta.bin").is_file(),
            "target must NEVER be deleted"
        );
        assert!(
            is_junction(&source).unwrap(),
            "live Junction must remain intact"
        );

        let _ = remove_junction(&source);
        let _ = remove_path_cleanly(&base);
    }

    #[cfg(windows)]
    #[test]
    fn p0_step5b_resume_cleans_deleting_backup_even_after_live_app_writes() {
        let pid = std::process::id();
        let base = canonical_temp_dir().join(format!("diskpulse-jnc-p0-5b-{pid}"));
        let _ = remove_path_cleanly(&base);
        let source = base.join("src_data");
        let target = base.join("dst_data");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("alpha.bin"), b"alpha-critical").unwrap();

        let mut store = JunctionStore::open_in_memory().unwrap();
        let guard = match std::env::var("USERPROFILE") {
            Ok(profile) => {
                PathGuard::from_current_process().with_verified_privileged_user_profile(profile)
            }
            Err(_) => PathGuard::from_current_process(),
        };
        let rm = crate::restart_manager::MockLockInspector::unlocked();
        let vol_probe = crate::quarantine::MockVolumeProbe::new(vec![
            crate::quarantine::VolumeCandidate::fixed("C:", 50 * 1024 * 1024 * 1024),
            crate::quarantine::VolumeCandidate::fixed("D:", 50 * 1024 * 1024 * 1024),
        ]);
        let mgr = JunctionManager::new(&guard, &rm, &vol_probe, JunctionConfig::default());

        let _ = mgr
            .migrate_with_hook(
                &mut store,
                &source,
                &target,
                &JunctionMigrateOptions::default(),
                |pt| {
                    if pt == JunctionHookPoint::AfterReadVerified {
                        JunctionHookAction::SimulateCrash("simulated crash in Step 5b".into())
                    } else {
                        JunctionHookAction::Continue
                    }
                },
            )
            .unwrap_err();

        let entry = store
            .list(&JunctionLedgerFilter::default())
            .unwrap()
            .pop()
            .unwrap();
        let backup = junction_backup_path(&source).unwrap();
        let deleting_backup = junction_backup_deleting_path(&source).unwrap();

        // Simulate Step 5b having atomically renamed `.diskpulse_bak` -> `.diskpulse_bak_deleting`
        // and then failing mid-deletion, while an app writes a new file through the live Junction.
        fs::rename(&backup, &deleting_backup).unwrap();
        fs::write(source.join("live_app_write.bin"), b"new-data-after-swap").unwrap();

        // Interrupted task diagnosis MUST disallow Rollback once `.diskpulse_bak` is gone.
        let diag = mgr.inspect_interrupted(&store).unwrap().pop().unwrap();
        assert!(
            !diag.can_rollback,
            "rollback must be forbidden once backup is renamed to deleting"
        );
        assert!(diag.can_resume);

        // Resuming MUST converge to Active, clean `.diskpulse_bak_deleting`, and keep live writes!
        let outcome = mgr
            .recover_interrupted(
                &mut store,
                &entry.id,
                RecoveryStrategy::Resume,
                &JunctionMigrateOptions::default(),
            )
            .unwrap();
        assert!(matches!(outcome, JunctionRecoveryOutcome::Resumed(_)));
        assert!(
            !deleting_backup.exists(),
            "residual deleting backup must be cleaned on resume"
        );
        assert_eq!(
            fs::read(target.join("live_app_write.bin")).unwrap(),
            b"new-data-after-swap"
        );

        let _ = remove_junction(&source);
        let _ = remove_path_cleanly(&base);
    }

    #[test]
    fn junction_cancel_during_copying_rolls_back_staging_and_leaves_source_untouched() {
        let pid = std::process::id();
        let base = canonical_temp_dir().join(format!("diskpulse-jnc-e22-cancel-copy-{pid}"));
        let _ = remove_path_cleanly(&base);
        let source = base.join("src_models");
        let target = base.join("dst_models");
        fs::create_dir_all(&source).unwrap();
        // Multi-chunk (> 64 KiB) files so cancel triggers mid-stream.
        fs::write(source.join("a.bin"), vec![0xABu8; 160 * 1024]).unwrap();
        fs::write(source.join("b.bin"), vec![0xCDu8; 160 * 1024]).unwrap();

        let mut store = JunctionStore::open_in_memory().unwrap();
        let guard = match std::env::var("USERPROFILE") {
            Ok(profile) => {
                PathGuard::from_current_process().with_verified_privileged_user_profile(profile)
            }
            Err(_) => PathGuard::from_current_process(),
        };
        let rm = crate::restart_manager::MockLockInspector::unlocked();
        let vol_probe = crate::quarantine::MockVolumeProbe::new(vec![
            crate::quarantine::VolumeCandidate::fixed("C:", 50 * 1024 * 1024 * 1024),
            crate::quarantine::VolumeCandidate::fixed("D:", 50 * 1024 * 1024 * 1024),
        ]);
        let mgr = JunctionManager::new(&guard, &rm, &vol_probe, JunctionConfig::default());

        let cancel = CancelToken::new();
        let cancel_clone = cancel.clone();
        let mut phases = Vec::new();
        let err = mgr
            .migrate_with_progress_and_cancel(
                &mut store,
                &source,
                &target,
                &JunctionMigrateOptions::default(),
                Some(&cancel),
                |ev| {
                    phases.push(ev.phase.clone());
                    if ev.phase == "copying" && ev.bytes_done > 0 {
                        cancel_clone.cancel();
                    }
                },
            )
            .unwrap_err();

        assert_eq!(err.code(), "operation_cancelled");
        assert!(phases.contains(&"copying".to_string()));
        assert!(phases.contains(&"rolling_back".to_string()));
        assert!(phases.contains(&"cancelled".to_string()));
        assert!(!junction_staging_path(&target).unwrap().exists());
        assert!(!target.exists());
        assert!(source.is_dir() && !is_junction(&source).unwrap_or(false));
        assert_eq!(fs::read(source.join("a.bin")).unwrap().len(), 160 * 1024);
        assert_eq!(fs::read(source.join("b.bin")).unwrap().len(), 160 * 1024);

        let entry = store
            .list(&JunctionLedgerFilter::default())
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(entry.state, JunctionState::Restored);

        let audit_count: i64 = store
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM audit_logs WHERE action_type = 'junction_rollback'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(audit_count, 1);

        let _ = remove_path_cleanly(&base);
    }

    #[test]
    fn junction_cancel_during_sha256_rolls_back_and_cancel_after_swapping_is_ignored() {
        let pid = std::process::id();
        let base = canonical_temp_dir().join(format!("diskpulse-jnc-e22-cancel-sha-{pid}"));
        let _ = remove_path_cleanly(&base);
        let source = base.join("src_data");
        let target = base.join("dst_data");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("w1.bin"), vec![0x11u8; 128 * 1024]).unwrap();
        fs::write(source.join("w2.bin"), vec![0x22u8; 128 * 1024]).unwrap();

        let mut store = JunctionStore::open_in_memory().unwrap();
        let guard = match std::env::var("USERPROFILE") {
            Ok(profile) => {
                PathGuard::from_current_process().with_verified_privileged_user_profile(profile)
            }
            Err(_) => PathGuard::from_current_process(),
        };
        let rm = crate::restart_manager::MockLockInspector::unlocked();
        let vol_probe = crate::quarantine::MockVolumeProbe::new(vec![
            crate::quarantine::VolumeCandidate::fixed("C:", 50 * 1024 * 1024 * 1024),
            crate::quarantine::VolumeCandidate::fixed("D:", 50 * 1024 * 1024 * 1024),
        ]);
        let mgr = JunctionManager::new(&guard, &rm, &vol_probe, JunctionConfig::default());

        // 1. Cancel during verifying_sha256 -> safe rollback, staging removed, source untouched.
        let cancel1 = CancelToken::new();
        let cancel1_clone = cancel1.clone();
        let err = mgr
            .migrate_with_progress_and_cancel(
                &mut store,
                &source,
                &target,
                &JunctionMigrateOptions::default(),
                Some(&cancel1),
                |ev| {
                    if ev.phase == "verifying_sha256" && ev.bytes_done > 0 {
                        cancel1_clone.cancel();
                    }
                },
            )
            .unwrap_err();
        assert_eq!(err.code(), "operation_cancelled");
        assert!(!junction_staging_path(&target).unwrap().exists());
        assert!(!target.exists());
        assert!(source.is_dir() && !is_junction(&source).unwrap_or(false));

        // 2. Re-run migration and trigger cancel AFTER `swapping` begins (`cancellable == false`).
        // Atomic swap must finish cleanly to Active!
        let cancel2 = CancelToken::new();
        let cancel2_clone = cancel2.clone();
        let mut saw_non_cancellable_swap = false;
        let mut phases = Vec::new();
        let report = mgr
            .migrate_with_progress_and_cancel(
                &mut store,
                &source,
                &target,
                &JunctionMigrateOptions::default(),
                Some(&cancel2),
                |ev| {
                    if phases.last() != Some(&ev.phase) {
                        phases.push(ev.phase.clone());
                    }
                    if ev.phase == "swapping" {
                        assert!(!ev.cancellable, "swapping must be marked non-cancellable");
                        saw_non_cancellable_swap = true;
                        cancel2_clone.cancel();
                    }
                },
            )
            .unwrap();
        assert!(saw_non_cancellable_swap);
        assert_eq!(report.entry.state, JunctionState::Active);
        assert!(is_junction(&source).unwrap_or(false));
        assert_eq!(
            phases,
            vec![
                "preflight",
                "copying",
                "verifying_sha256",
                "swapping",
                "read_verify",
                "cleanup_backup",
                "done"
            ]
        );

        let _ = remove_junction(&source);
        let _ = remove_path_cleanly(&base);
    }

    #[test]
    fn e51b_privileged_junction_op_full_lifecycle_cancel_recover_and_restore() {
        let pid = std::process::id();
        let base = canonical_temp_dir().join(format!("diskpulse-jnc-e51b-priv-{pid}"));
        let _ = remove_path_cleanly(&base);

        let allowed_root = base.join("AllowedProgramFiles");
        let source = allowed_root.join("VendorApp");
        let target = base.join("MovedTarget").join("VendorApp");
        fs::create_dir_all(source.join("sub")).unwrap();
        fs::write(source.join("app.bin"), vec![0xABu8; 64 * 1024]).unwrap();
        fs::write(source.join("sub").join("cfg.json"), b"{\"ok\":true}").unwrap();

        let allowed_root_canon = canonicalize_action_path(&allowed_root.to_string_lossy()).unwrap();
        let allowed_roots = vec![allowed_root_canon];

        let guard = match std::env::var("USERPROFILE") {
            Ok(profile) => {
                PathGuard::from_current_process().with_verified_privileged_user_profile(profile)
            }
            Err(_) => PathGuard::from_current_process(),
        };
        let rm = crate::restart_manager::MockLockInspector::unlocked();
        let vol_probe = crate::quarantine::MockVolumeProbe::new(vec![
            crate::quarantine::VolumeCandidate::fixed("C:", 50 * 1024 * 1024 * 1024),
            crate::quarantine::VolumeCandidate::fixed("D:", 50 * 1024 * 1024 * 1024),
        ]);
        let mgr = JunctionManager::new(&guard, &rm, &vol_probe, JunctionConfig::default());

        // 0. Non-whitelisted source MUST fail with auth error (never allowed).
        let unauth_src = base.join("OutsideRoot").join("EvilApp");
        fs::create_dir_all(&unauth_src).unwrap();
        let auth_err = mgr
            .execute_privileged_op_with_progress_and_cancel(
                &PrivilegedJunctionOp::PlanMigrate {
                    source_path: unauth_src,
                    target_path: target.clone(),
                },
                None,
                Some(&allowed_roots),
                None,
                |_| {},
            )
            .unwrap_err();
        assert!(is_privileged_junction_auth_error(&auth_err));

        // 1. PlanMigrate succeeds on whitelisted source.
        let plan_resp = mgr
            .execute_privileged_op_with_progress_and_cancel(
                &PrivilegedJunctionOp::PlanMigrate {
                    source_path: source.clone(),
                    target_path: target.clone(),
                },
                None,
                Some(&allowed_roots),
                None,
                |_| {},
            )
            .unwrap();
        let plan = match plan_resp {
            PrivilegedJunctionResponse::PlanMigrate(p) => p,
            other => panic!("expected PlanMigrate, got {other:?}"),
        };
        assert_eq!(plan.file_count, 2);

        // 2. Cancel during CopyAndVerifyStaging -> cleans staging & leaves source untouched.
        let cancel = CancelToken::new();
        let cancel_clone = cancel.clone();
        let cancel_err = mgr
            .execute_privileged_op_with_progress_and_cancel(
                &PrivilegedJunctionOp::CopyAndVerifyStaging {
                    source_path: source.clone(),
                    target_path: target.clone(),
                },
                None,
                Some(&allowed_roots),
                Some(&cancel),
                |ev| {
                    if ev.phase == "copying" {
                        cancel_clone.cancel();
                    }
                },
            )
            .unwrap_err();
        assert_eq!(cancel_err.code(), "operation_cancelled");
        assert!(!junction_staging_path(&target).unwrap().exists());
        assert!(source.is_dir() && !is_junction(&source).unwrap_or(false));

        // 3. Full two-phase CopyAndVerifyStaging -> SwapAndActivate with UI ledger sync.
        let mut ui_store = JunctionStore::open_in_memory().unwrap();
        let now_ms = current_epoch_ms();
        let ledger_entry = ui_store.begin_privileged_copying(&plan, now_ms).unwrap();

        let mut phases = Vec::new();
        let copy_resp = mgr
            .execute_privileged_op_with_progress_and_cancel(
                &PrivilegedJunctionOp::CopyAndVerifyStaging {
                    source_path: source.clone(),
                    target_path: target.clone(),
                },
                None,
                Some(&allowed_roots),
                None,
                |ev| {
                    if phases.last() != Some(&ev.phase) {
                        phases.push(ev.phase);
                    }
                },
            )
            .unwrap();
        let staging_outcome = match copy_resp {
            PrivilegedJunctionResponse::CopyAndVerifyStaging(s) => s,
            other => panic!("expected CopyAndVerifyStaging, got {other:?}"),
        };
        assert!(phases.contains(&"copying".to_string()));
        assert!(phases.contains(&"verifying_sha256".to_string()));
        assert!(source.is_dir() && !is_junction(&source).unwrap_or(false));
        ui_store
            .mark_privileged_verified(&ledger_entry.id, &staging_outcome.sha256_root, now_ms + 1)
            .unwrap();

        // Wrong expected_sha256_root during SwapAndActivate -> auto-rollback!
        let bad_hash = "0".repeat(64);
        let bad_swap = mgr
            .execute_privileged_op_with_progress_and_cancel(
                &PrivilegedJunctionOp::SwapAndActivate {
                    source_path: source.clone(),
                    target_path: target.clone(),
                    expected_sha256_root: bad_hash,
                },
                None,
                Some(&allowed_roots),
                None,
                |_| {},
            )
            .unwrap();
        assert!(matches!(
            bad_swap,
            PrivilegedJunctionResponse::SwapAndActivate(JunctionSwapFsOutcome::RolledBack { .. })
        ));
        assert!(source.is_dir() && !is_junction(&source).unwrap_or(false));
        assert!(!junction_staging_path(&target).unwrap().exists());

        // Re-copy & SwapAndActivate with real hash -> Active!
        let copy2 = match mgr
            .execute_privileged_op_with_progress_and_cancel(
                &PrivilegedJunctionOp::CopyAndVerifyStaging {
                    source_path: source.clone(),
                    target_path: target.clone(),
                },
                None,
                Some(&allowed_roots),
                None,
                |_| {},
            )
            .unwrap()
        {
            PrivilegedJunctionResponse::CopyAndVerifyStaging(s) => s,
            other => panic!("expected CopyAndVerifyStaging, got {other:?}"),
        };
        let swap_ok = match mgr
            .execute_privileged_op_with_progress_and_cancel(
                &PrivilegedJunctionOp::SwapAndActivate {
                    source_path: source.clone(),
                    target_path: target.clone(),
                    expected_sha256_root: copy2.sha256_root.clone(),
                },
                None,
                Some(&allowed_roots),
                None,
                |_| {},
            )
            .unwrap()
        {
            PrivilegedJunctionResponse::SwapAndActivate(JunctionSwapFsOutcome::Active {
                file_count,
                dir_count,
                logical_bytes,
                physical_bytes,
                sha256_root,
                is_cross_volume,
                reclaimed_source_volume_bytes,
                ..
            }) => ui_store
                .record_privileged_active(
                    &ledger_entry.id,
                    physical_bytes,
                    &sha256_root,
                    file_count,
                    dir_count,
                    logical_bytes,
                    is_cross_volume,
                    reclaimed_source_volume_bytes,
                    now_ms + 2,
                )
                .unwrap(),
            other => panic!("expected SwapAndActivate(Active), got {other:?}"),
        };
        assert_eq!(swap_ok.entry.state, JunctionState::Active);
        assert!(is_junction(&source).unwrap_or(false));

        // 4. RestoreActive -> restores real directory at `source` and removes `target`.
        let restore_resp = mgr
            .execute_privileged_op_with_progress_and_cancel(
                &PrivilegedJunctionOp::RestoreActive {
                    entry: swap_ok.entry.clone(),
                },
                None,
                Some(&allowed_roots),
                None,
                |_| {},
            )
            .unwrap();
        let restore_fs = match restore_resp {
            PrivilegedJunctionResponse::RestoreActive(r) => r,
            other => panic!("expected RestoreActive, got {other:?}"),
        };
        let restored = ui_store
            .record_privileged_restore(&swap_ok.entry.id, &restore_fs, now_ms + 3)
            .unwrap();
        assert_eq!(restored.entry.state, JunctionState::Restored);
        assert!(source.is_dir() && !is_junction(&source).unwrap_or(false));
        assert!(!target.exists());
        assert_eq!(
            fs::read(source.join("sub").join("cfg.json")).unwrap(),
            b"{\"ok\":true}"
        );

        // 5. RecoverInterrupted: simulate a crash after CopyAndVerifyStaging (`Verified` state with
        //    staging still on disk), then recover via Resume -> Active, then restore cleanly.
        let copy3 = match mgr
            .execute_privileged_op_with_progress_and_cancel(
                &PrivilegedJunctionOp::CopyAndVerifyStaging {
                    source_path: source.clone(),
                    target_path: target.clone(),
                },
                None,
                Some(&allowed_roots),
                None,
                |_| {},
            )
            .unwrap()
        {
            PrivilegedJunctionResponse::CopyAndVerifyStaging(s) => s,
            other => panic!("expected CopyAndVerifyStaging, got {other:?}"),
        };
        let interrupted_entry = JunctionLedgerEntry {
            id: generate_junction_id(now_ms + 10),
            source_path: normalize_display_path(&source),
            target_path: normalize_display_path(&target),
            size_bytes: copy3.physical_bytes,
            state: JunctionState::Verified,
            sha256_root: Some(copy3.sha256_root),
            created_at: now_ms + 10,
            updated_at: now_ms + 10,
        };
        let recover_resp = mgr
            .execute_privileged_op_with_progress_and_cancel(
                &PrivilegedJunctionOp::RecoverInterrupted {
                    entry: interrupted_entry,
                    strategy: RecoveryStrategy::Resume,
                },
                None,
                Some(&allowed_roots),
                None,
                |_| {},
            )
            .unwrap();
        assert!(matches!(
            recover_resp,
            PrivilegedJunctionResponse::RecoverInterrupted(
                JunctionRecoverFsOutcome::Resumed { .. }
            )
        ));
        assert!(is_junction(&source).unwrap_or(false));

        let _ = remove_junction(&source);
        let _ = remove_path_cleanly(&base);
    }

    #[test]
    fn p0_1_swap_and_activate_and_acl_helper_block_reparse_staging_and_ancestors() {
        let base =
            canonical_temp_dir().join(format!("diskpulse-jnc-p0-1-reparse-{}", std::process::id()));
        let _ = remove_path_cleanly(&base);
        let allowed_root = base.join("AllowedApps");
        let source = allowed_root.join("AppA");
        let victim = base.join("ProtectedVictim");
        let target_parent = base.join("UserControlled");
        let target = target_parent.join("AppA_Moved");
        let staging = junction_staging_path(&target).unwrap();

        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("app.bin"), b"payload").unwrap();
        fs::create_dir_all(&victim).unwrap();
        fs::create_dir_all(&target_parent).unwrap();

        // Pre-plant a real NTFS Junction at `<target>.diskpulse_staging` pointing to `victim`.
        create_junction(&staging, &victim).unwrap();

        // 1. Direct handle-level ACL helper MUST reject reparse points instead of following them.
        let acl_err = ensure_sid_read_write_access(&staging, "S-1-5-21-1-2-3-1001")
            .expect_err("ensure_sid_read_write_access must block reparse point staging dir");
        assert!(
            matches!(acl_err, ActionError::InvalidJunctionPair { ref reason, .. } if reason.contains("privileged_junction_reparse_blocked")),
            "unexpected ACL helper error: {acl_err:?}"
        );

        // 2. `SwapAndActivate` with pre-planted staging Junction MUST fail-closed in
        //    `authorize_privileged_op` before touching ACLs or verifying SHA-256.
        let guard = match std::env::var("USERPROFILE") {
            Ok(profile) => {
                PathGuard::from_current_process().with_verified_privileged_user_profile(profile)
            }
            Err(_) => PathGuard::from_current_process(),
        };
        let rm = crate::restart_manager::MockLockInspector::unlocked();
        let vol = crate::quarantine::MockVolumeProbe::new(vec![
            crate::quarantine::VolumeCandidate::fixed("C:", 50 * 1024 * 1024 * 1024),
            crate::quarantine::VolumeCandidate::fixed("D:", 50 * 1024 * 1024 * 1024),
        ]);
        let mgr = JunctionManager::new(&guard, &rm, &vol, JunctionConfig::default());
        let allowed_roots =
            vec![canonicalize_action_path(&allowed_root.to_string_lossy()).unwrap()];

        let swap_err = mgr
            .execute_privileged_op_with_progress_and_cancel(
                &PrivilegedJunctionOp::SwapAndActivate {
                    source_path: source.clone(),
                    target_path: target.clone(),
                    expected_sha256_root: "0".repeat(64),
                },
                Some("S-1-5-21-1-2-3-1001"),
                Some(&allowed_roots),
                None,
                |_| {},
            )
            .expect_err("SwapAndActivate must reject pre-planted staging Junction");
        assert!(
            is_privileged_junction_auth_error(&swap_err),
            "reparse staging rejection must be an auth error, got {swap_err:?}"
        );

        // 3. Reparse point on an ancestor directory MUST also be blocked.
        let _ = remove_junction(&staging);
        let real_parent = base.join("RealParent");
        let link_parent = base.join("LinkParent");
        fs::create_dir_all(real_parent.join("Nested")).unwrap();
        create_junction(&link_parent, &real_parent).unwrap();
        let nested_via_link = link_parent.join("Nested");
        let ancestor_err = ensure_sid_read_write_access(&nested_via_link, "S-1-5-21-1-2-3-1001")
            .expect_err("ancestor reparse point must be blocked");
        assert!(
            matches!(ancestor_err, ActionError::InvalidJunctionPair { ref reason, .. } if reason.contains("privileged_junction_reparse_blocked")),
            "unexpected ancestor error: {ancestor_err:?}"
        );

        let _ = remove_junction(&link_parent);
        let _ = remove_path_cleanly(&base);
    }

    #[test]
    fn p0_2_system_protected_domain_policy_and_parent_writability_guard() {
        assert_eq!(
            resolve_privileged_target_acl_policy(PrivilegedJunctionSourceDomain::SystemProtected),
            PrivilegedTargetAclPolicy::SystemProtectedReadOnly
        );
        assert_eq!(
            resolve_privileged_target_acl_policy(PrivilegedJunctionSourceDomain::UserOwnedPrograms),
            PrivilegedTargetAclPolicy::GrantClientSidModify
        );
        assert!(SYSTEM_PROTECTED_DIR_SDDL.starts_with("D:P"));
        assert!(SYSTEM_PROTECTED_DIR_SDDL.contains("(A;OICI;FA;;;SY)"));
        assert!(SYSTEM_PROTECTED_DIR_SDDL.contains("(A;OICI;FA;;;BA)"));
        assert!(SYSTEM_PROTECTED_DIR_SDDL.contains("(A;OICI;FRFX;;;BU)"));
        assert!(
            !SYSTEM_PROTECTED_DIR_SDDL.contains("FW;;;BU")
                && !SYSTEM_PROTECTED_DIR_SDDL.contains("FA;;;BU"),
            "Users must never receive write/full permissions in SYSTEM_PROTECTED_DIR_SDDL"
        );

        // Pre-existing user-created directory (owned/writable by current user or Users) MUST be
        // rejected as a parent for SystemProtected migrations.
        #[cfg(windows)]
        {
            let base = canonical_temp_dir()
                .join(format!("diskpulse-jnc-p0-2-parent-{}", std::process::id()));
            let _ = remove_path_cleanly(&base);
            let user_parent = base.join("UserDir");
            fs::create_dir_all(&user_parent).unwrap();
            let target = user_parent.join("MovedSvc");
            let err = ensure_system_protected_target_ancestors_safe(&target, None)
                .expect_err("user-writable existing parent must be blocked for SystemProtected");
            assert!(
                matches!(err, ActionError::InvalidJunctionPair { ref reason, .. } if reason.contains("privileged_junction_system_target_parent_writable")),
                "unexpected error: {err:?}"
            );
            let _ = remove_path_cleanly(&base);
        }
    }

    #[test]
    fn p1_5_step_4b_lock_failure_rolls_back_renamed_target_and_returns_rolled_back() {
        use std::sync::atomic::AtomicUsize;

        struct LockOnSecondCallInspector {
            calls: AtomicUsize,
        }
        impl LockInspector for LockOnSecondCallInspector {
            fn inspect_files(
                &self,
                target_path: &Path,
                files: &[PathBuf],
                options: &LockCheckOptions,
            ) -> Result<crate::restart_manager::LockCheckReport, ActionError> {
                let mut report = self.inspect_path(target_path, options)?;
                report.scanned_file_count = files.len();
                Ok(report)
            }

            fn inspect_path(
                &self,
                path: &Path,
                _options: &LockCheckOptions,
            ) -> Result<crate::restart_manager::LockCheckReport, ActionError> {
                let n = self.calls.fetch_add(1, Ordering::SeqCst);
                if n <= 1 {
                    // 1st check: CopyAndVerifyStaging preflight; 2nd check: SwapAndActivate entry pre-check.
                    Ok(crate::restart_manager::LockCheckReport {
                        target_path: path.to_path_buf(),
                        scanned_file_count: 1,
                        truncated: false,
                        processes: Vec::new(),
                        reboot_reasons: 0,
                    })
                } else {
                    // 3rd check: Step 4b (AFTER Step 4a already renamed `<staging>` -> `<target>`) -> LOCKED!
                    Ok(crate::restart_manager::LockCheckReport {
                        target_path: path.to_path_buf(),
                        scanned_file_count: 1,
                        truncated: false,
                        processes: vec![LockingProcess {
                            pid: 9876,
                            process_start_time_100ns: 133_500_000_000_000_000,
                            app_name: "BusyApp.exe".to_string(),
                            service_short_name: None,
                            app_type: crate::restart_manager::LockingAppType::MainWindow,
                            session_id: 1,
                            executable_path: Some(r"C:\Apps\BusyApp.exe".to_string()),
                            restartable: true,
                        }],
                        reboot_reasons: 0,
                    })
                }
            }
        }

        let base =
            canonical_temp_dir().join(format!("diskpulse-jnc-p1-5-step4b-{}", std::process::id()));
        let _ = remove_path_cleanly(&base);
        let allowed_root = base.join("AllowedApps");
        let source = allowed_root.join("AppLocked");
        let target = base.join("Moved").join("AppLocked");
        let staging = junction_staging_path(&target).unwrap();

        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("data.bin"), b"important-content").unwrap();

        let guard = match std::env::var("USERPROFILE") {
            Ok(profile) => {
                PathGuard::from_current_process().with_verified_privileged_user_profile(profile)
            }
            Err(_) => PathGuard::from_current_process(),
        };
        let rm = LockOnSecondCallInspector {
            calls: AtomicUsize::new(0),
        };
        let vol = crate::quarantine::MockVolumeProbe::new(vec![
            crate::quarantine::VolumeCandidate::fixed("C:", 50 * 1024 * 1024 * 1024),
            crate::quarantine::VolumeCandidate::fixed("D:", 50 * 1024 * 1024 * 1024),
        ]);
        let mgr = JunctionManager::new(&guard, &rm, &vol, JunctionConfig::default());
        let allowed_roots =
            vec![canonicalize_action_path(&allowed_root.to_string_lossy()).unwrap()];

        // Stage 1: CopyAndVerifyStaging succeeds -> creates verified `<staging>`.
        let copy_outcome = match mgr
            .execute_privileged_op_with_progress_and_cancel(
                &PrivilegedJunctionOp::CopyAndVerifyStaging {
                    source_path: source.clone(),
                    target_path: target.clone(),
                },
                None,
                Some(&allowed_roots),
                None,
                |_| {},
            )
            .unwrap()
        {
            PrivilegedJunctionResponse::CopyAndVerifyStaging(s) => s,
            other => panic!("expected CopyAndVerifyStaging, got {other:?}"),
        };
        assert!(staging.exists());

        // Stage 2: SwapAndActivate passes entry check, renames `<staging>` -> `<target>` in Step 4a,
        // then hits `LockedByProcesses` in Step 4b -> MUST clean `<target>` and return `RolledBack`.
        let swap_resp = mgr
            .execute_privileged_op_with_progress_and_cancel(
                &PrivilegedJunctionOp::SwapAndActivate {
                    source_path: source.clone(),
                    target_path: target.clone(),
                    expected_sha256_root: copy_outcome.sha256_root,
                },
                None,
                Some(&allowed_roots),
                None,
                |_| {},
            )
            .unwrap();
        match swap_resp {
            PrivilegedJunctionResponse::SwapAndActivate(JunctionSwapFsOutcome::RolledBack {
                cleaned_target,
                error_code,
                ..
            }) => {
                assert_eq!(error_code, "locked_by_processes");
                assert!(
                    cleaned_target,
                    "Step 4b lock rollback MUST clean the already-renamed `<target>` directory"
                );
            }
            other => panic!("expected SwapAndActivate(RolledBack), got {other:?}"),
        }

        // Verify zero orphaned copy left behind and source remains intact.
        assert!(
            !target.exists(),
            "renamed `<target>` must not remain orphaned on disk"
        );
        assert!(!staging.exists(), "`<staging>` must not remain on disk");
        assert!(source.is_dir() && !is_junction(&source).unwrap_or(false));
        assert_eq!(
            fs::read(source.join("data.bin")).unwrap(),
            b"important-content"
        );

        let _ = remove_path_cleanly(&base);
    }

    #[cfg(windows)]
    #[test]
    fn r2_p0_1_open_dir_handle_no_reparse_blocks_ancestor_junction_toctou() {
        use windows::Win32::Storage::FileSystem::READ_CONTROL;

        let base = canonical_temp_dir().join(format!(
            "diskpulse-jnc-r2-p0-1-toctou-{}",
            std::process::id()
        ));
        let _ = remove_path_cleanly(&base);

        let real_parent = base.join("VictimRealRoot");
        let real_nested = real_parent.join("Tasks");
        let link_parent = base.join("MovedAncestor");
        fs::create_dir_all(&real_nested).unwrap();

        // Create a genuine NTFS Junction at `MovedAncestor` -> `VictimRealRoot`.
        create_junction(&link_parent, &real_parent).unwrap();
        let nested_via_ancestor_junction = link_parent.join("Tasks");

        // 1. Standard entry point blocks ancestor reparse point immediately in pre-check.
        let precheck_err = match win_acl::open_dir_handle_no_reparse(
            &nested_via_ancestor_junction,
            READ_CONTROL.0,
        ) {
            Ok(_) => panic!("open_dir_handle_no_reparse must reject ancestor Junction path"),
            Err(err) => err,
        };
        assert!(
            matches!(precheck_err, ActionError::InvalidJunctionPair { ref reason, .. } if reason.contains("privileged_junction_reparse_blocked")),
            "expected privileged_junction_reparse_blocked, got {precheck_err:?}"
        );

        // 2. Direct call to `open_dir_handle_no_reparse_inner` simulates the exact TOCTOU window
        //    where `MovedAncestor` is swapped to a Junction AFTER `ensure_path_and_ancestors_no_reparse`
        //    and BEFORE `CreateFileW`. Because `expected_canon` is constructed via `GetLongPathNameW`
        //    without dereferencing Junctions (no `std::fs::canonicalize`), `GetFinalPathNameByHandleW`
        //    resolves to `VictimRealRoot\Tasks` != `MovedAncestor\Tasks` and MUST fail closed with
        //    `privileged_junction_path_escape_blocked`.
        let toctou_err = match win_acl::open_dir_handle_no_reparse_inner(
            &nested_via_ancestor_junction,
            READ_CONTROL.0,
        ) {
            Ok(_) => panic!(
                "open_dir_handle_no_reparse_inner must fail closed on ancestor Junction TOCTOU"
            ),
            Err(err) => err,
        };
        assert!(
            matches!(toctou_err, ActionError::InvalidJunctionPair { ref reason, .. } if reason.contains("privileged_junction_path_escape_blocked")),
            "expected privileged_junction_path_escape_blocked on ancestor Junction TOCTOU, got {toctou_err:?}"
        );
        assert!(
            is_privileged_junction_auth_error(&toctou_err),
            "path escape block must be classified as an auth error"
        );

        // 3. Genuine non-reparse real directory succeeds cleanly.
        assert!(
            win_acl::open_dir_handle_no_reparse(&real_nested, READ_CONTROL.0).is_ok(),
            "real non-reparse directory must open cleanly"
        );

        let _ = remove_junction(&link_parent);
        let _ = remove_path_cleanly(&base);
    }

    #[cfg(windows)]
    #[test]
    fn r2_p1_1_recover_interrupted_enforces_system_protected_parent_acl_and_propagates_acl_errors()
    {
        let guard = match std::env::var("USERPROFILE") {
            Ok(profile) => {
                PathGuard::from_current_process().with_verified_privileged_user_profile(profile)
            }
            Err(_) => PathGuard::from_current_process(),
        };
        let rm = crate::restart_manager::MockLockInspector::unlocked();
        let vol = crate::quarantine::MockVolumeProbe::new(vec![
            crate::quarantine::VolumeCandidate::fixed("C:", 50 * 1024 * 1024 * 1024),
            crate::quarantine::VolumeCandidate::fixed("D:", 50 * 1024 * 1024 * 1024),
        ]);
        let mgr = JunctionManager::new(&guard, &rm, &vol, JunctionConfig::default());

        // Part A: `RecoverInterrupted(Resume)` on a `SystemProtected` (`Program Files`) source
        // targeting a user-owned existing parent directory (outside `<Drive>:\Users\...`) MUST
        // fail closed with `privileged_junction_system_target_parent_writable` across Preflight,
        // Copying, and Verified states.
        let workspace_target = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("target")
            .join(format!("diskpulse-r2-p1-1-sys-{}", std::process::id()));
        let _ = remove_path_cleanly(&workspace_target);
        let user_owned_parent = workspace_target.join("UserOwnedDir");
        fs::create_dir_all(&user_owned_parent).unwrap();

        let parent_canon = canonicalize_action_path(&user_owned_parent.to_string_lossy()).unwrap();
        // Ensure our chosen parent is not under `\Users\` so it specifically exercises the
        // ancestor ACL gate inside `execute_privileged_recover_interrupted` rather than the
        // lexical `\Users\` check in `authorize_privileged_op`.
        assert!(
            !parent_canon.contains(r"\users\"),
            "test target parent '{parent_canon}' unexpectedly lies under \\Users\\"
        );

        let sys_source = PathBuf::from(r"C:\Program Files\DiskPulseR2P1VendorSvc");
        let sys_target = user_owned_parent.join("VendorSvc");
        let now_ms = current_epoch_ms();

        for (state, hash) in [
            (JunctionState::Preflight, None),
            (JunctionState::Copying, None),
            (JunctionState::Verified, Some("a".repeat(64))),
        ] {
            let entry = JunctionLedgerEntry {
                id: format!("jnc-r2-p1-1-{}", state.as_str()),
                source_path: normalize_display_path(&sys_source),
                target_path: normalize_display_path(&sys_target),
                size_bytes: 4096,
                state,
                sha256_root: hash,
                created_at: now_ms,
                updated_at: now_ms,
            };
            let err = mgr
                .execute_privileged_op_with_progress_and_cancel(
                    &PrivilegedJunctionOp::RecoverInterrupted {
                        entry,
                        strategy: RecoveryStrategy::Resume,
                    },
                    None,
                    None,
                    None,
                    |_| {},
                )
                .expect_err(&format!(
                    "SystemProtected RecoverInterrupted(Resume) from '{}' under user-owned parent MUST fail closed",
                    state.as_str()
                ));
            assert!(
                matches!(err, ActionError::InvalidJunctionPair { ref reason, .. } if reason.contains("privileged_junction_system_target_parent_writable")),
                "expected privileged_junction_system_target_parent_writable for state '{}', got {err:?}",
                state.as_str()
            );
            assert!(is_privileged_junction_auth_error(&err));
        }
        let _ = remove_path_cleanly(&workspace_target);

        // Part B & C: `SwapAndActivate` and `RecoverInterrupted(Resume)` MUST strictly propagate
        // `apply_privileged_target_acl` errors instead of silently ignoring them via `let _ =`.
        let base = canonical_temp_dir().join(format!(
            "diskpulse-jnc-r2-p1-1-acl-prop-{}",
            std::process::id()
        ));
        let _ = remove_path_cleanly(&base);
        let allowed_root = base.join("AllowedApps");
        let allowed_roots =
            vec![canonicalize_action_path(&allowed_root.to_string_lossy()).unwrap()];

        // Part B: SwapAndActivate with invalid client_sid triggers `apply_privileged_target_acl` error.
        let src_b = allowed_root.join("AppSwapAclErr");
        let dst_b = base.join("Moved").join("AppSwapAclErr");
        fs::create_dir_all(&src_b).unwrap();
        fs::write(src_b.join("app.bin"), b"swap-acl-test").unwrap();

        let copy_b = match mgr
            .execute_privileged_op_with_progress_and_cancel(
                &PrivilegedJunctionOp::CopyAndVerifyStaging {
                    source_path: src_b.clone(),
                    target_path: dst_b.clone(),
                },
                None,
                Some(&allowed_roots),
                None,
                |_| {},
            )
            .unwrap()
        {
            PrivilegedJunctionResponse::CopyAndVerifyStaging(s) => s,
            other => panic!("expected CopyAndVerifyStaging, got {other:?}"),
        };

        let swap_acl_err = mgr
            .execute_privileged_op_with_progress_and_cancel(
                &PrivilegedJunctionOp::SwapAndActivate {
                    source_path: src_b.clone(),
                    target_path: dst_b.clone(),
                    expected_sha256_root: copy_b.sha256_root,
                },
                Some("NOT-A-VALID-SID"),
                Some(&allowed_roots),
                None,
                |_| {},
            )
            .expect_err("SwapAndActivate MUST propagate apply_privileged_target_acl failure instead of returning Active");
        assert!(
            matches!(swap_acl_err, ActionError::InvalidPath { ref reason, .. } if reason.contains("invalid SID")),
            "unexpected SwapAndActivate ACL error: {swap_acl_err:?}"
        );
        let _ = remove_junction(&src_b);

        // Part C: RecoverInterrupted(Resume) with invalid client_sid triggers `apply_privileged_target_acl` error.
        let src_c = allowed_root.join("AppRecoverAclErr");
        let dst_c = base.join("Moved").join("AppRecoverAclErr");
        fs::create_dir_all(&src_c).unwrap();
        fs::write(src_c.join("app.bin"), b"recover-acl-test").unwrap();

        let copy_c = match mgr
            .execute_privileged_op_with_progress_and_cancel(
                &PrivilegedJunctionOp::CopyAndVerifyStaging {
                    source_path: src_c.clone(),
                    target_path: dst_c.clone(),
                },
                None,
                Some(&allowed_roots),
                None,
                |_| {},
            )
            .unwrap()
        {
            PrivilegedJunctionResponse::CopyAndVerifyStaging(s) => s,
            other => panic!("expected CopyAndVerifyStaging, got {other:?}"),
        };

        let verified_entry = JunctionLedgerEntry {
            id: generate_junction_id(now_ms + 99),
            source_path: normalize_display_path(&src_c),
            target_path: normalize_display_path(&dst_c),
            size_bytes: copy_c.physical_bytes,
            state: JunctionState::Verified,
            sha256_root: Some(copy_c.sha256_root),
            created_at: now_ms + 99,
            updated_at: now_ms + 99,
        };
        let recover_acl_err = mgr
            .execute_privileged_op_with_progress_and_cancel(
                &PrivilegedJunctionOp::RecoverInterrupted {
                    entry: verified_entry,
                    strategy: RecoveryStrategy::Resume,
                },
                Some("NOT-A-VALID-SID"),
                Some(&allowed_roots),
                None,
                |_| {},
            )
            .expect_err("RecoverInterrupted(Resume) MUST propagate apply_privileged_target_acl failure instead of returning Resumed");
        assert!(
            matches!(recover_acl_err, ActionError::InvalidPath { ref reason, .. } if reason.contains("invalid SID")),
            "unexpected RecoverInterrupted ACL error: {recover_acl_err:?}"
        );

        let _ = remove_junction(&src_c);
        let _ = remove_path_cleanly(&base);
    }
}
