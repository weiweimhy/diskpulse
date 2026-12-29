//! V1.8 SQLite ledger for USN governance advisory cooldowns & path mutes
//! (`usn_advisory_cooldowns`, `E6.1a`, Spec 10 §3.2 & §6.2).
//!
//! Owned exclusively by the normal-privilege UI process inside `<data_dir>/diskpulse.db`
//! (`DiskPulseSvc.exe` remains pure read-only USN tracking and never touches this table).

use std::fmt;
use std::fs;
use std::path::Path;
use std::str::FromStr;

use core_protocol::DataDirResolution;
use rusqlite::{params, types::Value, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::ActionError;
use crate::quarantine::{current_epoch_ms, sqlite_nonneg_to_u64, u64_to_sqlite_nonneg};

/// Exact V1.8 SQLite schema for `usn_advisory_cooldowns`
/// (`docs/specs/10-V1.8自治守护与卸载残留规格.md §3.2`).
pub const USN_ADVISORY_COOLDOWNS_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS usn_advisory_cooldowns (
    cooldown_key          TEXT PRIMARY KEY,
    volume                TEXT NOT NULL,
    path_prefix           TEXT NOT NULL,
    suggested_recipe_kind TEXT NOT NULL,
    action_taken          TEXT NOT NULL,
    cooldown_until_ms     INTEGER NOT NULL,
    baseline_delta_bytes  INTEGER NOT NULL DEFAULT 0,
    updated_at_ms         INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_usn_advisory_cooldowns_vol
    ON usn_advisory_cooldowns (volume, cooldown_until_ms);
"#;

/// Initializes `usn_advisory_cooldowns` and its index on an existing SQLite connection.
pub fn init_usn_cooldown_schema(conn: &Connection) -> Result<(), ActionError> {
    conn.execute_batch(USN_ADVISORY_COOLDOWNS_SCHEMA_SQL)?;
    Ok(())
}

/// Computes the canonical deterministic primary key `sha256(volume|norm_prefix|recipe_kind)`
/// (`Spec 10 §3.2 & §6.2`).
pub fn compute_usn_advisory_cooldown_key(
    volume: &str,
    path_prefix: &str,
    suggested_recipe_kind: &str,
) -> String {
    let vol_norm = normalize_volume_key(volume);
    let prefix_norm = normalize_prefix_key(path_prefix);
    let recipe_norm = suggested_recipe_kind.trim().to_ascii_lowercase();

    let mut hasher = Sha256::new();
    hasher.update(vol_norm.as_bytes());
    hasher.update(b"|");
    hasher.update(prefix_norm.as_bytes());
    hasher.update(b"|");
    hasher.update(recipe_norm.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn normalize_volume_key(volume: &str) -> String {
    let trimmed = volume.trim().trim_end_matches(['\\', '/']);
    let bytes = trimmed.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        format!("{}:", (bytes[0] as char).to_ascii_uppercase())
    } else {
        trimmed.to_ascii_uppercase()
    }
}

fn normalize_prefix_key(path_prefix: &str) -> String {
    let mut normalized = path_prefix.trim().replace('/', "\\");
    while normalized.len() > 3 && normalized.ends_with('\\') {
        normalized.pop();
    }
    normalized.to_ascii_lowercase()
}

/// Action recorded in `usn_advisory_cooldowns.action_taken` (Spec 10 §3.2 & §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsnAdvisoryActionTaken {
    Snoozed,
    Applied,
    Dismissed,
    Muted,
}

impl UsnAdvisoryActionTaken {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Snoozed => "snoozed",
            Self::Applied => "applied",
            Self::Dismissed => "dismissed",
            Self::Muted => "muted",
        }
    }
}

impl fmt::Display for UsnAdvisoryActionTaken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for UsnAdvisoryActionTaken {
    type Err = ActionError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "snoozed" => Ok(Self::Snoozed),
            "applied" => Ok(Self::Applied),
            "dismissed" => Ok(Self::Dismissed),
            "muted" => Ok(Self::Muted),
            other => Err(ActionError::CorruptedData {
                message: format!("unknown usn_advisory_cooldowns action_taken '{other}'"),
            }),
        }
    }
}

/// Persisted row in `usn_advisory_cooldowns` (Spec 10 §3.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsnAdvisoryCooldownRecord {
    pub cooldown_key: String,
    pub volume: String,
    pub path_prefix: String,
    pub suggested_recipe_kind: String,
    pub action_taken: UsnAdvisoryActionTaken,
    pub cooldown_until_ms: i64,
    pub baseline_delta_bytes: u64,
    pub updated_at_ms: i64,
}

/// Input payload for inserting or updating a `usn_advisory_cooldowns` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertUsnAdvisoryCooldown {
    /// Optional explicit key; when `None`, computed automatically via
    /// [`compute_usn_advisory_cooldown_key`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cooldown_key: Option<String>,
    pub volume: String,
    pub path_prefix: String,
    pub suggested_recipe_kind: String,
    pub action_taken: UsnAdvisoryActionTaken,
    /// Cooldown expiry epoch ms; automatically forced to [`i64::MAX`] when
    /// `action_taken == UsnAdvisoryActionTaken::Muted`.
    pub cooldown_until_ms: i64,
    pub baseline_delta_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at_ms: Option<i64>,
}

/// SQLite-backed store for `usn_advisory_cooldowns` sharing `<data_dir>/diskpulse.db`.
pub struct UsnAdvisoryCooldownStore {
    conn: Connection,
}

impl UsnAdvisoryCooldownStore {
    /// Opens (or creates) a file-backed SQLite database at `db_path` and initializes
    /// `usn_advisory_cooldowns`.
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

    /// Opens an ephemeral in-memory SQLite database initialized with `usn_advisory_cooldowns`.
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
        init_usn_cooldown_schema(&self.conn)?;
        Ok(())
    }

    /// Inserts or updates a cooldown / mute entry.
    pub fn upsert_cooldown(
        &mut self,
        input: &UpsertUsnAdvisoryCooldown,
    ) -> Result<UsnAdvisoryCooldownRecord, ActionError> {
        let volume = normalize_volume_key(&input.volume);
        let path_prefix = input.path_prefix.trim();
        let suggested_recipe_kind = input.suggested_recipe_kind.trim();
        if volume.is_empty() || path_prefix.is_empty() || suggested_recipe_kind.is_empty() {
            return Err(ActionError::InvalidPath {
                path: path_prefix.to_string(),
                reason: "usn advisory cooldown volume, path_prefix, and suggested_recipe_kind must not be empty".to_string(),
            });
        }

        let cooldown_key = input
            .cooldown_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| {
                compute_usn_advisory_cooldown_key(&volume, path_prefix, suggested_recipe_kind)
            });
        let cooldown_until_ms = match input.action_taken {
            UsnAdvisoryActionTaken::Muted => i64::MAX,
            _ => input.cooldown_until_ms,
        };
        let now_ms = input.updated_at_ms.unwrap_or_else(current_epoch_ms);

        let record = UsnAdvisoryCooldownRecord {
            cooldown_key,
            volume,
            path_prefix: path_prefix.to_string(),
            suggested_recipe_kind: suggested_recipe_kind.to_string(),
            action_taken: input.action_taken,
            cooldown_until_ms,
            baseline_delta_bytes: input.baseline_delta_bytes,
            updated_at_ms: now_ms,
        };

        self.conn.execute(
            "INSERT INTO usn_advisory_cooldowns (
                cooldown_key, volume, path_prefix, suggested_recipe_kind,
                action_taken, cooldown_until_ms, baseline_delta_bytes, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(cooldown_key) DO UPDATE SET
                volume = excluded.volume,
                path_prefix = excluded.path_prefix,
                suggested_recipe_kind = excluded.suggested_recipe_kind,
                action_taken = excluded.action_taken,
                cooldown_until_ms = excluded.cooldown_until_ms,
                baseline_delta_bytes = excluded.baseline_delta_bytes,
                updated_at_ms = excluded.updated_at_ms",
            params![
                &record.cooldown_key,
                &record.volume,
                &record.path_prefix,
                &record.suggested_recipe_kind,
                record.action_taken.as_str(),
                record.cooldown_until_ms,
                u64_to_sqlite_nonneg(record.baseline_delta_bytes),
                record.updated_at_ms,
            ],
        )?;

        Ok(record)
    }

    /// Fetches a single cooldown row by its primary key.
    pub fn get(
        &self,
        cooldown_key: &str,
    ) -> Result<Option<UsnAdvisoryCooldownRecord>, ActionError> {
        let mut stmt = self.conn.prepare(
            "SELECT cooldown_key, volume, path_prefix, suggested_recipe_kind,
                    action_taken, cooldown_until_ms, baseline_delta_bytes, updated_at_ms
             FROM usn_advisory_cooldowns
             WHERE cooldown_key = ?1",
        )?;
        let row = stmt
            .query_row(params![cooldown_key], row_to_cooldown)
            .optional()?;
        match row {
            Some(parsed) => Ok(Some(parsed?)),
            None => Ok(None),
        }
    }

    /// Lists all cooldown & mute rows (optionally filtered to a single volume).
    pub fn list_by_volume(
        &self,
        volume: Option<&str>,
    ) -> Result<Vec<UsnAdvisoryCooldownRecord>, ActionError> {
        let mut sql = String::from(
            "SELECT cooldown_key, volume, path_prefix, suggested_recipe_kind,
                    action_taken, cooldown_until_ms, baseline_delta_bytes, updated_at_ms
             FROM usn_advisory_cooldowns WHERE 1=1",
        );
        let mut values: Vec<Value> = Vec::new();
        if let Some(vol) = volume.map(normalize_volume_key).filter(|v| !v.is_empty()) {
            sql.push_str(" AND volume = ?");
            values.push(Value::Text(vol));
        }
        sql.push_str(" ORDER BY updated_at_ms DESC, cooldown_key ASC");

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(values.iter()), row_to_cooldown)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Lists permanently muted paths (`action_taken = 'muted'`), optionally filtered by volume.
    pub fn list_muted(
        &self,
        volume: Option<&str>,
    ) -> Result<Vec<UsnAdvisoryCooldownRecord>, ActionError> {
        let mut sql = String::from(
            "SELECT cooldown_key, volume, path_prefix, suggested_recipe_kind,
                    action_taken, cooldown_until_ms, baseline_delta_bytes, updated_at_ms
             FROM usn_advisory_cooldowns
             WHERE action_taken = 'muted'",
        );
        let mut values: Vec<Value> = Vec::new();
        if let Some(vol) = volume.map(normalize_volume_key).filter(|v| !v.is_empty()) {
            sql.push_str(" AND volume = ?");
            values.push(Value::Text(vol));
        }
        sql.push_str(" ORDER BY updated_at_ms DESC, cooldown_key ASC");

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(values.iter()), row_to_cooldown)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Removes a cooldown or mute row (used by `unmute_usn_advisory_path`).
    pub fn remove(&mut self, cooldown_key: &str) -> Result<bool, ActionError> {
        let changed = self.conn.execute(
            "DELETE FROM usn_advisory_cooldowns WHERE cooldown_key = ?1",
            params![cooldown_key],
        )?;
        Ok(changed > 0)
    }

    /// Deletes non-muted cooldown rows whose `cooldown_until_ms <= now_ms` (never removes `muted`).
    pub fn prune_expired(&mut self, now_ms: i64) -> Result<usize, ActionError> {
        let deleted = self.conn.execute(
            "DELETE FROM usn_advisory_cooldowns
             WHERE action_taken != 'muted' AND cooldown_until_ms <= ?1",
            params![now_ms],
        )?;
        Ok(deleted)
    }
}

fn row_to_cooldown(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<UsnAdvisoryCooldownRecord, ActionError>> {
    let cooldown_key: String = row.get(0)?;
    let volume: String = row.get(1)?;
    let path_prefix: String = row.get(2)?;
    let suggested_recipe_kind: String = row.get(3)?;
    let action_taken_raw: String = row.get(4)?;
    let cooldown_until_ms: i64 = row.get(5)?;
    let baseline_delta_bytes: i64 = row.get(6)?;
    let updated_at_ms: i64 = row.get(7)?;

    Ok((|| -> Result<UsnAdvisoryCooldownRecord, ActionError> {
        Ok(UsnAdvisoryCooldownRecord {
            cooldown_key,
            volume,
            path_prefix,
            suggested_recipe_kind,
            action_taken: UsnAdvisoryActionTaken::from_str(&action_taken_raw)?,
            cooldown_until_ms,
            baseline_delta_bytes: sqlite_nonneg_to_u64(
                baseline_delta_bytes,
                "baseline_delta_bytes",
            )?,
            updated_at_ms,
        })
    })())
}
