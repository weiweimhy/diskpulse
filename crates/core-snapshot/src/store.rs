use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use core_mft::{DirectoryTree, ReconciledVolumeScan};
use core_protocol::{
    hash_i64_to_u64, hash_u64_to_i64, normalize_volume, DataDirResolution, DiffSummary,
    SnapshotMeta, SnapshotNode, SnapshotTrigger, VolumeSummary, ROOT_PARENT_HASH,
};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::diff::{diff_snapshot_against_live_tree, diff_snapshots_data, DiffOptions};
use crate::error::SnapshotError;
use crate::prune::{
    check_raw_snapshot_nodes, join_segments, prepare_and_check_nodes, prune_directory_tree,
    HashCollisionWarning, PreparedSnapshotNode, PruneOptions, PrunedSnapshot,
};

static SNAPSHOT_ID_SEQ: AtomicU64 = AtomicU64::new(0);

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS snapshots (
  id             TEXT PRIMARY KEY,
  volume         TEXT NOT NULL,
  created_at     INTEGER NOT NULL,
  trigger_type   TEXT NOT NULL,
  label          TEXT NOT NULL,
  total_used     INTEGER NOT NULL,
  file_allocated INTEGER NOT NULL,
  ghost_bytes    INTEGER NOT NULL,
  is_pinned      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS snapshot_nodes (
  snapshot_id     TEXT NOT NULL,
  path_hash       INTEGER NOT NULL,
  parent_hash     INTEGER NOT NULL,
  name            TEXT NOT NULL,
  is_dir          INTEGER NOT NULL,
  allocated_bytes INTEGER NOT NULL,
  logical_bytes   INTEGER NOT NULL,
  file_count      INTEGER NOT NULL,
  PRIMARY KEY (snapshot_id, path_hash)
);

CREATE INDEX IF NOT EXISTS idx_snap_parent ON snapshot_nodes (snapshot_id, parent_hash);
"#;

/// Options for creating a snapshot directly from a [`ReconciledVolumeScan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateSnapshotOptions {
    /// Optional explicit snapshot ID. When `None`, a unique ID is generated automatically.
    pub id: Option<String>,
    pub trigger_type: SnapshotTrigger,
    /// Human-readable label shown on the snapshot timeline.
    pub label: String,
    /// Pin protection flag preventing accidental cleanup/deletion.
    pub is_pinned: bool,
    pub prune: PruneOptions,
}

impl Default for CreateSnapshotOptions {
    fn default() -> Self {
        Self {
            id: None,
            trigger_type: SnapshotTrigger::AutoScan,
            label: String::new(),
            is_pinned: false,
            prune: PruneOptions::default(),
        }
    }
}

/// Filter options for querying stored snapshot metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotListFilter {
    /// Restrict results to a single volume (normalized automatically, e.g. `"c:"` -> `"C:"`).
    pub volume: Option<String>,
    /// Return only pinned snapshots when `true`.
    pub pinned_only: bool,
    /// Optional maximum number of rows to return.
    pub limit: Option<usize>,
}

/// Summary returned after persisting a pruned snapshot into SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveSnapshotReport {
    pub meta: SnapshotMeta,
    pub stored_node_count: usize,
    pub stored_dir_count: usize,
    pub stored_file_count: usize,
    pub pruned_file_count: usize,
    pub collisions: Vec<HashCollisionWarning>,
    pub duration_ms: u64,
}

/// Summary returned by [`SnapshotStore::prune_old_snapshots`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionReport {
    pub deleted_snapshot_ids: Vec<String>,
    pub skipped_pinned_count: usize,
}

/// Generates a unique, sortable snapshot identifier without external UUID dependencies.
pub fn generate_snapshot_id(created_at_ms: i64) -> String {
    let ts = if created_at_ms > 0 {
        created_at_ms as u64
    } else {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    };
    let seq = SNAPSHOT_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    format!("snap-{ts}-{pid}-{seq}")
}

/// Synchronous SQLite store for V1 pruned snapshots (`snapshots` + `snapshot_nodes`)
/// and linear dual-snapshot Diff queries.
pub struct SnapshotStore {
    conn: Connection,
}

impl SnapshotStore {
    /// Opens (or creates) a file-backed SQLite database at `db_path` and initializes the V1 schema.
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self, SnapshotError> {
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
    pub fn open_in_data_dir(data_dir: &DataDirResolution) -> Result<Self, SnapshotError> {
        Self::open(data_dir.db_path())
    }

    /// Opens an existing SQLite database in strict read-only mode without creating directories,
    /// creating the database file, switching journal mode, or executing schema DDL.
    /// Returns `Ok(None)` when the database file or `snapshots` table does not exist.
    pub fn open_read_only(db_path: impl AsRef<Path>) -> Result<Option<Self>, SnapshotError> {
        let path = db_path.as_ref();
        if !path.is_file() {
            return Ok(None);
        }
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let has_table: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'snapshots' LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if has_table.is_none() {
            return Ok(None);
        }
        Ok(Some(Self { conn }))
    }

    /// Opens an existing `diskpulse.db` inside `data_dir` in strict read-only mode (no writes).
    pub fn open_read_only_in_data_dir(
        data_dir: &DataDirResolution,
    ) -> Result<Option<Self>, SnapshotError> {
        Self::open_read_only(data_dir.db_path())
    }

    /// Opens an ephemeral in-memory SQLite database initialized with the V1 schema.
    pub fn open_in_memory() -> Result<Self, SnapshotError> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.configure_and_init(true)?;
        Ok(store)
    }

    /// Exposes a shared reference to the underlying `rusqlite::Connection` for diagnostics/tests.
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    fn configure_and_init(&self, in_memory: bool) -> Result<(), SnapshotError> {
        self.conn.busy_timeout(std::time::Duration::from_secs(5))?;
        if !in_memory {
            let _ = self.conn.pragma_update(None, "journal_mode", "WAL");
            self.conn.pragma_update(None, "synchronous", "NORMAL")?;
        }
        self.conn.pragma_update(None, "temp_store", "MEMORY")?;
        self.conn.execute_batch(SCHEMA_SQL)?;
        Ok(())
    }

    /// Prunes and persists a [`ReconciledVolumeScan`] produced by `core-mft` in one transaction.
    pub fn save_reconciled_scan(
        &mut self,
        reconciled: &ReconciledVolumeScan,
        options: &CreateSnapshotOptions,
    ) -> Result<SaveSnapshotReport, SnapshotError> {
        let id = options
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| generate_snapshot_id(reconciled.summary.scanned_at));

        let mut meta = SnapshotMeta::from_volume_summary(
            id,
            options.trigger_type,
            options.label.clone(),
            &reconciled.summary,
        );
        meta.is_pinned = options.is_pinned;

        self.save_directory_tree(meta, &reconciled.scan.tree, &options.prune)
    }

    /// Prunes and persists a [`DirectoryTree`] together with its [`SnapshotMeta`].
    pub fn save_directory_tree(
        &mut self,
        meta: SnapshotMeta,
        tree: &DirectoryTree,
        prune: &PruneOptions,
    ) -> Result<SaveSnapshotReport, SnapshotError> {
        let started = Instant::now();
        let pruned = prune_directory_tree(tree, prune);
        self.persist_pruned_snapshot(meta, pruned, started)
    }

    /// Validates, optionally prunes, collision-checks, and persists prepared nodes.
    pub fn save_prepared_snapshot(
        &mut self,
        meta: SnapshotMeta,
        nodes: Vec<PreparedSnapshotNode>,
        prune: Option<&PruneOptions>,
    ) -> Result<SaveSnapshotReport, SnapshotError> {
        let started = Instant::now();
        let pruned = prepare_and_check_nodes(nodes, prune.map(|p| p.min_file_bytes))?;
        self.persist_pruned_snapshot(meta, pruned, started)
    }

    /// Validates and persists raw [`SnapshotNode`] records after running mandatory pre-write
    /// `path_hash` collision checks.
    pub fn save_snapshot_nodes(
        &mut self,
        meta: SnapshotMeta,
        nodes: &[SnapshotNode],
    ) -> Result<SaveSnapshotReport, SnapshotError> {
        let started = Instant::now();
        let pruned = check_raw_snapshot_nodes(nodes)?;
        self.persist_pruned_snapshot(meta, pruned, started)
    }

    /// Saves a full [`DirectoryTree`] and optionally prunes excess unpinned snapshots for the
    /// same volume inside a **single atomic SQLite transaction** (P1-07), guaranteeing that a
    /// crash or cancellation boundary can never split snapshot creation from retention pruning.
    pub fn save_directory_tree_and_prune(
        &mut self,
        meta: SnapshotMeta,
        tree: &DirectoryTree,
        options: &PruneOptions,
        keep_unpinned: Option<usize>,
    ) -> Result<(SaveSnapshotReport, RetentionReport), SnapshotError> {
        let started = Instant::now();
        let pruned = prune_directory_tree(tree, options);
        self.persist_pruned_snapshot_with_retention(meta, pruned, started, keep_unpinned)
    }

    fn persist_pruned_snapshot(
        &mut self,
        meta: SnapshotMeta,
        pruned: PrunedSnapshot,
        started: Instant,
    ) -> Result<SaveSnapshotReport, SnapshotError> {
        let (report, _) =
            self.persist_pruned_snapshot_with_retention(meta, pruned, started, None)?;
        Ok(report)
    }

    fn persist_pruned_snapshot_with_retention(
        &mut self,
        mut meta: SnapshotMeta,
        pruned: PrunedSnapshot,
        started: Instant,
        keep_unpinned: Option<usize>,
    ) -> Result<(SaveSnapshotReport, RetentionReport), SnapshotError> {
        meta.volume = normalize_volume(&meta.volume)?;

        if !meta.is_accounting_consistent() {
            return Err(SnapshotError::InvalidAccounting {
                id: meta.id,
                total_used: meta.total_used,
                file_allocated: meta.file_allocated,
                ghost_bytes: meta.ghost_bytes,
            });
        }

        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        let exists: Option<String> = tx
            .query_row(
                "SELECT id FROM snapshots WHERE id = ?1",
                params![&meta.id],
                |row| row.get(0),
            )
            .optional()?;
        if exists.is_some() {
            return Err(SnapshotError::SnapshotAlreadyExists { id: meta.id });
        }

        tx.execute(
            "INSERT INTO snapshots (
                id, volume, created_at, trigger_type, label,
                total_used, file_allocated, ghost_bytes, is_pinned
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                &meta.id,
                &meta.volume,
                meta.created_at,
                meta.trigger_type.as_str(),
                &meta.label,
                u64_to_sqlite_nonneg(meta.total_used),
                u64_to_sqlite_nonneg(meta.file_allocated),
                u64_to_sqlite_nonneg(meta.ghost_bytes),
                i64::from(meta.is_pinned),
            ],
        )?;

        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO snapshot_nodes (
                    snapshot_id, path_hash, parent_hash, name, is_dir,
                    allocated_bytes, logical_bytes, file_count
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;

            for node in &pruned.nodes {
                stmt.execute(params![
                    &meta.id,
                    hash_u64_to_i64(node.path_hash),
                    hash_u64_to_i64(node.parent_hash),
                    &node.name,
                    i64::from(node.is_dir),
                    u64_to_sqlite_nonneg(node.allocated_bytes),
                    u64_to_sqlite_nonneg(node.logical_bytes),
                    u64_to_sqlite_nonneg(node.file_count),
                ])?;
            }
        }

        let retention = if let Some(keep) = keep_unpinned {
            Self::prune_old_snapshots_in_tx(&tx, &meta.volume, keep)?
        } else {
            RetentionReport {
                deleted_snapshot_ids: Vec::new(),
                skipped_pinned_count: 0,
            }
        };

        tx.commit()?;

        Ok((
            SaveSnapshotReport {
                meta,
                stored_node_count: pruned.nodes.len(),
                stored_dir_count: pruned.stored_dir_count,
                stored_file_count: pruned.stored_file_count,
                pruned_file_count: pruned.pruned_file_count,
                collisions: pruned.collisions,
                duration_ms: started.elapsed().as_millis() as u64,
            },
            retention,
        ))
    }

    fn prune_old_snapshots_in_tx(
        tx: &rusqlite::Transaction<'_>,
        canonical_volume: &str,
        keep_unpinned: usize,
    ) -> Result<RetentionReport, SnapshotError> {
        let mut skipped_pinned_count = 0usize;
        let mut unpinned_seen = 0usize;
        let mut candidates: Vec<String> = Vec::new();
        {
            let mut stmt = tx.prepare_cached(
                "SELECT id, is_pinned FROM snapshots
                 WHERE UPPER(volume) = UPPER(?1)
                 ORDER BY created_at DESC, id DESC",
            )?;
            let rows = stmt.query_map(params![canonical_volume], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? != 0))
            })?;
            for row in rows {
                let (id, is_pinned) = row?;
                if is_pinned {
                    skipped_pinned_count += 1;
                    continue;
                }
                unpinned_seen += 1;
                if unpinned_seen > keep_unpinned {
                    candidates.push(id);
                }
            }
        }

        let mut deleted_snapshot_ids = Vec::with_capacity(candidates.len());
        if !candidates.is_empty() {
            let mut del_meta =
                tx.prepare_cached("DELETE FROM snapshots WHERE id = ?1 AND is_pinned = 0")?;
            let mut del_nodes =
                tx.prepare_cached("DELETE FROM snapshot_nodes WHERE snapshot_id = ?1")?;
            for id in candidates {
                let affected = del_meta.execute(params![&id])?;
                if affected > 0 {
                    del_nodes.execute(params![&id])?;
                    deleted_snapshot_ids.push(id);
                }
            }
        }

        Ok(RetentionReport {
            deleted_snapshot_ids,
            skipped_pinned_count,
        })
    }

    /// Fetches a single snapshot's metadata by ID.
    pub fn get_snapshot(&self, id: &str) -> Result<Option<SnapshotMeta>, SnapshotError> {
        let row = self
            .conn
            .query_row(
                "SELECT id, volume, created_at, trigger_type, label,
                        total_used, file_allocated, ghost_bytes, is_pinned
                 FROM snapshots
                 WHERE id = ?1",
                params![id],
                row_to_snapshot_meta,
            )
            .optional()?;

        row.transpose()
    }

    /// Lists snapshots ordered newest-first (`created_at DESC, id DESC`), optionally filtered by volume.
    pub fn list_snapshots(&self, volume: Option<&str>) -> Result<Vec<SnapshotMeta>, SnapshotError> {
        self.list_snapshots_filtered(&SnapshotListFilter {
            volume: volume.map(ToString::to_string),
            pinned_only: false,
            limit: None,
        })
    }

    /// Lists snapshots matching `filter`, ordered newest-first (`created_at DESC, id DESC`).
    pub fn list_snapshots_filtered(
        &self,
        filter: &SnapshotListFilter,
    ) -> Result<Vec<SnapshotMeta>, SnapshotError> {
        let canonical_volume = match &filter.volume {
            Some(vol) => Some(normalize_volume(vol)?),
            None => None,
        };

        let mut sql = String::from(
            "SELECT id, volume, created_at, trigger_type, label,
                    total_used, file_allocated, ghost_bytes, is_pinned
             FROM snapshots",
        );
        let mut clauses: Vec<&str> = Vec::new();
        if canonical_volume.is_some() {
            clauses.push("volume = ?1");
        }
        if filter.pinned_only {
            clauses.push("is_pinned = 1");
        }
        if !clauses.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&clauses.join(" AND "));
        }
        sql.push_str(" ORDER BY created_at DESC, id DESC");
        if let Some(limit) = filter.limit {
            let safe_limit = limit.min(i64::MAX as usize);
            sql.push_str(&format!(" LIMIT {safe_limit}"));
        }

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = match canonical_volume {
            Some(ref vol) => stmt.query_map(params![vol], row_to_snapshot_meta)?,
            None => stmt.query_map([], row_to_snapshot_meta)?,
        };

        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    /// Returns the newest snapshot for `volume`, if any.
    pub fn latest_snapshot(&self, volume: &str) -> Result<Option<SnapshotMeta>, SnapshotError> {
        let mut list = self.list_snapshots_filtered(&SnapshotListFilter {
            volume: Some(volume.to_string()),
            pinned_only: false,
            limit: Some(1),
        })?;
        Ok(list.pop())
    }

    /// Updates a snapshot's custom user label and returns the updated [`SnapshotMeta`].
    pub fn rename_label(
        &mut self,
        id: &str,
        new_label: &str,
    ) -> Result<SnapshotMeta, SnapshotError> {
        let affected = self.conn.execute(
            "UPDATE snapshots SET label = ?2 WHERE id = ?1",
            params![id, new_label],
        )?;
        if affected == 0 {
            return Err(SnapshotError::SnapshotNotFound { id: id.to_string() });
        }
        self.get_snapshot(id)?
            .ok_or_else(|| SnapshotError::SnapshotNotFound { id: id.to_string() })
    }

    /// Sets or clears a snapshot's pin protection flag and returns the updated [`SnapshotMeta`].
    pub fn set_pinned(&mut self, id: &str, pinned: bool) -> Result<SnapshotMeta, SnapshotError> {
        let affected = self.conn.execute(
            "UPDATE snapshots SET is_pinned = ?2 WHERE id = ?1",
            params![id, i64::from(pinned)],
        )?;
        if affected == 0 {
            return Err(SnapshotError::SnapshotNotFound { id: id.to_string() });
        }
        self.get_snapshot(id)?
            .ok_or_else(|| SnapshotError::SnapshotNotFound { id: id.to_string() })
    }

    /// Deletes a snapshot and all its `snapshot_nodes` in one transaction.
    ///
    /// If the snapshot is pinned (`is_pinned == true`) and `force_if_pinned == false`, returns
    /// [`SnapshotError::SnapshotPinned`] without modifying the database.
    pub fn delete_snapshot(
        &mut self,
        id: &str,
        force_if_pinned: bool,
    ) -> Result<bool, SnapshotError> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let is_pinned: Option<i64> = tx
            .query_row(
                "SELECT is_pinned FROM snapshots WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(pinned_flag) = is_pinned else {
            return Ok(false);
        };
        if pinned_flag != 0 && !force_if_pinned {
            return Err(SnapshotError::SnapshotPinned { id: id.to_string() });
        }

        let affected = if force_if_pinned {
            tx.execute("DELETE FROM snapshots WHERE id = ?1", params![id])?
        } else {
            tx.execute(
                "DELETE FROM snapshots WHERE id = ?1 AND is_pinned = 0",
                params![id],
            )?
        };
        if affected == 0 {
            return Err(SnapshotError::SnapshotPinned { id: id.to_string() });
        }
        tx.execute(
            "DELETE FROM snapshot_nodes WHERE snapshot_id = ?1",
            params![id],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Applies retention cleanup for a single volume: keeps the newest `keep_unpinned` unpinned
    /// snapshots and deletes older unpinned ones. Pinned snapshots are ALWAYS preserved.
    pub fn prune_old_snapshots(
        &mut self,
        volume: &str,
        keep_unpinned: usize,
    ) -> Result<RetentionReport, SnapshotError> {
        let canonical = normalize_volume(volume)?;
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let report = Self::prune_old_snapshots_in_tx(&tx, &canonical, keep_unpinned)?;
        tx.commit()?;
        Ok(report)
    }

    /// Loads all nodes for `snapshot_id` ordered by SQLite `path_hash ASC` (`i64` order),
    /// directly ready for zero-sort linear Diff merging.
    pub fn load_snapshot_nodes(
        &self,
        snapshot_id: &str,
    ) -> Result<Vec<SnapshotNode>, SnapshotError> {
        self.ensure_snapshot_exists(snapshot_id)?;

        let mut stmt = self.conn.prepare_cached(
            "SELECT path_hash, parent_hash, name, is_dir,
                    allocated_bytes, logical_bytes, file_count
             FROM snapshot_nodes
             WHERE snapshot_id = ?1
             ORDER BY path_hash ASC",
        )?;

        let rows = stmt.query_map(params![snapshot_id], row_to_snapshot_node)?;
        let mut nodes = Vec::new();
        for item in rows {
            nodes.push(item??);
        }
        Ok(nodes)
    }

    /// Loads direct children of `parent_hash` inside `snapshot_id` using `idx_snap_parent`,
    /// ordered by `allocated_bytes DESC, name ASC`.
    pub fn load_children(
        &self,
        snapshot_id: &str,
        parent_hash: u64,
    ) -> Result<Vec<SnapshotNode>, SnapshotError> {
        self.ensure_snapshot_exists(snapshot_id)?;

        let mut stmt = self.conn.prepare_cached(
            "SELECT path_hash, parent_hash, name, is_dir,
                    allocated_bytes, logical_bytes, file_count
             FROM snapshot_nodes
             WHERE snapshot_id = ?1 AND parent_hash = ?2
             ORDER BY allocated_bytes DESC, name ASC",
        )?;

        let rows = stmt.query_map(
            params![snapshot_id, hash_u64_to_i64(parent_hash)],
            row_to_snapshot_node,
        )?;
        let mut nodes = Vec::new();
        for item in rows {
            nodes.push(item??);
        }
        Ok(nodes)
    }

    /// Fetches a single node by `path_hash` inside `snapshot_id`.
    pub fn get_node(
        &self,
        snapshot_id: &str,
        path_hash: u64,
    ) -> Result<Option<SnapshotNode>, SnapshotError> {
        self.ensure_snapshot_exists(snapshot_id)?;

        let row = self
            .conn
            .query_row(
                "SELECT path_hash, parent_hash, name, is_dir,
                        allocated_bytes, logical_bytes, file_count
                 FROM snapshot_nodes
                 WHERE snapshot_id = ?1 AND path_hash = ?2",
                params![snapshot_id, hash_u64_to_i64(path_hash)],
                row_to_snapshot_node,
            )
            .optional()?;
        row.transpose()
    }

    /// Returns the total number of persisted nodes in `snapshot_nodes` for `snapshot_id`.
    pub fn count_snapshot_nodes(&self, snapshot_id: &str) -> Result<usize, SnapshotError> {
        self.ensure_snapshot_exists(snapshot_id)?;
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM snapshot_nodes WHERE snapshot_id = ?1",
            params![snapshot_id],
            |r| r.get(0),
        )?;
        Ok(usize::try_from(count).unwrap_or(0))
    }

    /// Reconstructs the full Windows path for a single node inside `snapshot_id` by walking
    /// `parent_hash -> 0` directly in SQLite.
    pub fn reconstruct_node_path(
        &self,
        snapshot_id: &str,
        path_hash: u64,
    ) -> Result<Option<String>, SnapshotError> {
        self.ensure_snapshot_exists(snapshot_id)?;

        let mut stmt = self.conn.prepare_cached(
            "SELECT parent_hash, name
             FROM snapshot_nodes
             WHERE snapshot_id = ?1 AND path_hash = ?2",
        )?;

        let mut segments: Vec<String> = Vec::with_capacity(8);
        let mut visited: HashSet<u64> = HashSet::new();
        let mut cursor = path_hash;

        while cursor != ROOT_PARENT_HASH && visited.insert(cursor) {
            let row: Option<(i64, String)> = stmt
                .query_row(params![snapshot_id, hash_u64_to_i64(cursor)], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional()?;
            let Some((parent_i64, name)) = row else {
                if segments.is_empty() {
                    return Ok(None);
                }
                break;
            };
            segments.push(name);
            cursor = hash_i64_to_u64(parent_i64);
        }

        if segments.is_empty() {
            return Ok(None);
        }

        segments.reverse();
        let refs: Vec<&str> = segments.iter().map(String::as_str).collect();
        Ok(Some(join_segments(&refs)))
    }

    /// Runs the linear Diff engine comparing two persisted snapshots (`base_id` -> `target_id`).
    pub fn diff_snapshots(
        &self,
        base_id: &str,
        target_id: &str,
        options: &DiffOptions,
    ) -> Result<DiffSummary, SnapshotError> {
        let base_meta =
            self.get_snapshot(base_id)?
                .ok_or_else(|| SnapshotError::SnapshotNotFound {
                    id: base_id.to_string(),
                })?;
        let target_meta =
            self.get_snapshot(target_id)?
                .ok_or_else(|| SnapshotError::SnapshotNotFound {
                    id: target_id.to_string(),
                })?;

        let base_nodes = self.load_snapshot_nodes(base_id)?;
        let target_nodes = self.load_snapshot_nodes(target_id)?;
        diff_snapshots_data(
            &base_meta,
            &base_nodes,
            &target_meta,
            &target_nodes,
            options,
        )
    }

    /// Runs the linear Diff engine comparing a persisted baseline snapshot against an unsaved
    /// [`ReconciledVolumeScan`].
    pub fn diff_snapshot_with_live(
        &self,
        base_id: &str,
        live: &ReconciledVolumeScan,
        prune_options: &PruneOptions,
        diff_options: &DiffOptions,
    ) -> Result<DiffSummary, SnapshotError> {
        self.diff_snapshot_with_tree(
            base_id,
            &live.summary,
            &live.scan.tree,
            prune_options,
            diff_options,
        )
    }

    /// Runs the linear Diff engine comparing a persisted baseline snapshot against a live
    /// [`VolumeSummary`] and [`DirectoryTree`].
    pub fn diff_snapshot_with_tree(
        &self,
        base_id: &str,
        target_summary: &VolumeSummary,
        target_tree: &DirectoryTree,
        prune_options: &PruneOptions,
        diff_options: &DiffOptions,
    ) -> Result<DiffSummary, SnapshotError> {
        let base_meta =
            self.get_snapshot(base_id)?
                .ok_or_else(|| SnapshotError::SnapshotNotFound {
                    id: base_id.to_string(),
                })?;
        let base_nodes = self.load_snapshot_nodes(base_id)?;
        diff_snapshot_against_live_tree(
            &base_meta,
            &base_nodes,
            target_summary,
            target_tree,
            prune_options,
            diff_options,
        )
    }

    /// Formats an epoch millisecond timestamp as local `"YYYY-MM-DD HH:mm"` using SQLite's
    /// built-in `localtime` conversion (falling back to UTC if unavailable).
    pub fn format_local_timestamp_hm(&self, epoch_ms: i64) -> String {
        let secs = epoch_ms.div_euclid(1_000);
        let formatted: Option<String> = self
            .conn
            .query_row(
                "SELECT strftime('%Y-%m-%d %H:%M', ?1, 'unixepoch', 'localtime')",
                params![secs],
                |row| row.get(0),
            )
            .optional()
            .ok()
            .flatten();
        match formatted {
            Some(s) if s.len() == 16 => s,
            _ => crate::policy::format_epoch_ms_utc_hm(epoch_ms),
        }
    }

    fn ensure_snapshot_exists(&self, id: &str) -> Result<(), SnapshotError> {
        let found: Option<String> = self
            .conn
            .query_row("SELECT id FROM snapshots WHERE id = ?1", params![id], |r| {
                r.get(0)
            })
            .optional()?;
        if found.is_none() {
            return Err(SnapshotError::SnapshotNotFound { id: id.to_string() });
        }
        Ok(())
    }
}

#[inline]
fn u64_to_sqlite_nonneg(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn sqlite_nonneg_to_u64(value: i64, column: &str) -> Result<u64, SnapshotError> {
    u64::try_from(value).map_err(|_| SnapshotError::CorruptedData {
        message: format!("column '{column}' contains negative integer {value}"),
    })
}

fn row_to_snapshot_meta(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<SnapshotMeta, SnapshotError>> {
    let id: String = row.get(0)?;
    let volume: String = row.get(1)?;
    let created_at: i64 = row.get(2)?;
    let trigger_raw: String = row.get(3)?;
    let label: String = row.get(4)?;
    let total_used_raw: i64 = row.get(5)?;
    let file_allocated_raw: i64 = row.get(6)?;
    let ghost_bytes_raw: i64 = row.get(7)?;
    let is_pinned_raw: i64 = row.get(8)?;

    Ok((|| {
        let trigger_type = SnapshotTrigger::from_str(&trigger_raw)?;
        Ok(SnapshotMeta {
            id,
            volume,
            created_at,
            trigger_type,
            label,
            total_used: sqlite_nonneg_to_u64(total_used_raw, "total_used")?,
            file_allocated: sqlite_nonneg_to_u64(file_allocated_raw, "file_allocated")?,
            ghost_bytes: sqlite_nonneg_to_u64(ghost_bytes_raw, "ghost_bytes")?,
            is_pinned: is_pinned_raw != 0,
        })
    })())
}

fn row_to_snapshot_node(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<SnapshotNode, SnapshotError>> {
    let path_hash_raw: i64 = row.get(0)?;
    let parent_hash_raw: i64 = row.get(1)?;
    let name: String = row.get(2)?;
    let is_dir_raw: i64 = row.get(3)?;
    let allocated_raw: i64 = row.get(4)?;
    let logical_raw: i64 = row.get(5)?;
    let file_count_raw: i64 = row.get(6)?;

    Ok((|| {
        Ok(SnapshotNode {
            path_hash: hash_i64_to_u64(path_hash_raw),
            parent_hash: hash_i64_to_u64(parent_hash_raw),
            name,
            is_dir: is_dir_raw != 0,
            allocated_bytes: sqlite_nonneg_to_u64(allocated_raw, "allocated_bytes")?,
            logical_bytes: sqlite_nonneg_to_u64(logical_raw, "logical_bytes")?,
            file_count: sqlite_nonneg_to_u64(file_count_raw, "file_count")?,
        })
    })())
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use core_protocol::{SnapshotMeta, SnapshotTrigger};

    #[test]
    fn prune_old_snapshots_normalizes_volume_input() {
        let mut store = SnapshotStore::open_in_memory().unwrap();

        for idx in 1..=3_i64 {
            let meta = SnapshotMeta {
                id: format!("snap-{idx}"),
                volume: "C:".to_string(),
                created_at: 1_700_000_000_000 + idx * 1000,
                trigger_type: SnapshotTrigger::Manual,
                label: format!("snap-{idx}"),
                total_used: 500,
                file_allocated: 400,
                ghost_bytes: 100,
                is_pinned: false,
            };
            store.save_snapshot_nodes(meta, &[]).unwrap();
        }

        // Passing lowercase with trailing backslash must normalize to "C:" and prune 2 old snapshots.
        let report = store.prune_old_snapshots("c:\\", 1).unwrap();
        assert_eq!(report.deleted_snapshot_ids.len(), 2);
        assert_eq!(store.list_snapshots(Some("C:")).unwrap().len(), 1);
    }

    #[test]
    fn prune_old_snapshots_always_preserves_pinned_and_isolates_volumes() {
        let mut store = SnapshotStore::open_in_memory().unwrap();

        let save = |store: &mut SnapshotStore, id: &str, vol: &str, ts: i64, pinned: bool| {
            let meta = SnapshotMeta {
                id: id.to_string(),
                volume: vol.to_string(),
                created_at: ts,
                trigger_type: SnapshotTrigger::AutoScan,
                label: id.to_string(),
                total_used: 500,
                file_allocated: 400,
                ghost_bytes: 100,
                is_pinned: pinned,
            };
            store.save_snapshot_nodes(meta, &[]).unwrap();
        };

        // 2 pinned + 4 unpinned on C:, plus 2 unpinned on D:
        save(&mut store, "c-pin-old", "C:", 1_700_000_001_000, true);
        save(&mut store, "c-unp-1", "C:", 1_700_000_002_000, false);
        save(&mut store, "c-unp-2", "C:", 1_700_000_003_000, false);
        save(&mut store, "c-pin-mid", "C:", 1_700_000_004_000, true);
        save(&mut store, "c-unp-3", "C:", 1_700_000_005_000, false);
        save(&mut store, "c-unp-4", "C:", 1_700_000_006_000, false);
        save(&mut store, "d-unp-1", "D:", 1_700_000_001_000, false);
        save(&mut store, "d-unp-2", "D:", 1_700_000_002_000, false);

        // Retain at most 3 unpinned on C: -> deletes only c-unp-1; keeps both pinned and D: intact.
        let report = store.prune_old_snapshots("C:", 3).unwrap();
        assert_eq!(report.deleted_snapshot_ids, vec!["c-unp-1".to_string()]);
        assert_eq!(report.skipped_pinned_count, 2);

        let c_ids: Vec<String> = store
            .list_snapshots(Some("C:"))
            .unwrap()
            .into_iter()
            .map(|s| s.id)
            .collect();
        assert_eq!(
            c_ids,
            vec!["c-unp-4", "c-unp-3", "c-pin-mid", "c-unp-2", "c-pin-old"]
        );
        assert_eq!(store.list_snapshots(Some("D:")).unwrap().len(), 2);

        // Local timestamp formatter produces exact 16-char YYYY-MM-DD HH:mm format.
        let formatted = store.format_local_timestamp_hm(1_796_826_900_000);
        assert_eq!(formatted.len(), 16);
        assert_eq!(&formatted[4..5], "-");
        assert_eq!(&formatted[7..8], "-");
        assert_eq!(&formatted[10..11], " ");
        assert_eq!(&formatted[13..14], ":");
    }
}
