//! NTFS USN Change Journal real-time incremental tracking state machine, Capture-Before-Scan
//! baseline reconciliation, 15s open-extend sampler, compaction, and live tree materializer
//! (Spec 07 §3.3, §4.1–4.2, §5.1–5.2, §6.1).

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use core_mft::{
    decode_tree_binary, encode_tree_binary, reconcile_volume_summary, DirectoryTree,
    ReconcileInput, ReconcileOptions, UsnTreePatchOp, VolumeSpaceInfo, FILE_ATTR_DIRECTORY,
    FRN_EXTEND, FRN_MFT, FRN_ROOT_DIR,
};
use core_protocol::{
    normalize_volume, GhostBreakdown, IpcError, IpcErrorCode, ScanMode, ScanVolumeMeta,
    SurgeDetectionConfig, UsnJournalState, UsnSurgeAlert, UsnVolumeTelemetry, VolumeSummary,
    DEFAULT_PRUNE_MIN_FILE_BYTES,
};

use crate::memory::{
    build_compact_topology_and_cold_index, build_compact_topology_and_generation_cold_index,
    load_cached_volume_meta, read_cold_frn_entry, save_cached_volume_meta,
    verify_cold_cache_generation, CachedVolumeMeta, CompactDirTopology, HotFrnEntry,
    HotFrnSizeCache, LargeFileEntry, LargeFilesMap, PendingOpenExtend, PendingOpenExtends,
    UncompactedFileState, UsnOpLog, VolumeColdCachePaths, COMPACT_FLAG_IS_CLOUD_PLACEHOLDER,
    COMPACT_FLAG_IS_COMPRESSED_OR_SPARSE, COMPACT_FLAG_IS_DIR, COMPACT_FLAG_IS_META,
    COMPACT_FLAG_IS_REPARSE, FRN_COLD_ENTRY_BYTES,
};
use crate::security::trim_current_process_working_set;
use crate::usn_journal::{
    ParsedUsnRecord, UsnFilePhysicalInfo, UsnJournalMeta, UsnQueryError, UsnVolumeDriver,
    DEFAULT_USN_ALLOCATION_DELTA_BYTES, DEFAULT_USN_MAX_SIZE_BYTES, REASON_BASIC_INFO_CHANGE,
    REASON_CLOSE, REASON_COMPRESSION_CHANGE, REASON_DATA_EXTEND, REASON_DATA_OVERWRITE,
    REASON_DATA_TRUNCATION, REASON_FILE_CREATE, REASON_FILE_DELETE, REASON_HARD_LINK_CHANGE,
    REASON_RENAME_NEW_NAME, REASON_RENAME_OLD_NAME, REASON_REPARSE_POINT_CHANGE,
    USN_WATCH_REASON_MASK,
};
use crate::usn_window::{
    is_alert_exempt_path, RollingWindowSnapshot, RollingWindowTracker, SurgeAlertEvaluator,
};

pub const OPEN_EXTEND_POLL_INTERVAL_MS: i64 = 15_000;
const SPACE_REFRESH_INTERVAL_MS: i64 = 5_000;
const INACTIVE_RETRY_INTERVAL_MS: i64 = 30_000;
const MAX_DIR_RAW_FRN_CACHE: usize = 1024;
const MAX_CATCHUP_BATCHES_PER_TICK: usize = 32;
const MAX_SURGE_ALERTS_RING: usize = 50;
/// Bounded retry queue for transient `OpenFileById` / metadata query failures (P1-03).
const MAX_PENDING_RETRY_FRNS: usize = 2048;
/// Maximum retry attempts per FRN before flagging the volume as unreconciled (P1-03).
const MAX_FRN_QUERY_RETRIES: u8 = 3;
/// Base backoff after a cold-cache compaction failure (30s, doubling up to 480s, P1-04).
const COMPACTION_RETRY_BASE_MS: i64 = 30_000;
/// Cold baseline reuse window for volumes NOT actively watched by USN Change Journal (60s).
/// Prevents parallel CLI queries on non-system volumes (e.g. `D:`) from rescanning MFT repeatedly
/// while bounding staleness when USN monitoring is disabled on that volume.
const UNWATCHED_COLD_SNAPSHOT_TTL_MS: i64 = 60_000;

#[derive(Debug, Clone)]
struct PendingRetryFrn {
    record: ParsedUsnRecord,
    is_meta: bool,
    event_ts: i64,
    attempts: u8,
}

/// Self-contained snapshot of immutable materialization inputs captured under per-volume lock so
/// disk reads, decoding, patching, and BinaryTreeV1 encoding execute lock-free (P2-01).
struct LiveTreeMaterializePlan {
    volume: String,
    tree_dpt1_path: PathBuf,
    ops: Vec<UsnTreePatchOp>,
    base_meta: Option<ScanVolumeMeta>,
    root_snapshot: Option<crate::memory::CompactDirEntry>,
    watermark_ms: i64,
}

const CLOSE_WORTHY_REASONS: u32 = REASON_DATA_OVERWRITE
    | REASON_DATA_EXTEND
    | REASON_DATA_TRUNCATION
    | REASON_FILE_CREATE
    | REASON_HARD_LINK_CHANGE
    | REASON_REPARSE_POINT_CHANGE
    | REASON_COMPRESSION_CHANGE
    | REASON_BASIC_INFO_CHANGE;

/// Single-volume USN incremental tracking runtime.
pub struct UsnVolumeTracker {
    volume: String,
    cold_paths: VolumeColdCachePaths,
    active_generation: u64,
    journal_status: UsnJournalState,
    journal_id: Option<u64>,
    next_usn: Option<i64>,
    base_meta: Option<ScanVolumeMeta>,
    topology: Option<CompactDirTopology>,
    hot_cache: HotFrnSizeCache,
    large_files: LargeFilesMap,
    op_log: UsnOpLog,
    rolling_window: RollingWindowTracker,
    pending_open_extends: PendingOpenExtends,
    pending_retry_frns: HashMap<u64, PendingRetryFrn>,
    unreconciled_event_count: u64,
    needs_baseline_rebuild: bool,
    compaction_failure_count: u32,
    next_compaction_retry_ms: i64,
    dir_raw_frn_cache: HashMap<u64, u64>,
    last_compacted_at_ms: i64,
    last_event_at_ms: Option<i64>,
    last_space_refresh_ms: i64,
    last_open_extend_sample_ms: i64,
    last_inactive_probe_ms: i64,
    error_detail: Option<String>,
}

impl UsnVolumeTracker {
    pub fn new(volume: &str, cache_dir: &Path) -> Result<Self, IpcError> {
        let canonical = normalize_volume(volume).map_err(|_| {
            IpcError::new(
                IpcErrorCode::InvalidRequest,
                format!("invalid volume '{volume}'"),
            )
        })?;
        let cold_paths = VolumeColdCachePaths::for_volume(cache_dir, &canonical)?;
        Ok(Self {
            volume: canonical,
            cold_paths,
            active_generation: 0,
            journal_status: UsnJournalState::JournalInactive,
            journal_id: None,
            next_usn: None,
            base_meta: None,
            topology: None,
            hot_cache: HotFrnSizeCache::default(),
            large_files: LargeFilesMap::new(),
            op_log: UsnOpLog::new(),
            rolling_window: RollingWindowTracker::new(),
            pending_open_extends: PendingOpenExtends::default(),
            pending_retry_frns: HashMap::new(),
            unreconciled_event_count: 0,
            needs_baseline_rebuild: false,
            compaction_failure_count: 0,
            next_compaction_retry_ms: 0,
            dir_raw_frn_cache: HashMap::with_capacity(128),
            last_compacted_at_ms: 0,
            last_event_at_ms: None,
            last_space_refresh_ms: 0,
            last_open_extend_sample_ms: 0,
            last_inactive_probe_ms: i64::MIN / 2,
            error_detail: None,
        })
    }

    pub fn volume(&self) -> &str {
        &self.volume
    }

    pub fn journal_status(&self) -> UsnJournalState {
        self.journal_status
    }

    /// Returns `true` only when the tracker is caught up (`Tracking`) with zero unreconciled
    /// events or pending retries, making its tree safe for durable baseline snapshots (P1-02).
    pub fn is_baseline_ready(&self) -> bool {
        self.journal_status == UsnJournalState::Tracking
            && !self.needs_baseline_rebuild
            && self.pending_retry_frns.is_empty()
            && self.unreconciled_event_count == 0
            && self.error_detail.is_none()
            && self.topology.is_some()
    }

    fn active_cold_paths(&self) -> (PathBuf, PathBuf) {
        self.cold_paths.paths_for_generation(self.active_generation)
    }

    /// Releases heavy in-memory topology/hot-cache structures for unwatched volumes while keeping
    /// the generation-versioned cold `.dpt1` baseline and `base_meta` available for fast-path reuse
    /// within `UNWATCHED_COLD_SNAPSHOT_TTL_MS`.
    pub(crate) fn release_in_memory_topology(&mut self) {
        self.topology = None;
        self.large_files.clear();
        self.large_files.shrink_to_fit();
        self.hot_cache = HotFrnSizeCache::default();
        self.dir_raw_frn_cache.clear();
        self.dir_raw_frn_cache.shrink_to_fit();
    }

    pub fn seed_scanned_tree(
        &mut self,
        tree: &DirectoryTree,
        mut meta: ScanVolumeMeta,
        now_ms: i64,
    ) -> Result<(), IpcError> {
        let next_gen = self.active_generation.saturating_add(1).max(1);
        let (topology, large_files, receipt) =
            build_compact_topology_and_generation_cold_index(tree, &self.cold_paths, next_gen)?;
        if meta.binary_byte_len == 0 {
            meta.binary_byte_len = receipt.tree_dpt1_len;
        }
        let cached_meta = CachedVolumeMeta {
            volume: self.volume.clone(),
            journal_id: self.journal_id,
            next_usn: self.next_usn,
            summary: Some(meta.summary.clone()),
            saved_at_ms: now_ms,
            generation: receipt.generation,
            frn_cold_entry_bytes: FRN_COLD_ENTRY_BYTES,
            frn_idx_len: receipt.frn_idx_len,
            frn_idx_hash: receipt.frn_idx_hash,
            tree_dpt1_len: receipt.tree_dpt1_len,
            tree_dpt1_hash: receipt.tree_dpt1_hash,
        };
        // P1-05: Commit single unified manifest LAST; on failure, clean staged generation files
        // and leave the previously committed generation completely untouched.
        if let Err(err) = save_cached_volume_meta(&self.cold_paths.meta_json, &cached_meta) {
            let _ = std::fs::remove_file(&receipt.frn_idx_path);
            let _ = std::fs::remove_file(&receipt.tree_dpt1_path);
            return Err(err);
        }

        self.active_generation = receipt.generation;
        self.topology = Some(topology);
        self.large_files = large_files;
        self.base_meta = Some(meta);
        self.op_log.clear();
        self.hot_cache = HotFrnSizeCache::default();
        self.pending_retry_frns.clear();
        self.unreconciled_event_count = 0;
        self.needs_baseline_rebuild = false;
        self.compaction_failure_count = 0;
        self.next_compaction_retry_ms = 0;
        self.last_compacted_at_ms = now_ms;
        self.cold_paths
            .cleanup_obsolete_generations(self.active_generation);
        Ok(())
    }

    /// Installs a freshly scanned baseline from a regular `ScanVolume` IPC call while enforcing
    /// Capture-Before-Scan cursor alignment (P1-01): resets `(journal_id, next_usn)` back to the
    /// pre-scan anchor and enters `CatchingUp` so events emitted during the scan are replayed
    /// instead of silently lost.
    pub fn seed_scanned_tree_with_anchor(
        &mut self,
        tree: &DirectoryTree,
        meta: ScanVolumeMeta,
        pre_scan_anchor: Option<UsnJournalMeta>,
        now_ms: i64,
    ) -> Result<(), IpcError> {
        if let Some(anchor) = pre_scan_anchor {
            self.journal_id = Some(anchor.journal_id);
            self.next_usn = Some(anchor.next_usn);
            self.seed_scanned_tree(tree, meta, now_ms)?;
            self.journal_status = UsnJournalState::CatchingUp;
            self.error_detail = None;
            return Ok(());
        }

        // Without a pre-scan anchor, NEVER clear `op_log` while keeping an already-advanced USN
        // cursor (that would permanently drop events emitted during the scan).
        if self.next_usn.is_some()
            && matches!(
                self.journal_status,
                UsnJournalState::Tracking | UsnJournalState::CatchingUp
            )
        {
            self.needs_baseline_rebuild = true;
            return Ok(());
        }

        self.seed_scanned_tree(tree, meta, now_ms)
    }

    /// Advances the volume state machine for one scheduler tick.
    pub fn step_tick(
        &mut self,
        driver: &dyn UsnVolumeDriver,
        surge_cfg: &SurgeDetectionConfig,
        enable_if_inactive: bool,
        now_ms: i64,
        evaluator: &mut SurgeAlertEvaluator,
    ) -> Vec<UsnSurgeAlert> {
        if self.journal_status == UsnJournalState::NonNtfsUnsupported {
            return Vec::new();
        }
        if self.journal_status == UsnJournalState::JournalInactive && !enable_if_inactive {
            if now_ms.saturating_sub(self.last_inactive_probe_ms) < INACTIVE_RETRY_INTERVAL_MS {
                return Vec::new();
            }
            self.last_inactive_probe_ms = now_ms;
        }

        // Ensure initialized (CheckingCache -> CatchingUp / BaselineScanning -> Tracking).
        if self.topology.is_none()
            || self.needs_baseline_rebuild
            || !matches!(
                self.journal_status,
                UsnJournalState::Tracking | UsnJournalState::CatchingUp
            )
        {
            if let Err(err_msg) = self.initialize_volume(driver, enable_if_inactive, now_ms) {
                self.error_detail = Some(err_msg);
                return Vec::new();
            }
        }

        if !matches!(
            self.journal_status,
            UsnJournalState::Tracking | UsnJournalState::CatchingUp
        ) {
            return Vec::new();
        }

        // Consume available USN batches.
        let mut need_baseline_reset = false;
        for _ in 0..MAX_CATCHUP_BATCHES_PER_TICK {
            let (Some(jid), Some(start_usn)) = (self.journal_id, self.next_usn) else {
                need_baseline_reset = true;
                break;
            };
            match driver.read_journal_batch(&self.volume, jid, start_usn, USN_WATCH_REASON_MASK) {
                Ok(batch) => {
                    let count = batch.records.len();
                    if !batch.records.is_empty() {
                        self.process_usn_batch(driver, &batch.records, surge_cfg, now_ms);
                    }
                    self.next_usn = Some(batch.next_usn);
                    if count == 0 || batch.next_usn <= start_usn {
                        if self.journal_status == UsnJournalState::CatchingUp {
                            self.journal_status = UsnJournalState::Tracking;
                        }
                        break;
                    }
                }
                Err(UsnQueryError::JournalEntryDeleted) => {
                    need_baseline_reset = true;
                    break;
                }
                Err(UsnQueryError::JournalNotActive) => {
                    self.journal_status = UsnJournalState::JournalInactive;
                    self.journal_id = None;
                    self.next_usn = None;
                    return Vec::new();
                }
                Err(UsnQueryError::AccessDenied(msg)) => {
                    self.journal_status = UsnJournalState::Error;
                    self.error_detail = Some(msg);
                    return Vec::new();
                }
                Err(UsnQueryError::NonNtfsUnsupported(msg)) => {
                    self.journal_status = UsnJournalState::NonNtfsUnsupported;
                    self.error_detail = Some(msg);
                    return Vec::new();
                }
                Err(UsnQueryError::Io(msg)) => {
                    self.error_detail = Some(msg);
                    break;
                }
            }
        }

        if need_baseline_reset {
            if let Err(err) = self.run_capture_before_scan(driver, now_ms) {
                self.error_detail = Some(err);
                return Vec::new();
            }
        }

        // P1-03: Retry any FRNs whose `OpenFileById` / metadata query failed transiently.
        if !self.pending_retry_frns.is_empty() {
            self.retry_pending_frns(driver, surge_cfg, now_ms);
        }

        // Sample long-lived open writes (DATA_EXTEND / DATA_TRUNCATION without CLOSE) every 15s.
        if now_ms.saturating_sub(self.last_open_extend_sample_ms) >= OPEN_EXTEND_POLL_INTERVAL_MS {
            self.last_open_extend_sample_ms = now_ms;
            self.sample_pending_open_extends(driver, surge_cfg, now_ms);
        }

        // Periodically refresh live free/total space so VolumeSummary stays strictly conserved.
        if now_ms.saturating_sub(self.last_space_refresh_ms) >= SPACE_REFRESH_INTERVAL_MS {
            self.last_space_refresh_ms = now_ms;
            if let Ok(space) = driver.query_volume_space(&self.volume) {
                self.reconcile_live_summary_with_space(space, now_ms);
            }
        }

        // P1-04: Trigger compaction with exponential backoff on failures and hard-cap degradation.
        if self
            .op_log
            .needs_compaction(now_ms, self.last_compacted_at_ms)
            && (now_ms >= self.next_compaction_retry_ms || self.op_log.exceeds_hard_cap())
        {
            if let Err(err) = self.compact_baseline(driver, now_ms) {
                self.compaction_failure_count = self.compaction_failure_count.saturating_add(1);
                let shift = self.compaction_failure_count.saturating_sub(1).min(4);
                let backoff_ms = COMPACTION_RETRY_BASE_MS.saturating_mul(1i64 << shift);
                self.next_compaction_retry_ms = now_ms.saturating_add(backoff_ms);
                self.error_detail = Some(format!(
                    "cold-cache compaction failed (attempt {}): {}",
                    self.compaction_failure_count, err.message
                ));
                if self.op_log.exceeds_hard_cap() {
                    // Hard safety cap breached while compaction cannot persist: release unbounded
                    // op_log memory and degrade explicitly into Error + baseline rebuild instead
                    // of OOMing or silently claiming Tracking with dropped increments.
                    self.op_log.clear();
                    self.hot_cache = HotFrnSizeCache::default();
                    self.journal_status = UsnJournalState::Error;
                    self.needs_baseline_rebuild = true;
                    self.error_detail = Some(format!(
                        "USN op_log hard cap exceeded after compaction failure ({}); marked for baseline rebuild",
                        err.message
                    ));
                }
            }
        }

        // Evaluate 10m / 1h rolling window surge rules.
        let win_snap = self.rolling_window.snapshot(now_ms);
        let free_bytes = self
            .base_meta
            .as_ref()
            .map(|m| m.summary.free_bytes)
            .unwrap_or(u64::MAX);
        let vol_copy = self.volume.clone();
        let raw_cache = &self.dir_raw_frn_cache;
        evaluator.evaluate(
            now_ms,
            &vol_copy,
            free_bytes,
            &win_snap,
            surge_cfg,
            |dir_frn48| {
                let raw_frn64 = raw_cache.get(&dir_frn48).copied().unwrap_or(dir_frn48);
                driver.resolve_path_by_id(&vol_copy, raw_frn64, dir_frn48)
            },
        )
    }

    fn initialize_volume(
        &mut self,
        driver: &dyn UsnVolumeDriver,
        enable_if_inactive: bool,
        now_ms: i64,
    ) -> Result<(), String> {
        let support = driver
            .probe_volume_support(&self.volume)
            .map_err(|e| e.to_string())?;
        if !support.is_fixed_ntfs {
            self.journal_status = UsnJournalState::NonNtfsUnsupported;
            self.error_detail = support.reason;
            return Ok(());
        }

        let live = match driver.query_journal(&self.volume) {
            Ok(meta) => meta,
            Err(UsnQueryError::JournalNotActive) => {
                if enable_if_inactive {
                    driver
                        .create_journal(
                            &self.volume,
                            DEFAULT_USN_MAX_SIZE_BYTES,
                            DEFAULT_USN_ALLOCATION_DELTA_BYTES,
                        )
                        .map_err(|e| e.to_string())?;
                    driver
                        .query_journal(&self.volume)
                        .map_err(|e| e.to_string())?
                } else {
                    self.journal_status = UsnJournalState::JournalInactive;
                    self.error_detail = None;
                    return Ok(());
                }
            }
            Err(UsnQueryError::AccessDenied(msg)) => {
                self.journal_status = UsnJournalState::Error;
                return Err(msg);
            }
            Err(other) => {
                self.journal_status = UsnJournalState::Error;
                return Err(other.to_string());
            }
        };

        // P1-05: Check if on-disk generation manifest (<VOL>_meta.json + matching generation
        // <VOL>_g<gen>_tree.dpt1 + <VOL>_g<gen>_frn.idx) passes full length & checksum verification.
        if !self.needs_baseline_rebuild {
            if let Some(cached) = load_cached_volume_meta(&self.cold_paths.meta_json) {
                if cached.journal_id == Some(live.journal_id)
                    && cached
                        .next_usn
                        .is_some_and(|u| u >= live.lowest_valid_usn && u <= live.next_usn)
                {
                    if let Some((_frn_path, tree_path)) =
                        verify_cold_cache_generation(&self.cold_paths, &cached)
                    {
                        if let Ok(bytes) = std::fs::read(&tree_path) {
                            if let Ok(tree) = decode_tree_binary(&bytes) {
                                if let Ok((topology, large_files)) =
                                    build_compact_topology_and_cold_index(&tree, None)
                                {
                                    let node_count = u32::try_from(tree.len()).unwrap_or(u32::MAX);
                                    drop(tree);
                                    let _ = trim_current_process_working_set();

                                    let summary = cached.summary.unwrap_or_else(|| {
                                        Self::synthetic_summary(
                                            &self.volume,
                                            &topology,
                                            support.space,
                                            now_ms,
                                        )
                                    });
                                    self.active_generation = cached.generation;
                                    self.topology = Some(topology);
                                    self.large_files = large_files;
                                    self.base_meta = Some(ScanVolumeMeta {
                                        summary,
                                        fallback_reason: None,
                                        mft_record_count: None,
                                        binary_node_count: node_count,
                                        binary_byte_len: bytes.len() as u64,
                                    });
                                    self.journal_id = Some(live.journal_id);
                                    self.next_usn = cached.next_usn;
                                    self.last_compacted_at_ms = cached.saved_at_ms;
                                    self.op_log.clear();
                                    self.pending_retry_frns.clear();
                                    self.unreconciled_event_count = 0;
                                    self.needs_baseline_rebuild = false;
                                    self.error_detail = None;
                                    self.journal_status = if cached.next_usn == Some(live.next_usn)
                                    {
                                        UsnJournalState::Tracking
                                    } else {
                                        UsnJournalState::CatchingUp
                                    };
                                    return Ok(());
                                }
                            }
                        }
                    }
                }
            }
        }

        // Cache missing, stale, torn, or JournalID changed -> Capture-Before-Scan baseline!
        self.run_capture_before_scan(driver, now_ms)
    }

    /// Enforces Spec 07 §4.1 Capture-Before-Scan invariant:
    /// 1. Query USN Journal to capture `(anchor_journal_id, anchor_usn)` BEFORE reading `$MFT`.
    /// 2. Perform full `$MFT` scan & build compact topology + `<VOL>_frn.idx` + `<VOL>_tree.dpt1`.
    /// 3. Drop the full `DirectoryTree`, trim Working Set, and persist `<VOL>_meta.json` at `anchor_usn`.
    /// 4. Immediately transition to `Tracking` starting from `anchor_usn`.
    pub fn run_capture_before_scan(
        &mut self,
        driver: &dyn UsnVolumeDriver,
        now_ms: i64,
    ) -> Result<(), String> {
        self.journal_status = UsnJournalState::BaselineScanning;
        let anchor: UsnJournalMeta = driver.query_journal(&self.volume).map_err(|e| {
            self.journal_status = match e {
                UsnQueryError::JournalNotActive => UsnJournalState::JournalInactive,
                UsnQueryError::NonNtfsUnsupported(_) => UsnJournalState::NonNtfsUnsupported,
                _ => UsnJournalState::Error,
            };
            e.to_string()
        })?;

        let reconciled = driver.scan_baseline_mft(&self.volume).map_err(|e| {
            self.journal_status = UsnJournalState::Error;
            e.to_string()
        })?;

        let node_count = u32::try_from(reconciled.scan.tree.len()).unwrap_or(u32::MAX);
        let mft_slots = reconciled
            .scan
            .mft_stats
            .as_ref()
            .map(|s| s.total_record_slots);

        let meta = ScanVolumeMeta {
            summary: reconciled.summary.clone(),
            fallback_reason: reconciled.scan.fallback_reason.clone(),
            mft_record_count: mft_slots,
            binary_node_count: node_count,
            binary_byte_len: 0,
        };

        self.journal_id = Some(anchor.journal_id);
        self.next_usn = Some(anchor.next_usn);
        self.seed_scanned_tree(&reconciled.scan.tree, meta, now_ms)
            .map_err(|e| e.to_string())?;
        drop(reconciled);
        let _ = trim_current_process_working_set();

        self.journal_status = UsnJournalState::Tracking;
        self.error_detail = None;
        Ok(())
    }

    /// Processes a batch of `USN_RECORD_V2` events deterministically (`now_ms` passed explicitly).
    pub fn process_usn_batch(
        &mut self,
        driver: &dyn UsnVolumeDriver,
        records: &[ParsedUsnRecord],
        surge_cfg: &SurgeDetectionConfig,
        now_ms: i64,
    ) {
        let mut pending_renames: HashMap<u64, u64> = HashMap::new();

        for rec in records {
            let event_ts = if rec.timestamp_ms > 0 && rec.timestamp_ms <= now_ms {
                rec.timestamp_ms
            } else {
                now_ms
            };
            self.last_event_at_ms = Some(event_ts);
            self.remember_dir_raw_frn(rec.parent_frn48, rec.raw_parent_frn64);
            if (rec.file_attributes & FILE_ATTR_DIRECTORY) != 0 {
                self.remember_dir_raw_frn(rec.frn48, rec.raw_frn64);
            }

            let is_meta = self.is_meta_record(rec);

            // 1. Rename tracking (OLD_NAME -> NEW_NAME pairing).
            if (rec.reason & REASON_RENAME_OLD_NAME) != 0 && (rec.reason & REASON_FILE_DELETE) == 0
            {
                pending_renames.insert(rec.frn48, rec.parent_frn48);
                if (rec.reason & REASON_RENAME_NEW_NAME) == 0 {
                    continue;
                }
            }

            if (rec.reason & REASON_RENAME_NEW_NAME) != 0 && (rec.reason & REASON_FILE_DELETE) == 0
            {
                let old_parent = pending_renames.remove(&rec.frn48);
                self.handle_rename_new(driver, rec, old_parent);
                // If CLOSE + content-changing reasons also occurred on the same record, fall through.
                if (rec.reason & REASON_CLOSE) == 0 || (rec.reason & CLOSE_WORTHY_REASONS) == 0 {
                    continue;
                }
            }

            // 2. Delete events (FILE_DELETE | CLOSE or standalone FILE_DELETE).
            if (rec.reason & REASON_FILE_DELETE) != 0 {
                self.pending_open_extends.remove(rec.frn48);
                pending_renames.remove(&rec.frn48);
                self.handle_delete(driver, rec, is_meta, surge_cfg, event_ts);
                continue;
            }

            // 3. Close with create / extend / overwrite / truncate / attribute / reparse change.
            if (rec.reason & REASON_CLOSE) != 0 && (rec.reason & CLOSE_WORTHY_REASONS) != 0 {
                self.pending_open_extends.remove(rec.frn48);
                self.handle_close_update(driver, rec, is_meta, surge_cfg, event_ts);
                continue;
            }

            // 3b. Newly created directory prior to CLOSE: register immediately so child files
            // closing before the parent directory handle closes are never orphaned/dropped.
            if (rec.file_attributes & FILE_ATTR_DIRECTORY) != 0
                && (rec.reason & REASON_FILE_CREATE) != 0
                && (rec.reason & REASON_CLOSE) == 0
            {
                self.ensure_dir_record_registered(driver, rec, is_meta, event_ts);
                continue;
            }

            // 4. Open write prior to CLOSE (DATA_EXTEND | DATA_TRUNCATION) -> queue for 15s polling.
            if !is_meta
                && (rec.file_attributes & FILE_ATTR_DIRECTORY) == 0
                && (rec.reason & (REASON_DATA_EXTEND | REASON_DATA_TRUNCATION)) != 0
                && (rec.reason & REASON_CLOSE) == 0
            {
                self.pending_open_extends.insert(PendingOpenExtend {
                    frn48: rec.frn48,
                    raw_frn64: rec.raw_frn64,
                    parent_frn48: rec.parent_frn48,
                });
            }
        }

        self.sync_summary_totals(now_ms);
    }

    /// Samples currently open extending files (Spec 07 §4.2: ensures 15s surge detection even
    /// before handles close).
    pub fn sample_pending_open_extends(
        &mut self,
        driver: &dyn UsnVolumeDriver,
        surge_cfg: &SurgeDetectionConfig,
        now_ms: i64,
    ) {
        let items = self.pending_open_extends.snapshot();
        if items.is_empty() {
            return;
        }
        let mut changed = false;
        for item in items {
            match driver.query_file_by_id(&self.volume, item.raw_frn64, item.frn48, true) {
                Ok(Some(info)) if !info.is_dir => {
                    let is_meta = self
                        .topology
                        .as_ref()
                        .is_some_and(|t| t.is_meta_dir_or_ancestor(item.parent_frn48));
                    let exempt = is_meta
                        || info.normalized_path.as_deref().is_some_and(|p| {
                            is_alert_exempt_path(
                                p,
                                self.cold_paths.frn_idx.parent().unwrap_or(Path::new("")),
                                &surge_cfg.ignored_alert_prefixes,
                            )
                        });
                    let file_name = info
                        .normalized_path
                        .as_deref()
                        .and_then(|p| Path::new(p).file_name())
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| format!("<FRN-{}>", item.frn48));
                    let delta = self.apply_file_measurement(
                        driver,
                        item.frn48,
                        item.parent_frn48,
                        item.parent_frn48,
                        &file_name,
                        &info,
                        is_meta,
                        now_ms,
                    );
                    if delta != 0 {
                        changed = true;
                        if !exempt {
                            self.rolling_window
                                .record_delta(now_ms, item.parent_frn48, delta);
                        }
                    }
                }
                Ok(None) | Ok(Some(_)) => {
                    self.pending_open_extends.remove(item.frn48);
                }
                Err(_) => {}
            }
        }
        if changed {
            self.sync_summary_totals(now_ms);
        }
    }

    fn handle_rename_new(
        &mut self,
        driver: &dyn UsnVolumeDriver,
        rec: &ParsedUsnRecord,
        batch_old_parent: Option<u64>,
    ) {
        self.ensure_parent_dir_present(
            driver,
            rec.parent_frn48,
            rec.raw_parent_frn64,
            None,
            rec.timestamp_ms,
        );
        let is_dir_attr = (rec.file_attributes & FILE_ATTR_DIRECTORY) != 0;
        let known_dir = self
            .topology
            .as_ref()
            .is_some_and(|t| t.get_by_frn(rec.frn48).is_some());

        if is_dir_attr || known_dir {
            if known_dir {
                if let Some(topo) = self.topology.as_mut() {
                    let existing_parent = batch_old_parent.or_else(|| {
                        topo.get_by_frn(rec.frn48).map(|_| rec.parent_frn48) // only move if topology parent differs
                    });
                    let _ = existing_parent;
                    topo.move_dir(rec.frn48, rec.parent_frn48);
                }
                self.op_log.record_rename_or_move(
                    rec.frn48,
                    rec.parent_frn48,
                    rec.file_name.clone(),
                );
            } else {
                let is_meta = self.is_meta_record(rec);
                if let Some(topo) = self.topology.as_mut() {
                    let flags = if is_meta { COMPACT_FLAG_IS_META } else { 0 };
                    topo.insert_dir(rec.frn48, rec.parent_frn48, flags);
                }
                self.op_log.record_upsert(UsnTreePatchOp::UpsertNode {
                    frn48: rec.frn48,
                    parent_frn48: rec.parent_frn48,
                    name: rec.file_name.clone(),
                    is_dir: true,
                    is_meta,
                    is_reparse_point: false,
                    reparse_tag: None,
                    is_cloud_placeholder: false,
                    is_compressed_or_sparse: false,
                    is_hardlink_duplicate: false,
                    hard_link_count: 1,
                    file_attributes: rec.file_attributes,
                    modified_time_ms: rec.timestamp_ms,
                    allocated_bytes: 0,
                    logical_bytes: 0,
                });
            }
            return;
        }

        // File rename / move: look up old parent & bytes.
        let old_opt = self.lookup_old_file(rec.frn48);
        if let Some(mut old) = old_opt {
            let old_parent = batch_old_parent.unwrap_or(old.parent_frn48);
            if old_parent != rec.parent_frn48 {
                if let Some(topo) = self.topology.as_mut() {
                    topo.bubble_delta(
                        old_parent,
                        -(old.allocated_bytes as i64),
                        -(old.logical_bytes as i64),
                        -1,
                        0,
                    );
                    topo.bubble_delta(
                        rec.parent_frn48,
                        old.allocated_bytes as i64,
                        old.logical_bytes as i64,
                        1,
                        0,
                    );
                }
                old.parent_frn48 = rec.parent_frn48;
                self.hot_cache.insert(rec.frn48, old);
                if let Some(lf) = self.large_files.get_mut(&rec.frn48) {
                    lf.parent_frn48 = rec.parent_frn48;
                }
            }
            self.op_log
                .record_rename_or_move(rec.frn48, rec.parent_frn48, rec.file_name.clone());
        } else if let Ok(Some(info)) =
            driver.query_file_by_id(&self.volume, rec.raw_frn64, rec.frn48, true)
        {
            if !info.is_dir {
                let is_meta = self.is_meta_record(rec);
                let _ = self.apply_file_measurement(
                    driver,
                    rec.frn48,
                    rec.parent_frn48,
                    rec.raw_parent_frn64,
                    &rec.file_name,
                    &info,
                    is_meta,
                    rec.timestamp_ms,
                );
            }
        }
    }

    fn handle_delete(
        &mut self,
        driver: &dyn UsnVolumeDriver,
        rec: &ParsedUsnRecord,
        is_meta: bool,
        surge_cfg: &SurgeDetectionConfig,
        event_ts: i64,
    ) {
        let known_dir = self
            .topology
            .as_ref()
            .is_some_and(|t| t.get_by_frn(rec.frn48).is_some());
        if (rec.file_attributes & FILE_ATTR_DIRECTORY) != 0 || known_dir {
            if let Some(topo) = self.topology.as_mut() {
                if let Some((removed_alloc, _, _, _)) = topo.remove_dir_subtree(rec.frn48) {
                    self.op_log.record_delete(rec.frn48);
                    if !is_meta
                        && removed_alloc > 0
                        && !self.is_parent_dir_exempt(driver, rec, surge_cfg)
                    {
                        self.rolling_window.record_delta(
                            event_ts,
                            rec.parent_frn48,
                            -(removed_alloc as i64),
                        );
                    }
                }
            }
            return;
        }

        // File delete: if hard links remain on another path, OpenFileById still succeeds with links >= 1.
        if let Ok(Some(still_alive)) =
            driver.query_file_by_id(&self.volume, rec.raw_frn64, rec.frn48, false)
        {
            if !still_alive.is_dir && still_alive.hard_link_count >= 1 {
                // Only one hard-link name was deleted while the FRN still exists; do not deduct
                // physical space.
                return;
            }
        }

        let Some(old) = self.lookup_old_file(rec.frn48) else {
            return;
        };
        if let Some(topo) = self.topology.as_mut() {
            topo.bubble_delta(
                old.parent_frn48,
                -(old.allocated_bytes as i64),
                -(old.logical_bytes as i64),
                -1,
                0,
            );
        }
        self.hot_cache.remove(rec.frn48);
        self.large_files.remove(&rec.frn48);
        self.op_log.record_delete(rec.frn48);

        if !is_meta
            && (old.flags & COMPACT_FLAG_IS_META) == 0
            && old.allocated_bytes > 0
            && !self.is_parent_dir_exempt(driver, rec, surge_cfg)
        {
            self.rolling_window.record_delta(
                event_ts,
                old.parent_frn48,
                -(old.allocated_bytes as i64),
            );
        }
    }

    fn handle_close_update(
        &mut self,
        driver: &dyn UsnVolumeDriver,
        rec: &ParsedUsnRecord,
        is_meta: bool,
        surge_cfg: &SurgeDetectionConfig,
        event_ts: i64,
    ) {
        let info = match driver.query_file_by_id(&self.volume, rec.raw_frn64, rec.frn48, true) {
            Ok(Some(i)) => {
                self.pending_retry_frns.remove(&rec.frn48);
                i
            }
            Ok(None) => {
                self.pending_retry_frns.remove(&rec.frn48);
                return;
            }
            Err(err) => {
                // P1-03: Never silently drop transient query errors while advancing `next_usn`.
                // Queue bounded retry; if retry queue overflows, mark volume unreconciled.
                if self.pending_retry_frns.contains_key(&rec.frn48)
                    || self.pending_retry_frns.len() < MAX_PENDING_RETRY_FRNS
                {
                    let entry = self.pending_retry_frns.entry(rec.frn48).or_insert_with(|| {
                        PendingRetryFrn {
                            record: rec.clone(),
                            is_meta,
                            event_ts,
                            attempts: 0,
                        }
                    });
                    entry.record = rec.clone();
                    entry.is_meta = is_meta;
                    entry.event_ts = event_ts;
                } else {
                    self.unreconciled_event_count = self.unreconciled_event_count.saturating_add(1);
                    self.needs_baseline_rebuild = true;
                    self.journal_status = UsnJournalState::Error;
                    self.error_detail = Some(format!(
                        "USN retry queue overflowed ({} unreconciled events; last err: {}); scheduled baseline rebuild",
                        self.unreconciled_event_count, err
                    ));
                }
                return;
            }
        };

        let cache_dir = self
            .cold_paths
            .frn_idx
            .parent()
            .unwrap_or_else(|| Path::new(""));
        let exempt = is_meta
            || info.normalized_path.as_deref().is_some_and(|p| {
                is_alert_exempt_path(p, cache_dir, &surge_cfg.ignored_alert_prefixes)
            });

        if info.is_dir {
            self.ensure_parent_dir_present(
                driver,
                rec.parent_frn48,
                rec.raw_parent_frn64,
                info.normalized_path
                    .as_deref()
                    .and_then(|p| Path::new(p).parent())
                    .map(|p| p.to_string_lossy().into_owned())
                    .as_deref(),
                rec.timestamp_ms,
            );
            let mut flags = COMPACT_FLAG_IS_DIR;
            if is_meta {
                flags |= COMPACT_FLAG_IS_META;
            }
            if info.reparse_tag.is_some() || (info.file_attributes & 0x0400) != 0 {
                flags |= COMPACT_FLAG_IS_REPARSE;
            }
            if let Some(topo) = self.topology.as_mut() {
                if info.is_name_surrogate_reparse {
                    if topo.get_by_frn(rec.frn48).is_some() {
                        topo.move_dir(rec.frn48, rec.parent_frn48);
                        topo.clear_dir_children_and_mark_reparse(rec.frn48);
                    } else {
                        topo.insert_dir(rec.frn48, rec.parent_frn48, flags);
                    }
                } else if topo.get_by_frn(rec.frn48).is_none() {
                    topo.insert_dir(rec.frn48, rec.parent_frn48, flags);
                } else {
                    topo.move_dir(rec.frn48, rec.parent_frn48);
                    topo.update_dir_flags(rec.frn48, flags);
                }
            }
            self.op_log.record_upsert(UsnTreePatchOp::UpsertNode {
                frn48: rec.frn48,
                parent_frn48: rec.parent_frn48,
                name: rec.file_name.clone(),
                is_dir: true,
                is_meta,
                is_reparse_point: (flags & COMPACT_FLAG_IS_REPARSE) != 0,
                reparse_tag: info.reparse_tag,
                is_cloud_placeholder: false,
                is_compressed_or_sparse: false,
                is_hardlink_duplicate: false,
                hard_link_count: info.hard_link_count.max(1),
                file_attributes: info.file_attributes,
                modified_time_ms: rec.timestamp_ms,
                allocated_bytes: 0,
                logical_bytes: 0,
            });
            return;
        }

        let delta = self.apply_file_measurement(
            driver,
            rec.frn48,
            rec.parent_frn48,
            rec.raw_parent_frn64,
            &rec.file_name,
            &info,
            is_meta,
            rec.timestamp_ms,
        );
        if !exempt && delta != 0 {
            self.rolling_window
                .record_delta(event_ts, rec.parent_frn48, delta);
        }
    }

    fn ensure_dir_record_registered(
        &mut self,
        driver: &dyn UsnVolumeDriver,
        rec: &ParsedUsnRecord,
        is_meta: bool,
        event_ts: i64,
    ) {
        if rec.frn48 == FRN_ROOT_DIR || rec.frn48 == 0 {
            return;
        }
        if self
            .topology
            .as_ref()
            .is_some_and(|t| t.get_by_frn(rec.frn48).is_some())
        {
            return;
        }
        self.ensure_parent_dir_present(
            driver,
            rec.parent_frn48,
            rec.raw_parent_frn64,
            None,
            event_ts,
        );
        let mut flags = COMPACT_FLAG_IS_DIR;
        if is_meta {
            flags |= COMPACT_FLAG_IS_META;
        }
        if (rec.file_attributes & 0x0400) != 0 {
            flags |= COMPACT_FLAG_IS_REPARSE;
        }
        if self
            .topology
            .as_mut()
            .is_some_and(|topo| !topo.insert_dir(rec.frn48, rec.parent_frn48, flags))
        {
            return;
        }
        self.op_log.record_upsert(UsnTreePatchOp::UpsertNode {
            frn48: rec.frn48,
            parent_frn48: rec.parent_frn48,
            name: rec.file_name.clone(),
            is_dir: true,
            is_meta,
            is_reparse_point: (flags & COMPACT_FLAG_IS_REPARSE) != 0,
            reparse_tag: None,
            is_cloud_placeholder: false,
            is_compressed_or_sparse: false,
            is_hardlink_duplicate: false,
            hard_link_count: 1,
            file_attributes: rec.file_attributes,
            modified_time_ms: rec.timestamp_ms,
            allocated_bytes: 0,
            logical_bytes: 0,
        });
    }

    /// Backfills any missing ancestor directory chain when a child file closes (or is sampled)
    /// before its parent directory's `REASON_CLOSE` event has been processed.
    fn ensure_parent_dir_present(
        &mut self,
        driver: &dyn UsnVolumeDriver,
        dir_frn48: u64,
        raw_dir_frn64: u64,
        dir_path_hint: Option<&str>,
        timestamp_ms: i64,
    ) {
        use std::collections::HashSet;

        if dir_frn48 == FRN_ROOT_DIR || dir_frn48 == 0 {
            return;
        }
        if self
            .topology
            .as_ref()
            .is_none_or(|t| t.get_by_frn(dir_frn48).is_some())
        {
            return;
        }

        struct PendingDirNode {
            frn48: u64,
            parent_frn48: u64,
            name: String,
            is_reparse: bool,
            reparse_tag: Option<u32>,
            file_attributes: u32,
        }

        let mut chain: Vec<PendingDirNode> = Vec::new();
        let mut seen: HashSet<u64> = HashSet::new();
        let mut cur_frn = dir_frn48;
        let mut cur_raw = if raw_dir_frn64 != 0 {
            raw_dir_frn64
        } else {
            self.dir_raw_frn_cache
                .get(&dir_frn48)
                .copied()
                .unwrap_or(dir_frn48)
        };
        let mut cur_hint = dir_path_hint.map(ToString::to_string);

        for _ in 0..64 {
            if cur_frn == FRN_ROOT_DIR || cur_frn == 0 || !seen.insert(cur_frn) {
                break;
            }
            if self
                .topology
                .as_ref()
                .is_some_and(|t| t.get_by_frn(cur_frn).is_some())
            {
                break;
            }

            let info_opt = driver
                .query_file_by_id(&self.volume, cur_raw, cur_frn, true)
                .ok()
                .flatten();

            let resolved_path = info_opt
                .as_ref()
                .and_then(|i| i.normalized_path.clone())
                .or_else(|| cur_hint.clone());
            let dir_name = resolved_path
                .as_deref()
                .and_then(|p| Path::new(p).file_name())
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| format!("<DIR-{cur_frn}>"));

            let (file_attributes, reparse_tag, is_reparse) = match &info_opt {
                Some(info) => (
                    info.file_attributes,
                    info.reparse_tag,
                    info.reparse_tag.is_some() || (info.file_attributes & 0x0400) != 0,
                ),
                None => (FILE_ATTR_DIRECTORY, None, false),
            };

            let parent_path_opt = resolved_path
                .as_deref()
                .and_then(|p| Path::new(p).parent())
                .map(|p| p.to_string_lossy().into_owned());

            let (next_raw, next_frn) = match parent_path_opt.as_deref() {
                Some(pp) if Path::new(pp).parent().is_none() => (FRN_ROOT_DIR, FRN_ROOT_DIR),
                Some(pp) => driver
                    .resolve_path_frn(pp)
                    .unwrap_or((FRN_ROOT_DIR, FRN_ROOT_DIR)),
                None => (FRN_ROOT_DIR, FRN_ROOT_DIR),
            };

            chain.push(PendingDirNode {
                frn48: cur_frn,
                parent_frn48: next_frn,
                name: dir_name,
                is_reparse,
                reparse_tag,
                file_attributes,
            });

            if next_frn == FRN_ROOT_DIR || next_frn == cur_frn {
                break;
            }
            cur_frn = next_frn;
            cur_raw = next_raw;
            cur_hint = parent_path_opt;
        }

        for node in chain.into_iter().rev() {
            let is_meta = node.name.eq_ignore_ascii_case("$Extend")
                || self
                    .topology
                    .as_ref()
                    .is_some_and(|t| t.is_meta_dir_or_ancestor(node.parent_frn48));
            let mut flags = COMPACT_FLAG_IS_DIR;
            if is_meta {
                flags |= COMPACT_FLAG_IS_META;
            }
            if node.is_reparse {
                flags |= COMPACT_FLAG_IS_REPARSE;
            }
            if self
                .topology
                .as_mut()
                .is_some_and(|topo| !topo.insert_dir(node.frn48, node.parent_frn48, flags))
            {
                continue;
            }
            self.op_log.record_upsert(UsnTreePatchOp::UpsertNode {
                frn48: node.frn48,
                parent_frn48: node.parent_frn48,
                name: node.name,
                is_dir: true,
                is_meta,
                is_reparse_point: node.is_reparse,
                reparse_tag: node.reparse_tag,
                is_cloud_placeholder: false,
                is_compressed_or_sparse: false,
                is_hardlink_duplicate: false,
                hard_link_count: 1,
                file_attributes: node.file_attributes,
                modified_time_ms: timestamp_ms,
                allocated_bytes: 0,
                logical_bytes: 0,
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_file_measurement(
        &mut self,
        driver: &dyn UsnVolumeDriver,
        frn48: u64,
        parent_frn48: u64,
        raw_parent_frn64: u64,
        file_name: &str,
        info: &UsnFilePhysicalInfo,
        is_meta: bool,
        modified_ms: i64,
    ) -> i64 {
        let parent_hint = info
            .normalized_path
            .as_deref()
            .and_then(|p| Path::new(p).parent())
            .map(|p| p.to_string_lossy().into_owned());
        self.ensure_parent_dir_present(
            driver,
            parent_frn48,
            raw_parent_frn64,
            parent_hint.as_deref(),
            modified_ms,
        );
        let new_alloc = if info.is_cloud_placeholder {
            0
        } else {
            info.allocated_bytes
        };
        let new_logical = info.logical_bytes;
        let mut flags = 0u16;
        if is_meta {
            flags |= COMPACT_FLAG_IS_META;
        }
        if info.reparse_tag.is_some() {
            flags |= COMPACT_FLAG_IS_REPARSE;
        }
        if info.is_cloud_placeholder {
            flags |= COMPACT_FLAG_IS_CLOUD_PLACEHOLDER;
        }
        if info.is_compressed_or_sparse {
            flags |= COMPACT_FLAG_IS_COMPRESSED_OR_SPARSE;
        }

        let old_opt = self.lookup_old_file(frn48);
        let delta_alloc = match old_opt {
            Some(old) => {
                if old.parent_frn48 == parent_frn48 {
                    let da = (new_alloc as i64).saturating_sub(old.allocated_bytes as i64);
                    let dl = (new_logical as i64).saturating_sub(old.logical_bytes as i64);
                    if da != 0 || dl != 0 {
                        if let Some(topo) = self.topology.as_mut() {
                            topo.bubble_delta(parent_frn48, da, dl, 0, 0);
                        }
                    }
                    da
                } else {
                    if let Some(topo) = self.topology.as_mut() {
                        topo.bubble_delta(
                            old.parent_frn48,
                            -(old.allocated_bytes as i64),
                            -(old.logical_bytes as i64),
                            -1,
                            0,
                        );
                        topo.bubble_delta(parent_frn48, new_alloc as i64, new_logical as i64, 1, 0);
                    }
                    (new_alloc as i64).saturating_sub(old.allocated_bytes as i64)
                }
            }
            None => {
                if let Some(topo) = self.topology.as_mut() {
                    topo.bubble_delta(parent_frn48, new_alloc as i64, new_logical as i64, 1, 0);
                }
                new_alloc as i64
            }
        };

        self.hot_cache.insert(
            frn48,
            HotFrnEntry {
                parent_frn48,
                allocated_bytes: new_alloc,
                logical_bytes: new_logical,
                flags,
            },
        );
        if new_alloc >= DEFAULT_PRUNE_MIN_FILE_BYTES {
            self.large_files.insert(
                frn48,
                LargeFileEntry {
                    parent_frn48,
                    allocated_bytes: new_alloc,
                    logical_bytes: new_logical,
                    flags,
                },
            );
        } else {
            self.large_files.remove(&frn48);
        }

        self.op_log.record_upsert(UsnTreePatchOp::UpsertNode {
            frn48,
            parent_frn48,
            name: file_name.to_string(),
            is_dir: false,
            is_meta,
            is_reparse_point: info.reparse_tag.is_some(),
            reparse_tag: info.reparse_tag,
            is_cloud_placeholder: info.is_cloud_placeholder,
            is_compressed_or_sparse: info.is_compressed_or_sparse,
            is_hardlink_duplicate: false,
            hard_link_count: info.hard_link_count.max(1),
            file_attributes: info.file_attributes,
            modified_time_ms: modified_ms,
            allocated_bytes: new_alloc,
            logical_bytes: new_logical,
        });

        delta_alloc
    }

    fn lookup_old_file(&self, frn48: u64) -> Option<HotFrnEntry> {
        if let Some(entry) = self.hot_cache.get(frn48) {
            return Some(entry);
        }
        match self.op_log.lookup_file_override(frn48) {
            Some(UncompactedFileState::Upserted(entry)) => return Some(entry),
            Some(UncompactedFileState::Deleted) => return None,
            None => {}
        }
        let (frn_idx_path, _) = self.active_cold_paths();
        if let Ok(Some(cold)) = read_cold_frn_entry(&frn_idx_path, frn48) {
            return Some(HotFrnEntry {
                parent_frn48: cold.parent_frn48,
                allocated_bytes: cold.allocated_bytes,
                logical_bytes: cold.logical_bytes,
                flags: cold.flags as u16,
            });
        }
        None
    }

    /// Retries FRNs that previously suffered transient `query_file_by_id` errors (P1-03).
    fn retry_pending_frns(
        &mut self,
        driver: &dyn UsnVolumeDriver,
        surge_cfg: &SurgeDetectionConfig,
        now_ms: i64,
    ) {
        let pending_list: Vec<PendingRetryFrn> =
            self.pending_retry_frns.drain().map(|(_, v)| v).collect();
        let mut recovered_any = false;
        for mut item in pending_list {
            match driver.query_file_by_id(
                &self.volume,
                item.record.raw_frn64,
                item.record.frn48,
                true,
            ) {
                Ok(Some(_)) => {
                    self.handle_close_update(
                        driver,
                        &item.record,
                        item.is_meta,
                        surge_cfg,
                        item.event_ts,
                    );
                    recovered_any = true;
                }
                Ok(None) => {
                    // File is confirmed gone; no further drift.
                }
                Err(err) => {
                    item.attempts = item.attempts.saturating_add(1);
                    if item.attempts < MAX_FRN_QUERY_RETRIES {
                        self.pending_retry_frns.insert(item.record.frn48, item);
                    } else {
                        self.unreconciled_event_count =
                            self.unreconciled_event_count.saturating_add(1);
                        self.needs_baseline_rebuild = true;
                        self.journal_status = UsnJournalState::Error;
                        self.error_detail = Some(format!(
                            "USN query_file_by_id exhausted retries for FRN {} ({} unreconciled; last err: {}); scheduled baseline rebuild",
                            item.record.frn48, self.unreconciled_event_count, err
                        ));
                    }
                }
            }
        }
        if recovered_any {
            self.sync_summary_totals(now_ms);
        }
    }

    fn is_meta_record(&self, rec: &ParsedUsnRecord) -> bool {
        if (rec.frn48 < 16 && rec.frn48 != FRN_ROOT_DIR) || rec.parent_frn48 == FRN_EXTEND {
            return true;
        }
        if rec.frn48 == FRN_MFT
            || rec.file_name.eq_ignore_ascii_case("$Extend")
            || rec.file_name.eq_ignore_ascii_case("$UsnJrnl")
            || rec.file_name.eq_ignore_ascii_case("$LogFile")
            || rec.file_name.eq_ignore_ascii_case("$MFT")
            || rec.file_name.starts_with("$UsnJrnl:")
        {
            return true;
        }
        self.topology
            .as_ref()
            .is_some_and(|t| t.is_meta_dir_or_ancestor(rec.parent_frn48))
    }

    fn is_parent_dir_exempt(
        &self,
        driver: &dyn UsnVolumeDriver,
        rec: &ParsedUsnRecord,
        surge_cfg: &SurgeDetectionConfig,
    ) -> bool {
        let raw_parent = self
            .dir_raw_frn_cache
            .get(&rec.parent_frn48)
            .copied()
            .unwrap_or(rec.raw_parent_frn64);
        let Some(dir_path) = driver.resolve_path_by_id(&self.volume, raw_parent, rec.parent_frn48)
        else {
            return false;
        };
        let cache_dir = self
            .cold_paths
            .frn_idx
            .parent()
            .unwrap_or_else(|| Path::new(""));
        is_alert_exempt_path(&dir_path, cache_dir, &surge_cfg.ignored_alert_prefixes)
    }

    fn remember_dir_raw_frn(&mut self, frn48: u64, raw_frn64: u64) {
        if frn48 == 0 || raw_frn64 == 0 {
            return;
        }
        if self.dir_raw_frn_cache.len() >= MAX_DIR_RAW_FRN_CACHE
            && !self.dir_raw_frn_cache.contains_key(&frn48)
        {
            if let Some(first_key) = self.dir_raw_frn_cache.keys().next().copied() {
                self.dir_raw_frn_cache.remove(&first_key);
            }
        }
        self.dir_raw_frn_cache.insert(frn48, raw_frn64);
    }

    fn sync_summary_totals(&mut self, now_ms: i64) {
        let (Some(topo), Some(meta)) = (self.topology.as_ref(), self.base_meta.as_mut()) else {
            return;
        };
        let Some(root) = topo.root() else {
            return;
        };
        meta.summary.file_allocated = root.allocated_bytes;
        meta.summary.total_files = root.file_count;
        meta.summary.total_dirs = root.dir_count;
        meta.summary.ghost_bytes = VolumeSummary::compute_ghost_bytes(
            meta.summary.total_used,
            meta.summary.file_allocated,
        );
        let existing_vss = meta
            .summary
            .ghost_breakdown
            .vss_available
            .then_some(meta.summary.ghost_breakdown.vss_bytes);
        meta.summary.ghost_breakdown =
            GhostBreakdown::from_ghost_and_vss(meta.summary.ghost_bytes, existing_vss);
        meta.summary.scanned_at = now_ms;
    }

    fn reconcile_live_summary_with_space(&mut self, space: VolumeSpaceInfo, now_ms: i64) {
        let Some(meta) = self.base_meta.as_mut() else {
            return;
        };
        meta.summary.total_capacity = space.total_capacity;
        meta.summary.free_bytes = space.free_bytes;
        meta.summary.total_used = space.total_used();
        self.sync_summary_totals(now_ms);
    }

    /// Captures an immutable materialization plan while holding the per-volume lock so disk I/O
    /// and BinaryTreeV1 encoding run lock-free (P2-01), while preserving honest watermark
    /// timestamps and refusing corrupted/unreconciled trees (P1-02).
    fn prepare_live_tree_snapshot(&self, now_ms: i64) -> Result<LiveTreeMaterializePlan, IpcError> {
        if self.journal_status == UsnJournalState::Error && self.needs_baseline_rebuild {
            return Err(IpcError::new(
                IpcErrorCode::ScanFailed,
                format!(
                    "sentinel live tree for '{}' requires baseline rebuild before snapshot use",
                    self.volume
                ),
            ));
        }
        let (_, tree_dpt1_path) = self.active_cold_paths();
        // P1-02: Only stamp `now_ms` when actively caught-up (`is_baseline_ready`); otherwise
        // preserve the real data watermark timestamp instead of pretending stale data is live.
        let watermark_ms = if self.is_baseline_ready() {
            now_ms
        } else {
            self.last_event_at_ms
                .or_else(|| self.base_meta.as_ref().map(|m| m.summary.scanned_at))
                .unwrap_or(self.last_compacted_at_ms)
        };
        Ok(LiveTreeMaterializePlan {
            volume: self.volume.clone(),
            tree_dpt1_path,
            ops: self.op_log.ops().to_vec(),
            base_meta: self.base_meta.clone(),
            root_snapshot: self.topology.as_ref().and_then(|t| t.root().copied()),
            watermark_ms,
        })
    }

    fn materialize_live_tree_plan(
        plan: LiveTreeMaterializePlan,
        driver: &dyn UsnVolumeDriver,
    ) -> Result<(ScanVolumeMeta, Vec<u8>), IpcError> {
        let dpt1_bytes = std::fs::read(&plan.tree_dpt1_path).map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::ScanFailed,
                format!(
                    "cold tree baseline '{}' is not available",
                    plan.tree_dpt1_path.display()
                ),
                err.to_string(),
            )
        })?;

        // Fast path: when there are zero uncompacted USN patch ops and we already have base_meta,
        // avoid decoding and re-encoding millions of tree nodes — just refresh volume space metrics
        // and stream the exact on-disk BinaryTreeV1 payload directly.
        if plan.ops.is_empty() {
            if let Some(existing) = plan.base_meta.as_ref() {
                let mut summary = existing.summary.clone();
                if let Ok(sp) = driver.query_volume_space(&plan.volume) {
                    summary.total_capacity = sp.total_capacity;
                    summary.free_bytes = sp.free_bytes;
                    summary.total_used = sp.total_used();
                    summary.ghost_bytes = VolumeSummary::compute_ghost_bytes(
                        summary.total_used,
                        summary.file_allocated,
                    );
                    let existing_vss = summary
                        .ghost_breakdown
                        .vss_available
                        .then_some(summary.ghost_breakdown.vss_bytes);
                    summary.ghost_breakdown =
                        GhostBreakdown::from_ghost_and_vss(summary.ghost_bytes, existing_vss);
                }
                summary.scanned_at = plan.watermark_ms;
                let meta = ScanVolumeMeta {
                    summary,
                    fallback_reason: existing.fallback_reason.clone(),
                    mft_record_count: existing.mft_record_count,
                    binary_node_count: existing.binary_node_count,
                    binary_byte_len: dpt1_bytes.len() as u64,
                };
                return Ok((meta, dpt1_bytes));
            }
        }

        let mut tree = decode_tree_binary(&dpt1_bytes).map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InternalError,
                "failed to decode cold BinaryTreeV1 baseline",
                err.to_string(),
            )
        })?;
        drop(dpt1_bytes);

        if !plan.ops.is_empty() {
            tree.apply_usn_patch_ops(&plan.ops);
        }

        let space = driver.query_volume_space(&plan.volume).ok().or_else(|| {
            plan.base_meta.as_ref().map(|m| VolumeSpaceInfo {
                total_capacity: m.summary.total_capacity,
                free_bytes: m.summary.free_bytes,
                available_to_caller: m.summary.free_bytes,
            })
        });
        let vss_bytes = plan.base_meta.as_ref().and_then(|m| {
            m.summary
                .ghost_breakdown
                .vss_available
                .then_some(m.summary.ghost_breakdown.vss_bytes)
        });
        let summary = if let Some(sp) = space {
            reconcile_volume_summary(
                &tree,
                ReconcileInput {
                    volume: plan.volume.clone(),
                    label: plan
                        .base_meta
                        .as_ref()
                        .and_then(|m| m.summary.label.clone()),
                    filesystem: plan
                        .base_meta
                        .as_ref()
                        .and_then(|m| m.summary.filesystem.clone()),
                    scan_mode: tree.scan_mode(),
                    space: sp,
                    vss_bytes,
                    scanned_at: plan.watermark_ms,
                    scan_duration_ms: 0,
                },
                &ReconcileOptions::default(),
            )
        } else if let Some(existing) = plan.base_meta.as_ref() {
            let mut s = existing.summary.clone();
            s.file_allocated = tree.stats().file_allocated;
            s.total_files = tree.stats().total_files;
            s.total_dirs = tree.stats().total_dirs;
            s.ghost_bytes = VolumeSummary::compute_ghost_bytes(s.total_used, s.file_allocated);
            let existing_vss = s
                .ghost_breakdown
                .vss_available
                .then_some(s.ghost_breakdown.vss_bytes);
            s.ghost_breakdown = GhostBreakdown::from_ghost_and_vss(s.ghost_bytes, existing_vss);
            s.scanned_at = plan.watermark_ms;
            s
        } else {
            let file_allocated = plan.root_snapshot.map(|r| r.allocated_bytes).unwrap_or(0);
            let total_files = plan.root_snapshot.map(|r| r.file_count).unwrap_or(0);
            let total_dirs = plan.root_snapshot.map(|r| r.dir_count).unwrap_or(0);
            VolumeSummary {
                volume: plan.volume.clone(),
                label: None,
                filesystem: Some("NTFS".to_string()),
                scan_mode: ScanMode::MftRaw,
                total_capacity: file_allocated,
                free_bytes: 0,
                total_used: file_allocated,
                file_allocated,
                ghost_bytes: 0,
                meta_file_bytes: 0,
                total_files,
                total_dirs,
                scanned_at: plan.watermark_ms,
                scan_duration_ms: 0,
                ghost_breakdown: GhostBreakdown::from_ghost_and_vss(0, None),
                system_highlights: Vec::new(),
            }
        };

        let binary = encode_tree_binary(&tree).map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InternalError,
                "failed to encode live BinaryTreeV1 snapshot",
                err.to_string(),
            )
        })?;
        let meta = ScanVolumeMeta {
            summary,
            fallback_reason: plan
                .base_meta
                .as_ref()
                .and_then(|m| m.fallback_reason.clone()),
            mft_record_count: plan.base_meta.as_ref().and_then(|m| m.mft_record_count),
            binary_node_count: u32::try_from(tree.len()).unwrap_or(u32::MAX),
            binary_byte_len: binary.len() as u64,
        };
        drop(tree);
        Ok((meta, binary))
    }

    /// Materializes a live `BinaryTreeV1` snapshot by decoding the active generation `tree.dpt1`
    /// and patching it with `UsnOpLog`, then dropping the temporary `DirectoryTree` (Spec 07 §6.1).
    pub fn build_live_tree_snapshot(
        &mut self,
        driver: &dyn UsnVolumeDriver,
        now_ms: i64,
    ) -> Result<(ScanVolumeMeta, Vec<u8>), IpcError> {
        let plan = self.prepare_live_tree_snapshot(now_ms)?;
        Self::materialize_live_tree_plan(plan, driver)
    }

    /// Merges `UsnOpLog` back into a new generation `<VOL>_g<gen>_tree.dpt1`, `frn.idx`, and
    /// `<VOL>_meta.json` atomically, clears `UsnOpLog`, and trims the service working set (Spec 07 §3.3).
    pub fn compact_baseline(
        &mut self,
        driver: &dyn UsnVolumeDriver,
        now_ms: i64,
    ) -> Result<(), IpcError> {
        let (_, active_tree_dpt1) = self.active_cold_paths();
        if self.op_log.is_empty() || !active_tree_dpt1.is_file() {
            self.last_compacted_at_ms = now_ms;
            return Ok(());
        }
        let dpt1_bytes = std::fs::read(&active_tree_dpt1).map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InternalError,
                "failed to read cold tree for compaction",
                err.to_string(),
            )
        })?;
        let mut tree = decode_tree_binary(&dpt1_bytes).map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InternalError,
                "failed to decode cold tree for compaction",
                err.to_string(),
            )
        })?;
        drop(dpt1_bytes);

        tree.apply_usn_patch_ops(self.op_log.ops());
        let space = driver.query_volume_space(&self.volume).ok().or_else(|| {
            self.base_meta.as_ref().map(|m| VolumeSpaceInfo {
                total_capacity: m.summary.total_capacity,
                free_bytes: m.summary.free_bytes,
                available_to_caller: m.summary.free_bytes,
            })
        });
        let summary = if let Some(sp) = space {
            reconcile_volume_summary(
                &tree,
                ReconcileInput {
                    volume: self.volume.clone(),
                    label: self
                        .base_meta
                        .as_ref()
                        .and_then(|m| m.summary.label.clone()),
                    filesystem: self
                        .base_meta
                        .as_ref()
                        .and_then(|m| m.summary.filesystem.clone()),
                    scan_mode: tree.scan_mode(),
                    space: sp,
                    vss_bytes: self.base_meta.as_ref().and_then(|m| {
                        m.summary
                            .ghost_breakdown
                            .vss_available
                            .then_some(m.summary.ghost_breakdown.vss_bytes)
                    }),
                    scanned_at: now_ms,
                    scan_duration_ms: 0,
                },
                &ReconcileOptions::default(),
            )
        } else {
            self.base_meta
                .as_ref()
                .map(|m| m.summary.clone())
                .unwrap_or_else(|| {
                    Self::synthetic_summary(
                        &self.volume,
                        self.topology
                            .as_ref()
                            .unwrap_or(&CompactDirTopology::default()),
                        None,
                        now_ms,
                    )
                })
        };

        let meta = ScanVolumeMeta {
            summary,
            fallback_reason: self
                .base_meta
                .as_ref()
                .and_then(|m| m.fallback_reason.clone()),
            mft_record_count: self.base_meta.as_ref().and_then(|m| m.mft_record_count),
            binary_node_count: u32::try_from(tree.len()).unwrap_or(u32::MAX),
            binary_byte_len: 0,
        };
        self.seed_scanned_tree(&tree, meta, now_ms)?;
        drop(tree);
        let _ = trim_current_process_working_set();
        Ok(())
    }

    pub fn to_telemetry(
        &mut self,
        driver: &dyn UsnVolumeDriver,
        now_ms: i64,
    ) -> UsnVolumeTelemetry {
        let win: RollingWindowSnapshot = self.rolling_window.snapshot(now_ms);
        let top_10m_dirs = win
            .top_10m_dir_deltas
            .iter()
            .take(3)
            .map(|&(frn, delta_bytes)| {
                let raw = self.dir_raw_frn_cache.get(&frn).copied().unwrap_or(frn);
                let path = driver
                    .resolve_path_by_id(&self.volume, raw, frn)
                    .filter(|p| !p.trim().is_empty())
                    .unwrap_or_else(|| format!("<已清理目录 #{frn}>"));
                core_protocol::SurgeContributor {
                    frn,
                    path,
                    delta_bytes,
                }
            })
            .collect();
        let top_1h_dirs = win
            .top_1h_dir_deltas
            .iter()
            .take(3)
            .map(|&(frn, delta_bytes)| {
                let raw = self.dir_raw_frn_cache.get(&frn).copied().unwrap_or(frn);
                let path = driver
                    .resolve_path_by_id(&self.volume, raw, frn)
                    .filter(|p| !p.trim().is_empty())
                    .unwrap_or_else(|| format!("<已清理目录 #{frn}>"));
                core_protocol::SurgeContributor {
                    frn,
                    path,
                    delta_bytes,
                }
            })
            .collect();

        UsnVolumeTelemetry {
            volume: self.volume.clone(),
            journal_status: self.journal_status,
            journal_id: self.journal_id,
            next_usn: self.next_usn,
            live_summary: self.base_meta.as_ref().map(|m| m.summary.clone()),
            window_10m_net_bytes: win.window_10m_net_bytes,
            window_10m_gross_bytes: win.window_10m_gross_bytes,
            window_10m_events: win.window_10m_events,
            window_1h_net_bytes: win.window_1h_net_bytes,
            window_1h_gross_bytes: win.window_1h_gross_bytes,
            window_1h_events: win.window_1h_events,
            top_10m_dirs,
            top_1h_dirs,
            last_event_at_ms: self.last_event_at_ms,
            error_detail: self.error_detail.clone(),
        }
    }

    fn synthetic_summary(
        volume: &str,
        topo: &CompactDirTopology,
        space: Option<VolumeSpaceInfo>,
        now_ms: i64,
    ) -> VolumeSummary {
        let root = topo.root().copied();
        let file_allocated = root.map(|r| r.allocated_bytes).unwrap_or(0);
        let total_files = root.map(|r| r.file_count).unwrap_or(0);
        let total_dirs = root.map(|r| r.dir_count).unwrap_or(0);
        let (total_capacity, free_bytes, total_used) = match space {
            Some(sp) => (sp.total_capacity, sp.free_bytes, sp.total_used()),
            None => (file_allocated, 0, file_allocated),
        };
        let ghost_bytes = VolumeSummary::compute_ghost_bytes(total_used, file_allocated);
        VolumeSummary {
            volume: volume.to_string(),
            label: None,
            filesystem: Some("NTFS".to_string()),
            scan_mode: ScanMode::MftRaw,
            total_capacity,
            free_bytes,
            total_used,
            file_allocated,
            ghost_bytes,
            meta_file_bytes: 0,
            total_files,
            total_dirs,
            scanned_at: now_ms,
            scan_duration_ms: 0,
            ghost_breakdown: GhostBreakdown::from_ghost_and_vss(ghost_bytes, None),
            system_highlights: Vec::new(),
        }
    }
}

/// Multi-volume USN tracking coordinator shared between the background monitor thread and IPC
/// handlers inside `ServiceRuntimeState` (P2-01: per-volume fine-grained locks + lock-free live
/// tree materialization).
pub struct UsnCoordinator {
    cache_dir: std::path::PathBuf,
    driver: Arc<dyn UsnVolumeDriver>,
    volumes: RwLock<HashMap<String, Arc<Mutex<UsnVolumeTracker>>>>,
    watched_volumes: RwLock<HashSet<String>>,
    evaluator: Mutex<SurgeAlertEvaluator>,
    alerts: Mutex<VecDeque<UsnSurgeAlert>>,
}

impl UsnCoordinator {
    pub fn new(
        cache_dir: std::path::PathBuf,
        watched_volumes: &[String],
        driver: Arc<dyn UsnVolumeDriver>,
    ) -> Self {
        let coordinator = Self {
            cache_dir,
            driver,
            volumes: RwLock::new(HashMap::new()),
            watched_volumes: RwLock::new(HashSet::new()),
            evaluator: Mutex::new(SurgeAlertEvaluator::new()),
            alerts: Mutex::new(VecDeque::with_capacity(MAX_SURGE_ALERTS_RING)),
        };
        coordinator.sync_watched_volumes(watched_volumes);
        coordinator
    }

    /// Queries the live USN journal anchor BEFORE executing a regular full volume scan (P1-01).
    pub fn capture_journal_anchor(&self, canonical_vol: &str) -> Option<UsnJournalMeta> {
        let vol = normalize_volume(canonical_vol).ok()?;
        self.driver.query_journal(&vol).ok()
    }

    pub fn sync_watched_volumes(&self, watched_volumes: &[String]) {
        let mut normalized = Vec::new();
        for raw in watched_volumes {
            if let Ok(norm) = normalize_volume(raw) {
                if !normalized
                    .iter()
                    .any(|v: &String| v.eq_ignore_ascii_case(&norm))
                {
                    normalized.push(norm);
                }
            }
        }
        if normalized.is_empty() {
            normalized.push("C:".to_string());
        }

        if let Ok(mut watched) = self.watched_volumes.write() {
            watched.clear();
            for vol in &normalized {
                watched.insert(vol.clone());
            }
        }

        // Preserve non-watched volume trackers (e.g. recently scanned `D:`) in `self.volumes` so
        // follow-up or parallel CLI queries can reuse their cold baseline within TTL instead of
        // having `step_all()` evict them every 350ms!
        if let Ok(mut map) = self.volumes.write() {
            for vol in normalized {
                if let std::collections::hash_map::Entry::Vacant(e) = map.entry(vol.clone()) {
                    if let Ok(tracker) = UsnVolumeTracker::new(&vol, &self.cache_dir) {
                        e.insert(Arc::new(Mutex::new(tracker)));
                    }
                }
            }
        }
    }

    fn is_volume_watched(&self, canonical_vol: &str) -> bool {
        self.watched_volumes
            .read()
            .ok()
            .is_some_and(|w| w.contains(canonical_vol))
    }

    fn get_or_create_tracker(
        &self,
        canonical_vol: &str,
    ) -> Result<Arc<Mutex<UsnVolumeTracker>>, IpcError> {
        let vol = normalize_volume(canonical_vol).map_err(|_| {
            IpcError::new(
                IpcErrorCode::InvalidRequest,
                format!("invalid volume '{canonical_vol}'"),
            )
        })?;
        if let Ok(map) = self.volumes.read() {
            if let Some(t) = map.get(&vol) {
                return Ok(Arc::clone(t));
            }
        }
        let mut map = self
            .volumes
            .write()
            .map_err(|_| IpcError::new(IpcErrorCode::InternalError, "usn volumes lock poisoned"))?;
        if let Some(t) = map.get(&vol) {
            return Ok(Arc::clone(t));
        }
        let tracker = Arc::new(Mutex::new(UsnVolumeTracker::new(&vol, &self.cache_dir)?));
        map.insert(vol, Arc::clone(&tracker));
        Ok(tracker)
    }

    pub fn record_scanned_tree(
        &self,
        canonical_vol: &str,
        tree: &DirectoryTree,
        meta: ScanVolumeMeta,
        now_ms: i64,
    ) -> Result<(), IpcError> {
        let vol = normalize_volume(canonical_vol).map_err(|_| {
            IpcError::new(
                IpcErrorCode::InvalidRequest,
                format!("invalid volume '{canonical_vol}'"),
            )
        })?;
        let tracker = self.get_or_create_tracker(&vol)?;
        let mut guard = tracker.lock().map_err(|_| {
            IpcError::new(IpcErrorCode::InternalError, "volume tracker lock poisoned")
        })?;
        guard.seed_scanned_tree(tree, meta, now_ms)?;
        if !self.is_volume_watched(&vol) {
            guard.release_in_memory_topology();
        }
        Ok(())
    }

    pub fn record_scanned_tree_with_anchor(
        &self,
        canonical_vol: &str,
        tree: &DirectoryTree,
        meta: ScanVolumeMeta,
        pre_scan_anchor: Option<UsnJournalMeta>,
        now_ms: i64,
    ) -> Result<(), IpcError> {
        let vol = normalize_volume(canonical_vol).map_err(|_| {
            IpcError::new(
                IpcErrorCode::InvalidRequest,
                format!("invalid volume '{canonical_vol}'"),
            )
        })?;
        let tracker = self.get_or_create_tracker(&vol)?;
        let mut guard = tracker.lock().map_err(|_| {
            IpcError::new(IpcErrorCode::InternalError, "volume tracker lock poisoned")
        })?;
        guard.seed_scanned_tree_with_anchor(tree, meta, pre_scan_anchor, now_ms)?;
        if !self.is_volume_watched(&vol) {
            guard.release_in_memory_topology();
        }
        Ok(())
    }

    pub fn step_all(
        &self,
        watched_volumes: &[String],
        surge_cfg: &SurgeDetectionConfig,
        enable_if_inactive: bool,
        now_ms: i64,
    ) {
        let _ = self.step_all_with_changed(watched_volumes, surge_cfg, enable_if_inactive, now_ms);
    }

    /// Advances all watched volume trackers, evicts expired unwatched volume trackers from memory,
    /// and returns canonical volume identifiers whose USN state changed during this tick (so
    /// callers can invalidate short-TTL RAM snapshot caches immediately).
    pub fn step_all_with_changed(
        &self,
        watched_volumes: &[String],
        surge_cfg: &SurgeDetectionConfig,
        enable_if_inactive: bool,
        now_ms: i64,
    ) -> Vec<String> {
        self.sync_watched_volumes(watched_volumes);
        let watched_set: HashSet<String> = self
            .watched_volumes
            .read()
            .map(|w| w.clone())
            .unwrap_or_default();
        let mut pairs: Vec<(String, Arc<Mutex<UsnVolumeTracker>>)> = match self.volumes.read() {
            Ok(map) => map
                .iter()
                .filter(|(k, _)| watched_set.contains(*k))
                .map(|(k, v)| (k.clone(), Arc::clone(v)))
                .collect(),
            Err(_) => return Vec::new(),
        };
        pairs.sort_by(|a, b| a.0.cmp(&b.0));

        let mut changed_volumes = Vec::new();
        for (vol_key, tracker_arc) in pairs {
            let (emitted, changed) = {
                let Ok(mut tracker) = tracker_arc.lock() else {
                    continue;
                };
                let before_usn = tracker.next_usn;
                let before_ops = tracker.op_log.len();
                let before_gen = tracker.active_generation;
                let before_last_evt = tracker.last_event_at_ms;
                let Ok(mut eval) = self.evaluator.lock() else {
                    continue;
                };
                let emitted = tracker.step_tick(
                    self.driver.as_ref(),
                    surge_cfg,
                    enable_if_inactive,
                    now_ms,
                    &mut eval,
                );
                let changed = tracker.next_usn != before_usn
                    || tracker.op_log.len() != before_ops
                    || tracker.active_generation != before_gen
                    || tracker.last_event_at_ms != before_last_evt;
                (emitted, changed)
            };
            if changed {
                changed_volumes.push(vol_key);
            }
            if !emitted.is_empty() {
                if let Ok(mut alerts) = self.alerts.lock() {
                    for alert in emitted {
                        while alerts.len() >= MAX_SURGE_ALERTS_RING {
                            alerts.pop_front();
                        }
                        alerts.push_back(alert);
                    }
                }
            }
        }

        self.evict_expired_unwatched_trackers(&watched_set, now_ms);
        changed_volumes
    }

    /// Evicts unwatched volume trackers once their cold-baseline reuse TTL expires (or when they
    /// hold no committed baseline) so `self.volumes` never grows unboundedly across ad-hoc scans
    /// or watch-list edits.
    fn evict_expired_unwatched_trackers(&self, watched_set: &HashSet<String>, now_ms: i64) {
        let candidates: Vec<(String, Arc<Mutex<UsnVolumeTracker>>)> = match self.volumes.read() {
            Ok(map) => map
                .iter()
                .filter(|(k, _)| !watched_set.contains(*k))
                .map(|(k, v)| (k.clone(), Arc::clone(v)))
                .collect(),
            Err(_) => return,
        };
        if candidates.is_empty() {
            return;
        }
        let mut to_remove: Vec<(String, Arc<Mutex<UsnVolumeTracker>>)> = Vec::new();
        for (vol_key, tracker_arc) in candidates {
            let Ok(mut tracker) = tracker_arc.lock() else {
                continue;
            };
            let age_ms = now_ms.saturating_sub(tracker.last_compacted_at_ms);
            if tracker.active_generation == 0
                || tracker.last_compacted_at_ms <= 0
                || age_ms > UNWATCHED_COLD_SNAPSHOT_TTL_MS
            {
                drop(tracker);
                to_remove.push((vol_key, tracker_arc));
            } else if tracker.topology.is_some() {
                // Volume was recently removed from `watched_volumes`; drop its heavy in-memory
                // topology immediately while retaining cold `.dpt1` reuse until TTL expiry.
                tracker.release_in_memory_topology();
            }
        }
        if !to_remove.is_empty() {
            if let Ok(mut map) = self.volumes.write() {
                for (key, candidate_arc) in to_remove {
                    // Re-verify live watch state and tracker freshness under the map write lock so
                    // we never evict a volume that was concurrently re-watched or freshly rescanned.
                    if self.is_volume_watched(&key) {
                        continue;
                    }
                    let same_tracker = map
                        .get(&key)
                        .is_some_and(|cur| Arc::ptr_eq(cur, &candidate_arc));
                    if !same_tracker {
                        continue;
                    }
                    let still_expired = match candidate_arc.try_lock() {
                        Ok(tracker) => {
                            let age_ms = now_ms.saturating_sub(tracker.last_compacted_at_ms);
                            tracker.active_generation == 0
                                || tracker.last_compacted_at_ms <= 0
                                || age_ms > UNWATCHED_COLD_SNAPSHOT_TTL_MS
                        }
                        Err(_) => false, // Concurrently in use; retry on next monitor tick.
                    };
                    if still_expired {
                        map.remove(&key);
                    }
                }
            }
        }
    }

    pub fn get_live_tree_snapshot(
        &self,
        volume: &str,
        now_ms: i64,
    ) -> Option<Result<(ScanVolumeMeta, Vec<u8>), IpcError>> {
        let canonical = normalize_volume(volume).ok()?;
        let is_watched = self.is_volume_watched(&canonical);
        let tracker_arc = {
            let map = self.volumes.read().ok()?;
            Arc::clone(map.get(&canonical)?)
        };
        // P2-01: Hold per-volume lock ONLY long enough to clone the materialization plan; perform
        // disk reads, decoding, patching, and BinaryTreeV1 re-encoding completely lock-free!
        let plan = {
            let tracker = tracker_arc.lock().ok()?;
            if !is_watched {
                // Non-watched volumes do not receive incremental USN events; reuse their cold
                // baseline only within the short freshness window so parallel CLI queries stay
                // instant without serving stale data hours later.
                let age_ms = now_ms.saturating_sub(tracker.last_compacted_at_ms);
                if tracker.active_generation == 0
                    || tracker.last_compacted_at_ms <= 0
                    || age_ms > UNWATCHED_COLD_SNAPSHOT_TTL_MS
                {
                    return None;
                }
            }
            match tracker.prepare_live_tree_snapshot(now_ms) {
                Ok(p) => p,
                Err(err) => return Some(Err(err)),
            }
        };
        Some(UsnVolumeTracker::materialize_live_tree_plan(
            plan,
            self.driver.as_ref(),
        ))
    }

    pub fn compact_all(&self, now_ms: i64) {
        let trackers: Vec<(String, Arc<Mutex<UsnVolumeTracker>>)> = match self.volumes.read() {
            Ok(map) => map
                .iter()
                .map(|(k, v)| (k.clone(), Arc::clone(v)))
                .collect(),
            Err(_) => return,
        };
        for (vol, tracker_arc) in trackers {
            if let Ok(mut tracker) = tracker_arc.lock() {
                if let Err(err) = tracker.compact_baseline(self.driver.as_ref(), now_ms) {
                    eprintln!(
                        "[DiskPulseSvc] cold-cache compaction failed on shutdown for {vol}: {}",
                        err.message
                    );
                }
            }
        }
    }

    pub fn query_volume_telemetries(
        &self,
        watched_volumes: &[String],
        filter: Option<&str>,
        now_ms: i64,
    ) -> Vec<UsnVolumeTelemetry> {
        let mut out = Vec::new();
        for vol in watched_volumes {
            if let Some(f) = filter {
                if !vol.eq_ignore_ascii_case(f) {
                    continue;
                }
            }
            let tracker_opt = self
                .volumes
                .read()
                .ok()
                .and_then(|map| map.get(vol).cloned());
            if let Some(tracker_arc) = tracker_opt {
                if let Ok(mut tracker) = tracker_arc.lock() {
                    out.push(tracker.to_telemetry(self.driver.as_ref(), now_ms));
                }
            } else {
                out.push(UsnVolumeTelemetry {
                    volume: vol.clone(),
                    journal_status: UsnJournalState::JournalInactive,
                    ..UsnVolumeTelemetry::default()
                });
            }
        }
        out
    }

    pub fn alerts_snapshot(&self, filter: Option<&str>) -> Vec<UsnSurgeAlert> {
        let Ok(alerts) = self.alerts.lock() else {
            return Vec::new();
        };
        alerts
            .iter()
            .filter(|a| filter.is_none_or(|f| a.volume.eq_ignore_ascii_case(f)))
            .cloned()
            .collect()
    }

    pub fn acknowledge_alerts(&self, alert_ids: &[String]) -> usize {
        let Ok(mut alerts) = self.alerts.lock() else {
            return 0;
        };
        let mut count = 0usize;
        for alert in alerts.iter_mut() {
            if !alert.acknowledged && alert_ids.iter().any(|id| id == &alert.alert_id) {
                alert.acknowledged = true;
                count += 1;
            }
        }
        count
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use core_mft::{
        build_tree_from_mft, DataStream, FileNameAttr, FileNameNamespace, FileReference, MftRecord,
        ReconciledVolumeScan, VolumeScanResult, FILE_ATTR_RECALL_ON_DATA_ACCESS,
        IO_REPARSE_TAG_MOUNT_POINT,
    };
    use core_protocol::SurgeWindowKind;

    use super::*;
    use crate::memory::FRN48_MASK;
    use crate::usn_journal::{UsnReadBatch, VolumeDriveSupport};

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "{prefix}_{}_{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    type BaselineScanHook = Box<dyn FnMut(&mut MockState) + Send>;

    #[derive(Default)]
    struct MockState {
        is_fixed_ntfs: bool,
        journal_active: bool,
        journal_id: u64,
        lowest_valid_usn: i64,
        next_usn: i64,
        total_capacity: u64,
        free_bytes: u64,
        files: BTreeMap<u64, (UsnFilePhysicalInfo, String)>,
        batches: VecDeque<Result<UsnReadBatch, UsnQueryError>>,
        baseline_records: Vec<MftRecord>,
        /// Optional hook invoked during baseline scan to simulate concurrent writes mid-scan!
        on_baseline_scan: Option<BaselineScanHook>,
    }

    struct MockUsnDriver {
        state: Mutex<MockState>,
    }

    impl MockUsnDriver {
        fn new(state: MockState) -> Self {
            Self {
                state: Mutex::new(state),
            }
        }
    }

    impl UsnVolumeDriver for MockUsnDriver {
        fn probe_volume_support(&self, _volume: &str) -> Result<VolumeDriveSupport, UsnQueryError> {
            let s = self.state.lock().unwrap();
            Ok(VolumeDriveSupport {
                is_fixed_ntfs: s.is_fixed_ntfs,
                reason: (!s.is_fixed_ntfs).then(|| "exFAT".to_string()),
                space: Some(VolumeSpaceInfo {
                    total_capacity: s.total_capacity,
                    free_bytes: s.free_bytes,
                    available_to_caller: s.free_bytes,
                }),
            })
        }

        fn query_journal(&self, _volume: &str) -> Result<UsnJournalMeta, UsnQueryError> {
            let s = self.state.lock().unwrap();
            if !s.journal_active {
                return Err(UsnQueryError::JournalNotActive);
            }
            Ok(UsnJournalMeta {
                journal_id: s.journal_id,
                first_usn: s.lowest_valid_usn,
                next_usn: s.next_usn,
                lowest_valid_usn: s.lowest_valid_usn,
            })
        }

        fn create_journal(
            &self,
            _volume: &str,
            _max_size_bytes: u64,
            _allocation_delta_bytes: u64,
        ) -> Result<(), UsnQueryError> {
            let mut s = self.state.lock().unwrap();
            s.journal_active = true;
            if s.journal_id == 0 {
                s.journal_id = 9001;
            }
            Ok(())
        }

        fn read_journal_batch(
            &self,
            _volume: &str,
            journal_id: u64,
            start_usn: i64,
            _reason_mask: u32,
        ) -> Result<UsnReadBatch, UsnQueryError> {
            let mut s = self.state.lock().unwrap();
            if !s.journal_active {
                return Err(UsnQueryError::JournalNotActive);
            }
            if journal_id != s.journal_id || start_usn < s.lowest_valid_usn {
                return Err(UsnQueryError::JournalEntryDeleted);
            }
            if let Some(item) = s.batches.pop_front() {
                return item;
            }
            Ok(UsnReadBatch {
                next_usn: s.next_usn,
                records: Vec::new(),
            })
        }

        fn query_file_by_id(
            &self,
            _volume: &str,
            _raw_frn64: u64,
            frn48: u64,
            resolve_path: bool,
        ) -> Result<Option<UsnFilePhysicalInfo>, UsnQueryError> {
            let s = self.state.lock().unwrap();
            Ok(s.files.get(&(frn48 & FRN48_MASK)).map(|(info, path)| {
                let mut cloned = info.clone();
                if resolve_path {
                    cloned.normalized_path = Some(path.clone());
                }
                cloned
            }))
        }

        fn resolve_path_by_id(&self, _volume: &str, _raw_frn64: u64, frn48: u64) -> Option<String> {
            let s = self.state.lock().unwrap();
            s.files
                .get(&(frn48 & FRN48_MASK))
                .map(|(_, path)| path.clone())
        }

        fn scan_baseline_mft(&self, volume: &str) -> Result<ReconciledVolumeScan, IpcError> {
            let mut s = self.state.lock().unwrap();
            if let Some(mut hook) = s.on_baseline_scan.take() {
                hook(&mut s);
            }
            let tree = build_tree_from_mft(volume, &s.baseline_records)
                .map_err(|e| IpcError::new(IpcErrorCode::ScanFailed, e.to_string()))?;
            let scan = VolumeScanResult {
                volume: volume.to_string(),
                volume_label: None,
                filesystem: Some("NTFS".to_string()),
                scan_mode: ScanMode::MftRaw,
                tree,
                mft_stats: None,
                fallback_reason: None,
                scan_duration_ms: 1,
            };
            let space = VolumeSpaceInfo {
                total_capacity: s.total_capacity,
                free_bytes: s.free_bytes,
                available_to_caller: s.free_bytes,
            };
            let summary = core_mft::reconcile_scan_result_with_space(
                &scan,
                space,
                None,
                1_700_000_000_000,
                &ReconcileOptions::default(),
            );
            Ok(ReconciledVolumeScan { scan, summary })
        }

        fn query_volume_space(&self, _volume: &str) -> Result<VolumeSpaceInfo, UsnQueryError> {
            let s = self.state.lock().unwrap();
            Ok(VolumeSpaceInfo {
                total_capacity: s.total_capacity,
                free_bytes: s.free_bytes,
                available_to_caller: s.free_bytes,
            })
        }

        fn resolve_path_frn(&self, path: &str) -> Option<(u64, u64)> {
            let s = self.state.lock().unwrap();
            let norm_target = path.trim_end_matches('\\').to_ascii_lowercase();
            s.files.iter().find_map(|(&frn48, (_, p))| {
                (p.trim_end_matches('\\').to_ascii_lowercase() == norm_target)
                    .then_some((frn48, frn48))
            })
        }
    }

    fn dir_rec(frn: u64, parent: u64, name: &str) -> MftRecord {
        MftRecord {
            frn,
            sequence_number: 1,
            is_directory: true,
            is_meta: false,
            file_attributes: FILE_ATTR_DIRECTORY,
            created_time: 0,
            modified_time: 0,
            hard_link_count: 1,
            reparse_tag: None,
            names: vec![FileNameAttr {
                parent_ref: FileReference::from_parts(parent, 1),
                created_time: 0,
                modified_time: 0,
                mft_modified_time: 0,
                accessed_time: 0,
                allocated_size: 0,
                real_size: 0,
                flags: FILE_ATTR_DIRECTORY,
                reparse_value: 0,
                namespace: FileNameNamespace::Win32,
                name: name.to_string(),
            }],
            streams: Vec::new(),
            allocated_size: 0,
            logical_size: 0,
            is_compressed_or_sparse: false,
            merged_extension_count: 0,
        }
    }

    fn file_rec(frn: u64, parent: u64, name: &str, alloc: u64) -> MftRecord {
        MftRecord {
            frn,
            sequence_number: 1,
            is_directory: false,
            is_meta: false,
            file_attributes: 0x20,
            created_time: 0,
            modified_time: 0,
            hard_link_count: 1,
            reparse_tag: None,
            names: vec![FileNameAttr {
                parent_ref: FileReference::from_parts(parent, 1),
                created_time: 0,
                modified_time: 0,
                mft_modified_time: 0,
                accessed_time: 0,
                allocated_size: alloc,
                real_size: alloc,
                flags: 0x20,
                reparse_value: 0,
                namespace: FileNameNamespace::Win32,
                name: name.to_string(),
            }],
            streams: vec![DataStream {
                name: String::new(),
                is_resident: false,
                is_compressed: false,
                is_sparse: false,
                compression_unit: 0,
                allocated_size: alloc,
                logical_size: alloc,
            }],
            allocated_size: alloc,
            logical_size: alloc,
            is_compressed_or_sparse: false,
            merged_extension_count: 0,
        }
    }

    fn physical_file(alloc: u64) -> UsnFilePhysicalInfo {
        UsnFilePhysicalInfo {
            is_dir: false,
            file_attributes: 0x20,
            reparse_tag: None,
            is_name_surrogate_reparse: false,
            is_cloud_placeholder: false,
            is_compressed_or_sparse: false,
            allocated_bytes: alloc,
            logical_bytes: alloc,
            hard_link_count: 1,
            normalized_path: None,
        }
    }

    #[test]
    fn capture_before_scan_catches_mid_scan_writes_and_triggers_surge_and_live_tree_patch() {
        let dir = TempDir::new("diskpulse_usn_capture");
        let t0 = 1_700_000_000_000i64;
        let gib = 1024 * 1024 * 1024u64;

        let mut files = BTreeMap::new();
        files.insert(
            100,
            (
                UsnFilePhysicalInfo {
                    is_dir: true,
                    file_attributes: FILE_ATTR_DIRECTORY,
                    reparse_tag: None,
                    is_name_surrogate_reparse: false,
                    is_cloud_placeholder: false,
                    is_compressed_or_sparse: false,
                    allocated_bytes: 0,
                    logical_bytes: 0,
                    hard_link_count: 1,
                    normalized_path: None,
                },
                r"C:\Downloads".to_string(),
            ),
        );
        files.insert(
            200,
            (physical_file(4096), r"C:\Downloads\old.bin".to_string()),
        );

        let state = MockState {
            is_fixed_ntfs: true,
            journal_active: true,
            journal_id: 777,
            lowest_valid_usn: 0,
            next_usn: 1000, // anchor_usn captured BEFORE baseline scan!
            total_capacity: 100 * gib,
            free_bytes: 60 * gib,
            files,
            batches: VecDeque::new(),
            baseline_records: vec![
                dir_rec(FRN_ROOT_DIR, FRN_ROOT_DIR, "."),
                dir_rec(100, FRN_ROOT_DIR, "Downloads"),
                file_rec(200, 100, "old.bin", 4096),
            ],
            on_baseline_scan: Some(Box::new(move |st| {
                // Simulate a 2.5 GiB write happening DURING the baseline MFT scan!
                st.files.insert(
                    201,
                    (
                        physical_file(2 * gib + gib / 2),
                        r"C:\Downloads\mid_scan.iso".to_string(),
                    ),
                );
                st.free_bytes -= 2 * gib + gib / 2;
                st.next_usn = 1500;
                st.batches.push_back(Ok(UsnReadBatch {
                    next_usn: 1500,
                    records: vec![ParsedUsnRecord {
                        raw_frn64: 201,
                        frn48: 201,
                        raw_parent_frn64: 100,
                        parent_frn48: 100,
                        usn: 1200,
                        timestamp_ms: t0 + 1000,
                        reason: REASON_FILE_CREATE | REASON_DATA_EXTEND | REASON_CLOSE,
                        file_attributes: 0x20,
                        file_name: "mid_scan.iso".to_string(),
                    }],
                }));
            })),
        };

        let driver = Arc::new(MockUsnDriver::new(state));
        let coord = UsnCoordinator::new(dir.0.clone(), &["C:".to_string()], driver);
        let cfg = SurgeDetectionConfig::default();

        coord.step_all(&["C:".to_string()], &cfg, false, t0 + 2000);

        let tele = coord.query_volume_telemetries(&["C:".to_string()], None, t0 + 2000);
        assert_eq!(tele.len(), 1);
        assert_eq!(tele[0].journal_status, UsnJournalState::Tracking);
        assert_eq!(tele[0].journal_id, Some(777));
        assert_eq!(tele[0].next_usn, Some(1500));
        assert_eq!(tele[0].window_10m_net_bytes, (2 * gib + gib / 2) as i64);
        assert_eq!(tele[0].top_10m_dirs[0].path, r"C:\Downloads");

        let alerts = coord.alerts_snapshot(None);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].window_kind, SurgeWindowKind::TenMinutes);
        assert_eq!(alerts[0].top_contributors[0].path, r"C:\Downloads");

        // Live tree snapshot must include `mid_scan.iso` patched atop `<VOL>_tree.dpt1`!
        let (live_meta, live_bytes) = coord
            .get_live_tree_snapshot("C:", t0 + 2000)
            .unwrap()
            .unwrap();
        let decoded = decode_tree_binary(&live_bytes).unwrap();
        assert_eq!(decoded.stats().total_files, 2);
        assert_eq!(decoded.stats().file_allocated, 4096 + 2 * gib + gib / 2);
        assert_eq!(
            live_meta.summary.file_allocated + live_meta.summary.ghost_bytes,
            live_meta.summary.total_used
        );
        assert!(decoded.find_by_path(r"C:\Downloads\mid_scan.iso").is_some());
    }

    #[test]
    fn open_extend_sampler_catches_unclosed_writes_and_exempts_meta_cloud_and_quarantine() {
        let dir = TempDir::new("diskpulse_usn_open_extend");
        let t0 = 1_700_000_000_000i64;
        let gib = 1024 * 1024 * 1024u64;

        let mut files = BTreeMap::new();
        files.insert(
            100,
            (
                UsnFilePhysicalInfo {
                    is_dir: true,
                    file_attributes: FILE_ATTR_DIRECTORY,
                    reparse_tag: None,
                    is_name_surrogate_reparse: false,
                    is_cloud_placeholder: false,
                    is_compressed_or_sparse: false,
                    allocated_bytes: 0,
                    logical_bytes: 0,
                    hard_link_count: 1,
                    normalized_path: None,
                },
                r"C:\VMs".to_string(),
            ),
        );
        files.insert(
            101,
            (
                UsnFilePhysicalInfo {
                    is_dir: true,
                    file_attributes: FILE_ATTR_DIRECTORY,
                    reparse_tag: None,
                    is_name_surrogate_reparse: false,
                    is_cloud_placeholder: false,
                    is_compressed_or_sparse: false,
                    allocated_bytes: 0,
                    logical_bytes: 0,
                    hard_link_count: 1,
                    normalized_path: None,
                },
                r"C:\.DiskPulseQuarantine".to_string(),
            ),
        );

        let state = MockState {
            is_fixed_ntfs: true,
            journal_active: true,
            journal_id: 888,
            lowest_valid_usn: 0,
            next_usn: 100,
            total_capacity: 100 * gib,
            free_bytes: 50 * gib,
            files,
            batches: VecDeque::new(),
            baseline_records: vec![
                dir_rec(FRN_ROOT_DIR, FRN_ROOT_DIR, "."),
                dir_rec(100, FRN_ROOT_DIR, "VMs"),
                dir_rec(101, FRN_ROOT_DIR, ".DiskPulseQuarantine"),
            ],
            on_baseline_scan: None,
        };
        let driver = Arc::new(MockUsnDriver::new(state));
        let coord = UsnCoordinator::new(dir.0.clone(), &["C:".to_string()], driver.clone());
        let cfg = SurgeDetectionConfig::default();

        // Tick 1: baseline init
        coord.step_all(&["C:".to_string()], &cfg, false, t0);

        // Enqueue unclosed DATA_EXTEND on 300 (VMs\disk.vhdx -> 2.5 GiB),
        // cloud placeholder 301, quarantine write 302 (3 GiB), and $UsnJrnl self-write (FRN 11 / parent FRN_EXTEND).
        {
            let mut st = driver.state.lock().unwrap();
            st.files.insert(
                300,
                (
                    physical_file(2 * gib + gib / 2),
                    r"C:\VMs\disk.vhdx".to_string(),
                ),
            );
            st.files.insert(
                301,
                (
                    UsnFilePhysicalInfo {
                        is_cloud_placeholder: true,
                        file_attributes: FILE_ATTR_RECALL_ON_DATA_ACCESS,
                        allocated_bytes: 0,
                        logical_bytes: 4 * gib,
                        ..physical_file(0)
                    },
                    r"C:\VMs\onedrive.bin".to_string(),
                ),
            );
            st.files.insert(
                302,
                (
                    physical_file(3 * gib),
                    r"C:\.DiskPulseQuarantine\item.bin".to_string(),
                ),
            );
            st.files.insert(
                303,
                (
                    physical_file(4 * gib),
                    r"C:\$Extend\$UsnJrnl:$J".to_string(),
                ),
            );
            st.next_usn = 500;
            st.batches.push_back(Ok(UsnReadBatch {
                next_usn: 500,
                records: vec![
                    // Unclosed extend on 300
                    ParsedUsnRecord {
                        raw_frn64: 300,
                        frn48: 300,
                        raw_parent_frn64: 100,
                        parent_frn48: 100,
                        usn: 200,
                        timestamp_ms: t0 + 1000,
                        reason: REASON_DATA_EXTEND, // NO CLOSE!
                        file_attributes: 0x20,
                        file_name: "disk.vhdx".to_string(),
                    },
                    // Cloud placeholder close -> 0 physical bytes
                    ParsedUsnRecord {
                        raw_frn64: 301,
                        frn48: 301,
                        raw_parent_frn64: 100,
                        parent_frn48: 100,
                        usn: 250,
                        timestamp_ms: t0 + 1000,
                        reason: REASON_FILE_CREATE | REASON_CLOSE,
                        file_attributes: FILE_ATTR_RECALL_ON_DATA_ACCESS,
                        file_name: "onedrive.bin".to_string(),
                    },
                    // Quarantine write -> updates tree, MUST NOT trigger surge window
                    ParsedUsnRecord {
                        raw_frn64: 302,
                        frn48: 302,
                        raw_parent_frn64: 101,
                        parent_frn48: 101,
                        usn: 300,
                        timestamp_ms: t0 + 1000,
                        reason: REASON_FILE_CREATE | REASON_DATA_EXTEND | REASON_CLOSE,
                        file_attributes: 0x20,
                        file_name: "item.bin".to_string(),
                    },
                    // $Extend\$UsnJrnl self-write -> immune from surge window
                    ParsedUsnRecord {
                        raw_frn64: 303,
                        frn48: 303,
                        raw_parent_frn64: FRN_EXTEND,
                        parent_frn48: FRN_EXTEND,
                        usn: 400,
                        timestamp_ms: t0 + 1000,
                        reason: REASON_DATA_EXTEND | REASON_CLOSE,
                        file_attributes: 0x20,
                        file_name: "$UsnJrnl".to_string(),
                    },
                ],
            }));
        }

        // Tick 2 at +15s: triggers 15s open-extend sampler!
        coord.step_all(&["C:".to_string()], &cfg, false, t0 + 16_000);
        let tele = coord.query_volume_telemetries(&["C:".to_string()], None, t0 + 16_000);
        // Only the 2.5 GiB VMs\disk.vhdx counts toward the surge window (not quarantine 3G, not $Extend 4G, not cloud 0B)
        assert_eq!(tele[0].window_10m_net_bytes, (2 * gib + gib / 2) as i64);
        let alerts = coord.alerts_snapshot(None);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].top_contributors[0].path, r"C:\VMs");
    }

    #[test]
    fn catchup_across_restart_and_journal_wrap_fallback_work() {
        let dir = TempDir::new("diskpulse_usn_catchup");
        let t0 = 1_700_000_000_000i64;
        let mib = 1024 * 1024u64;

        let mut files = BTreeMap::new();
        files.insert(
            100,
            (
                UsnFilePhysicalInfo {
                    is_dir: true,
                    file_attributes: FILE_ATTR_DIRECTORY,
                    reparse_tag: Some(IO_REPARSE_TAG_MOUNT_POINT),
                    is_name_surrogate_reparse: true,
                    is_cloud_placeholder: false,
                    is_compressed_or_sparse: false,
                    allocated_bytes: 0,
                    logical_bytes: 0,
                    hard_link_count: 1,
                    normalized_path: Some(r"C:\JunctionDir".to_string()),
                },
                r"C:\JunctionDir".to_string(),
            ),
        );
        files.insert(200, (physical_file(20 * mib), r"C:\a.bin".to_string()));

        let state = MockState {
            is_fixed_ntfs: true,
            journal_active: false, // starts inactive!
            journal_id: 500,
            lowest_valid_usn: 0,
            next_usn: 100,
            total_capacity: 10_000 * mib,
            free_bytes: 5_000 * mib,
            files,
            batches: VecDeque::new(),
            baseline_records: vec![
                dir_rec(FRN_ROOT_DIR, FRN_ROOT_DIR, "."),
                file_rec(200, FRN_ROOT_DIR, "a.bin", 20 * mib),
            ],
            on_baseline_scan: None,
        };
        let driver = Arc::new(MockUsnDriver::new(state));
        let cfg = SurgeDetectionConfig::default();

        // Phase 1: enable_if_inactive = false -> stays JournalInactive
        {
            let coord = UsnCoordinator::new(dir.0.clone(), &["C:".to_string()], driver.clone());
            coord.step_all(&["C:".to_string()], &cfg, false, t0);
            assert_eq!(
                coord.query_volume_telemetries(&["C:".to_string()], None, t0)[0].journal_status,
                UsnJournalState::JournalInactive
            );

            // Enable USN -> creates journal + baseline scan + Tracking + compact
            coord.step_all(&["C:".to_string()], &cfg, true, t0 + 1000);
            assert_eq!(
                coord.query_volume_telemetries(&["C:".to_string()], None, t0 + 1000)[0]
                    .journal_status,
                UsnJournalState::Tracking
            );
            coord.compact_all(t0 + 1000);
        }

        // Phase 2: Simulate service restart while USN advanced from 100 -> 300 (CatchingUp!)
        {
            let mut st = driver.state.lock().unwrap();
            st.files
                .insert(201, (physical_file(50 * mib), r"C:\b.bin".to_string()));
            st.next_usn = 300;
            st.batches.push_back(Ok(UsnReadBatch {
                next_usn: 300,
                records: vec![ParsedUsnRecord {
                    raw_frn64: 201,
                    frn48: 201,
                    raw_parent_frn64: FRN_ROOT_DIR,
                    parent_frn48: FRN_ROOT_DIR,
                    usn: 200,
                    timestamp_ms: t0 + 5_000,
                    reason: REASON_FILE_CREATE | REASON_DATA_EXTEND | REASON_CLOSE,
                    file_attributes: 0x20,
                    file_name: "b.bin".to_string(),
                }],
            }));
        }
        {
            let coord2 = UsnCoordinator::new(dir.0.clone(), &["C:".to_string()], driver.clone());
            coord2.step_all(&["C:".to_string()], &cfg, false, t0 + 10_000);
            let tele = coord2.query_volume_telemetries(&["C:".to_string()], None, t0 + 10_000);
            assert_eq!(tele[0].journal_status, UsnJournalState::Tracking);
            assert_eq!(tele[0].next_usn, Some(300));
            assert_eq!(
                tele[0].live_summary.as_ref().unwrap().file_allocated,
                70 * mib
            );
        }

        // Phase 3: Simulate Journal wrap (lowest_valid_usn > saved_next_usn) -> falls back to BaselineScanning
        {
            let mut st = driver.state.lock().unwrap();
            st.lowest_valid_usn = 1000;
            st.next_usn = 1200;
        }
        {
            let coord3 = UsnCoordinator::new(dir.0.clone(), &["C:".to_string()], driver.clone());
            coord3.step_all(&["C:".to_string()], &cfg, false, t0 + 20_000);
            let tele = coord3.query_volume_telemetries(&["C:".to_string()], None, t0 + 20_000);
            assert_eq!(tele[0].journal_status, UsnJournalState::Tracking);
            assert_eq!(tele[0].next_usn, Some(1200));
        }
    }

    #[test]
    fn child_file_closing_before_new_parent_dir_backfills_topology_and_live_tree() {
        let dir = TempDir::new("diskpulse_usn_parent_backfill");
        let t0 = 1_700_000_000_000i64;
        let mib = 1024 * 1024u64;

        let state = MockState {
            is_fixed_ntfs: true,
            journal_active: true,
            journal_id: 999,
            lowest_valid_usn: 0,
            next_usn: 100,
            total_capacity: 10_000 * mib,
            free_bytes: 8_000 * mib,
            files: BTreeMap::new(),
            batches: VecDeque::new(),
            baseline_records: vec![dir_rec(FRN_ROOT_DIR, FRN_ROOT_DIR, ".")],
            on_baseline_scan: None,
        };
        let driver = Arc::new(MockUsnDriver::new(state));
        let coord = UsnCoordinator::new(dir.0.clone(), &["C:".to_string()], driver.clone());
        let cfg = SurgeDetectionConfig::default();

        // Initialize baseline (only root exists).
        coord.step_all(&["C:".to_string()], &cfg, false, t0);

        // Batch 1: child file 500 under newly created unclosed dir 400 (under unclosed dir 300) closes FIRST!
        {
            let mut st = driver.state.lock().unwrap();
            let dir_info = UsnFilePhysicalInfo {
                is_dir: true,
                file_attributes: FILE_ATTR_DIRECTORY,
                reparse_tag: None,
                is_name_surrogate_reparse: false,
                is_cloud_placeholder: false,
                is_compressed_or_sparse: false,
                allocated_bytes: 0,
                logical_bytes: 0,
                hard_link_count: 1,
                normalized_path: None,
            };
            st.files
                .insert(300, (dir_info.clone(), r"C:\Projects".to_string()));
            st.files
                .insert(400, (dir_info, r"C:\Projects\Nested".to_string()));
            st.files.insert(
                500,
                (
                    physical_file(25 * mib),
                    r"C:\Projects\Nested\pack.bin".to_string(),
                ),
            );
            st.next_usn = 200;
            st.batches.push_back(Ok(UsnReadBatch {
                next_usn: 200,
                records: vec![
                    // Parent dirs created WITHOUT CLOSE
                    ParsedUsnRecord {
                        raw_frn64: 300,
                        frn48: 300,
                        raw_parent_frn64: FRN_ROOT_DIR,
                        parent_frn48: FRN_ROOT_DIR,
                        usn: 110,
                        timestamp_ms: t0 + 100,
                        reason: REASON_FILE_CREATE,
                        file_attributes: FILE_ATTR_DIRECTORY,
                        file_name: "Projects".to_string(),
                    },
                    // Deliberately omit 400 from records in this batch so `ensure_parent_dir_present`
                    // exercises upward path/FRN backfill, followed by child file 500 closing!
                    ParsedUsnRecord {
                        raw_frn64: 500,
                        frn48: 500,
                        raw_parent_frn64: 400,
                        parent_frn48: 400,
                        usn: 150,
                        timestamp_ms: t0 + 200,
                        reason: REASON_FILE_CREATE | REASON_DATA_EXTEND | REASON_CLOSE,
                        file_attributes: 0x20,
                        file_name: "pack.bin".to_string(),
                    },
                ],
            }));
        }

        coord.step_all(&["C:".to_string()], &cfg, false, t0 + 1_000);
        let tele = coord.query_volume_telemetries(&["C:".to_string()], None, t0 + 1_000);
        let summary = tele[0].live_summary.as_ref().unwrap();
        assert_eq!(summary.file_allocated, 25 * mib);
        assert_eq!(summary.total_files, 1);
        assert_eq!(summary.total_dirs, 2);

        let (_, live_bytes) = coord
            .get_live_tree_snapshot("C:", t0 + 1_000)
            .unwrap()
            .unwrap();
        let decoded = decode_tree_binary(&live_bytes).unwrap();
        assert_eq!(decoded.stats().file_allocated, 25 * mib);
        assert!(decoded
            .find_by_path(r"C:\Projects\Nested\pack.bin")
            .is_some());
    }

    #[test]
    fn p1_01_regular_scan_with_pre_scan_anchor_replays_concurrent_usn_events() {
        let dir = TempDir::new("p1_01_anchor_replay");
        let t0 = 1_750_000_000_000_i64;
        let mib = 1024 * 1024_u64;

        let state = MockState {
            is_fixed_ntfs: true,
            journal_active: true,
            journal_id: 99,
            lowest_valid_usn: 0,
            next_usn: 100,
            total_capacity: 500 * 1024 * mib,
            free_bytes: 400 * 1024 * mib,
            files: BTreeMap::new(),
            batches: VecDeque::new(),
            baseline_records: vec![dir_rec(FRN_ROOT_DIR, FRN_ROOT_DIR, ".")],
            on_baseline_scan: None,
        };
        let driver = Arc::new(MockUsnDriver::new(state));
        let coord = UsnCoordinator::new(dir.0.clone(), &["C:".to_string()], driver.clone());
        let cfg = SurgeDetectionConfig::default();

        // 1. Capture pre-scan anchor at USN 100 before running a regular scan.
        let anchor = coord.capture_journal_anchor("C:").expect("anchor");
        assert_eq!(anchor.next_usn, 100);

        // 2. While the scan runs, background monitoring advances cursor to USN 200 and a new file
        //    is written at USN 150 (NOT present in the pre-scan tree).
        let stale_tree =
            build_tree_from_mft("C:", &[dir_rec(FRN_ROOT_DIR, FRN_ROOT_DIR, ".")]).unwrap();
        let meta = ScanVolumeMeta {
            summary: VolumeSummary {
                volume: "C:".to_string(),
                label: None,
                filesystem: Some("NTFS".to_string()),
                scan_mode: ScanMode::MftRaw,
                total_capacity: 500 * 1024 * mib,
                free_bytes: 400 * 1024 * mib,
                total_used: 100 * 1024 * mib,
                file_allocated: 0,
                ghost_bytes: 100 * 1024 * mib,
                meta_file_bytes: 0,
                total_files: 0,
                total_dirs: 0,
                scanned_at: t0,
                scan_duration_ms: 10,
                ghost_breakdown: GhostBreakdown::from_ghost_and_vss(100 * 1024 * mib, None),
                system_highlights: Vec::new(),
            },
            fallback_reason: None,
            mft_record_count: Some(1),
            binary_node_count: 1,
            binary_byte_len: 0,
        };

        {
            let mut st = driver.state.lock().unwrap();
            st.next_usn = 200;
            st.files.insert(
                888,
                (physical_file(12 * mib), r"C:\during_scan.bin".to_string()),
            );
            st.batches.push_back(Ok(UsnReadBatch {
                next_usn: 200,
                records: vec![ParsedUsnRecord {
                    raw_frn64: 888,
                    frn48: 888,
                    raw_parent_frn64: FRN_ROOT_DIR,
                    parent_frn48: FRN_ROOT_DIR,
                    usn: 150,
                    timestamp_ms: t0 + 500,
                    reason: REASON_FILE_CREATE | REASON_DATA_EXTEND | REASON_CLOSE,
                    file_attributes: 0x20,
                    file_name: "during_scan.bin".to_string(),
                }],
            }));
        }

        // 3. Install regular scan baseline WITH pre-scan anchor -> must reset next_usn to 100 and
        //    enter CatchingUp, then replay USN 150 on next tick!
        coord
            .record_scanned_tree_with_anchor("C:", &stale_tree, meta, Some(anchor), t0 + 600)
            .unwrap();
        let tele_before = coord.query_volume_telemetries(&["C:".to_string()], None, t0 + 600);
        assert_eq!(tele_before[0].journal_status, UsnJournalState::CatchingUp);
        assert_eq!(tele_before[0].next_usn, Some(100));

        coord.step_all(&["C:".to_string()], &cfg, false, t0 + 1_000);
        let tele_after = coord.query_volume_telemetries(&["C:".to_string()], None, t0 + 1_000);
        assert_eq!(tele_after[0].journal_status, UsnJournalState::Tracking);
        assert_eq!(tele_after[0].next_usn, Some(200));
        assert_eq!(
            tele_after[0].live_summary.as_ref().unwrap().file_allocated,
            12 * mib,
            "mid-scan USN write must be replayed from pre-scan anchor without loss"
        );
    }

    #[test]
    fn p1_03_transient_file_query_failure_retries_and_marks_unreconciled_when_exhausted() {
        struct FlakyQueryDriver {
            inner: MockUsnDriver,
            fail_frn: u64,
            remaining_failures: Mutex<u32>,
        }
        impl UsnVolumeDriver for FlakyQueryDriver {
            fn probe_volume_support(
                &self,
                volume: &str,
            ) -> Result<VolumeDriveSupport, UsnQueryError> {
                self.inner.probe_volume_support(volume)
            }
            fn query_journal(&self, volume: &str) -> Result<UsnJournalMeta, UsnQueryError> {
                self.inner.query_journal(volume)
            }
            fn create_journal(
                &self,
                volume: &str,
                max_size: u64,
                delta: u64,
            ) -> Result<(), UsnQueryError> {
                self.inner.create_journal(volume, max_size, delta)
            }
            fn read_journal_batch(
                &self,
                volume: &str,
                journal_id: u64,
                start_usn: i64,
                reason_mask: u32,
            ) -> Result<UsnReadBatch, UsnQueryError> {
                self.inner
                    .read_journal_batch(volume, journal_id, start_usn, reason_mask)
            }
            fn query_file_by_id(
                &self,
                volume: &str,
                raw_frn64: u64,
                frn48: u64,
                resolve_path: bool,
            ) -> Result<Option<UsnFilePhysicalInfo>, UsnQueryError> {
                if frn48 == self.fail_frn {
                    let mut rem = self.remaining_failures.lock().unwrap();
                    if *rem > 0 {
                        *rem -= 1;
                        return Err(UsnQueryError::Io("transient sharing violation".to_string()));
                    }
                }
                self.inner
                    .query_file_by_id(volume, raw_frn64, frn48, resolve_path)
            }
            fn resolve_path_by_id(
                &self,
                volume: &str,
                raw_frn64: u64,
                frn48: u64,
            ) -> Option<String> {
                self.inner.resolve_path_by_id(volume, raw_frn64, frn48)
            }
            fn query_volume_space(&self, volume: &str) -> Result<VolumeSpaceInfo, UsnQueryError> {
                self.inner.query_volume_space(volume)
            }
            fn scan_baseline_mft(&self, volume: &str) -> Result<ReconciledVolumeScan, IpcError> {
                self.inner.scan_baseline_mft(volume)
            }
        }

        let dir = TempDir::new("p1_03_retry");
        let t0 = 1_750_000_000_000_i64;
        let mib = 1024 * 1024_u64;
        let state = MockState {
            is_fixed_ntfs: true,
            journal_active: true,
            journal_id: 77,
            lowest_valid_usn: 0,
            next_usn: 100,
            total_capacity: 500 * 1024 * mib,
            free_bytes: 400 * 1024 * mib,
            files: BTreeMap::new(),
            batches: VecDeque::new(),
            baseline_records: vec![dir_rec(FRN_ROOT_DIR, FRN_ROOT_DIR, ".")],
            on_baseline_scan: None,
        };
        let driver = Arc::new(FlakyQueryDriver {
            inner: MockUsnDriver::new(state),
            fail_frn: 600,
            remaining_failures: Mutex::new(1),
        });
        let coord = UsnCoordinator::new(dir.0.clone(), &["C:".to_string()], driver.clone());
        let cfg = SurgeDetectionConfig::default();
        coord.step_all(&["C:".to_string()], &cfg, false, t0);

        {
            let mut st = driver.inner.state.lock().unwrap();
            st.files
                .insert(600, (physical_file(8 * mib), r"C:\flaky.bin".to_string()));
            st.next_usn = 200;
            st.batches.push_back(Ok(UsnReadBatch {
                next_usn: 200,
                records: vec![ParsedUsnRecord {
                    raw_frn64: 600,
                    frn48: 600,
                    raw_parent_frn64: FRN_ROOT_DIR,
                    parent_frn48: FRN_ROOT_DIR,
                    usn: 150,
                    timestamp_ms: t0 + 100,
                    reason: REASON_FILE_CREATE | REASON_DATA_EXTEND | REASON_CLOSE,
                    file_attributes: 0x20,
                    file_name: "flaky.bin".to_string(),
                }],
            }));
        }

        // First tick hits transient error on handle_close_update, then retry_pending_frns recovers it!
        coord.step_all(&["C:".to_string()], &cfg, false, t0 + 1_000);
        let tele = coord.query_volume_telemetries(&["C:".to_string()], None, t0 + 1_000);
        assert_eq!(tele[0].journal_status, UsnJournalState::Tracking);
        assert_eq!(
            tele[0].live_summary.as_ref().unwrap().file_allocated,
            8 * mib,
            "transient query_file_by_id error must be retried and accounted accurately"
        );
    }

    #[test]
    fn unwatched_volume_cold_snapshot_survives_step_all_and_expires_after_ttl() {
        let dir = TempDir::new("unwatched_vol_cold_cache");
        let t0 = 1_760_000_000_000_i64;
        let mib = 1024 * 1024_u64;

        let state = MockState {
            is_fixed_ntfs: true,
            journal_active: true,
            journal_id: 42,
            lowest_valid_usn: 0,
            next_usn: 100,
            total_capacity: 500 * 1024 * mib,
            free_bytes: 300 * 1024 * mib,
            files: BTreeMap::new(),
            batches: VecDeque::new(),
            baseline_records: vec![dir_rec(FRN_ROOT_DIR, FRN_ROOT_DIR, ".")],
            on_baseline_scan: None,
        };
        let driver = Arc::new(MockUsnDriver::new(state));
        let coord = UsnCoordinator::new(dir.0.clone(), &["C:".to_string()], driver);
        let cfg = SurgeDetectionConfig::default();

        // Seed a recently scanned non-watched volume D: (simulating CLI querying D: while only C: is watched).
        let d_tree = build_tree_from_mft(
            "D:",
            &[
                dir_rec(FRN_ROOT_DIR, FRN_ROOT_DIR, "."),
                file_rec(300, FRN_ROOT_DIR, "model.gguf", 64 * mib),
            ],
        )
        .unwrap();
        let d_meta = ScanVolumeMeta {
            summary: VolumeSummary {
                volume: "D:".to_string(),
                label: Some("Data".to_string()),
                filesystem: Some("NTFS".to_string()),
                scan_mode: ScanMode::MftRaw,
                total_capacity: 500 * 1024 * mib,
                free_bytes: 300 * 1024 * mib,
                total_used: 200 * 1024 * mib,
                file_allocated: 64 * mib,
                ghost_bytes: 200 * 1024 * mib - 64 * mib,
                meta_file_bytes: 0,
                total_files: 1,
                total_dirs: 0,
                scanned_at: t0,
                scan_duration_ms: 5,
                ghost_breakdown: GhostBreakdown::from_ghost_and_vss(0, None),
                system_highlights: Vec::new(),
            },
            fallback_reason: None,
            mft_record_count: Some(2),
            binary_node_count: 2,
            binary_byte_len: 0,
        };
        coord
            .record_scanned_tree_with_anchor("D:", &d_tree, d_meta, None, t0)
            .unwrap();

        // Non-watched volume D: MUST immediately release heavy in-memory topology while still
        // allowing fast-path cold `.dpt1` reuse within the 60s TTL.
        {
            let map = coord.volumes.read().unwrap();
            let d_tracker = map.get("D:").expect("D: tracker present").lock().unwrap();
            assert!(
                d_tracker.topology.is_none(),
                "unwatched volume must not retain heavy in-memory topology"
            );
        }

        // Background USN monitor ticks for watched volume C: MUST NOT evict D:'s cold baseline!
        coord.step_all(&["C:".to_string()], &cfg, false, t0 + 1_000);
        let hit = coord
            .get_live_tree_snapshot("D:", t0 + 5_000)
            .expect("unwatched volume D: cold snapshot must remain reusable within TTL")
            .expect("materializing D: fast-path snapshot must succeed");
        let decoded = decode_tree_binary(&hit.1).unwrap();
        assert!(decoded.find_by_path(r"D:\model.gguf").is_some());

        // Past the 60s unwatched TTL, `get_live_tree_snapshot("D:")` returns None so fresh scan runs,
        // and the next `step_all()` tick evicts D:'s expired tracker from `coord.volumes`.
        let expired_ts = t0 + UNWATCHED_COLD_SNAPSHOT_TTL_MS + 1_000;
        assert!(
            coord.get_live_tree_snapshot("D:", expired_ts).is_none(),
            "expired unwatched volume snapshot must return None to trigger fresh scan"
        );
        coord.step_all(&["C:".to_string()], &cfg, false, expired_ts);
        assert!(
            !coord.volumes.read().unwrap().contains_key("D:"),
            "expired unwatched volume tracker must be evicted from coordinator map"
        );
    }
}
