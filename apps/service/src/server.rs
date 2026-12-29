//! Multi-instance Named Pipe IPC server loop and command dispatcher for `DiskPulseService`
//! (Spec 07 §2.2, §3.3, §6.1).

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use core_actions::{
    is_privileged_junction_auth_error, validate_wof_batch_request, ActionError, CommandExecutor,
    CommandTemplate, JunctionConfig, JunctionManager, PathGuard, PrivilegedJunctionOp,
    PrivilegedJunctionSourceDomain, PrivilegedQuarantineOp, QuarantineConfig, QuarantineManager,
    QuarantineModePolicy, WindowsRestartManager, WindowsVolumeProbe,
    MSIX_CROSS_ACCOUNT_FALLBACK_GUIDANCE,
};
use core_mft::{
    encode_tree_binary, query_volume_filesystem, reconcile_scan_result,
    scan_and_reconcile_volume_with_progress_and_cancel,
    walk_directory_tree_with_progress_and_cancel, MftError, ReconcileOptions, ScanOptions,
    VolumeScanResult, WalkOptions,
};
use core_protocol::{
    normalize_volume, write_binary_attachment, write_json_frame, write_progress_frame, BackendKind,
    CancelToken, ConfigureServiceWatchRequest, HelperConnectionState, HelperStatus, IpcCommand,
    IpcError, IpcErrorCode, IpcProgressEvent, IpcRequestEnvelope, IpcResponse, IpcResponseEnvelope,
    PongInfo, ScanMode, ScanVolumeIpcRequest, ScanVolumeMeta, SurgeDetectionConfig,
    UsnTelemetrySnapshot, CAP_JUNCTION_PRIVILEGED_V1, CAP_WOF_COMPACT_PRIVILEGED_V1,
    DEFAULT_BINARY_CHUNK_BYTES, IPC_PROTOCOL_VERSION, MAX_SERVICE_PIPE_INSTANCES,
    SERVICE_PIPE_NAME,
};
use core_rules::{AppxSource, InstalledSoftwareInventory, UninstallSource};

use crate::config::{
    ensure_service_data_dirs, load_or_default_service_config, save_service_config, ServiceConfig,
    ServiceDataPaths,
};
use crate::security::{
    build_service_pipe_sddl, is_current_process_elevated, query_current_process_working_set_bytes,
    trim_current_process_working_set, validate_windows_sid, ClientImagePolicy, PipeClientRole,
    VerifiedPipeClient,
};
use crate::usn_engine::UsnCoordinator;
use crate::usn_journal::{UsnVolumeDriver, Win32UsnVolumeDriver};
use crate::volumes::list_local_volumes;

const RESPONSE_WRITE_TIMEOUT: Duration = Duration::from_secs(120);
const USN_MONITOR_POLL_MS: u32 = 350;
/// Short-TTL concurrent read-only snapshot cache duration so parallel Agent queries (`preflight`,
/// `tree`, `inspect`) share one materialized `BinaryTreeV1` via `RwLock::read()` and release
/// RAM back under the 30 MiB steady-state working set budget immediately after expiry.
const LIVE_SNAPSHOT_RAM_CACHE_TTL: Duration = Duration::from_secs(15);
/// Hard byte cap for the short-TTL live snapshot RAM cache (24 MiB) so multi-volume parallel
/// queries never breach the 30 MiB steady-state working set target. Snapshots larger than this
/// budget bypass long-lived RAM caching while still coalescing concurrent in-flight readers.
const MAX_LIVE_SNAPSHOT_RAM_CACHE_BYTES: usize = 24 * 1024 * 1024;
/// Maximum retry loops when a waiter's single-flight leader cancels before completing.
const MAX_INFLIGHT_LEADER_RETRY: usize = 4;

#[derive(Clone)]
struct CachedLiveSnapshot {
    meta: ScanVolumeMeta,
    binary: Arc<[u8]>,
    cached_at: Instant,
}

type SnapshotBuildResult = Result<(ScanVolumeMeta, Arc<[u8]>), IpcError>;

#[derive(Clone)]
enum InFlightOutcome {
    Completed(Box<SnapshotBuildResult>),
    /// The single-flight leader was cancelled by its own client; uncancelled waiters should retry
    /// and elect a new leader rather than failing with a spurious `OperationCancelled`.
    LeaderCancelled,
}

struct InFlightSnapshot {
    state: Mutex<Option<InFlightOutcome>>,
    condvar: Condvar,
}

impl InFlightSnapshot {
    fn new() -> Self {
        Self {
            state: Mutex::new(None),
            condvar: Condvar::new(),
        }
    }

    fn complete(&self, outcome: InFlightOutcome) {
        if let Ok(mut guard) = self.state.lock() {
            *guard = Some(outcome);
            self.condvar.notify_all();
        }
    }

    fn wait(&self, cancel: &CancelToken) -> Result<InFlightOutcome, IpcError> {
        let mut guard = self.state.lock().map_err(|_| {
            IpcError::new(
                IpcErrorCode::InternalError,
                "in-flight snapshot lock poisoned",
            )
        })?;
        loop {
            if let Some(ref outcome) = *guard {
                return Ok(outcome.clone());
            }
            if cancel.is_cancelled() {
                return Err(IpcError::new(
                    IpcErrorCode::OperationCancelled,
                    "live tree snapshot wait cancelled",
                ));
            }
            let (next_guard, _) = self
                .condvar
                .wait_timeout(guard, Duration::from_millis(100))
                .map_err(|_| {
                    IpcError::new(
                        IpcErrorCode::InternalError,
                        "in-flight snapshot condvar poisoned",
                    )
                })?;
            guard = next_guard;
        }
    }
}

struct InFlightGuard<'a> {
    map: &'a Mutex<HashMap<String, Arc<InFlightSnapshot>>>,
    key: String,
    flight: Arc<InFlightSnapshot>,
    completed: bool,
}

impl InFlightGuard<'_> {
    fn finish(mut self, res: SnapshotBuildResult) -> SnapshotBuildResult {
        if let Ok(mut map) = self.map.lock() {
            if map
                .get(&self.key)
                .is_some_and(|cur| Arc::ptr_eq(cur, &self.flight))
            {
                map.remove(&self.key);
            }
        }
        let outcome = match &res {
            Err(err) if err.code == IpcErrorCode::OperationCancelled => {
                InFlightOutcome::LeaderCancelled
            }
            _ => InFlightOutcome::Completed(Box::new(res.clone())),
        };
        self.flight.complete(outcome);
        self.completed = true;
        res
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            if let Ok(mut map) = self.map.lock() {
                if map
                    .get(&self.key)
                    .is_some_and(|cur| Arc::ptr_eq(cur, &self.flight))
                {
                    map.remove(&self.key);
                }
            }
            self.flight
                .complete(InFlightOutcome::Completed(Box::new(Err(IpcError::new(
                    IpcErrorCode::InternalError,
                    "in-flight live tree snapshot worker aborted",
                )))));
        }
    }
}

/// Configuration for the service Named Pipe server.
#[derive(Debug, Clone)]
pub struct ServiceServerConfig {
    pub pipe_name: String,
    pub allowed_sids: Vec<String>,
    pub image_policy: ClientImagePolicy,
    pub data_paths: ServiceDataPaths,
    pub enforce_data_acl: bool,
    pub max_instances: u32,
    pub watched_volumes: Vec<String>,
    pub surge_rules: SurgeDetectionConfig,
    pub enable_usn_journal_if_inactive: bool,
    pub persist_config_updates: bool,
    /// When `true`, spawns the background NTFS USN Change Journal monitor thread (`true` in SCM mode).
    pub start_usn_monitor: bool,
    /// Optional `(expected_pid, expected_creation_ft)` used strictly by `--test-pipe` integration tests.
    pub pinned_client_pid: Option<(u32, u64)>,
}

impl ServiceServerConfig {
    /// Builds server config from persisted `service-config.json` and production `PinnedUiExe`.
    pub fn from_persisted(
        data_paths: ServiceDataPaths,
        image_policy: ClientImagePolicy,
    ) -> Result<Self, IpcError> {
        let cfg = load_or_default_service_config(&data_paths)?;
        if cfg.allowed_sids.is_empty() {
            return Err(IpcError::new(
                IpcErrorCode::InvalidRequest,
                "service-config.json has no allowed_sids; cannot start Named Pipe server",
            ));
        }
        Ok(Self {
            pipe_name: SERVICE_PIPE_NAME.to_string(),
            allowed_sids: cfg.allowed_sids,
            image_policy,
            data_paths,
            enforce_data_acl: true,
            max_instances: MAX_SERVICE_PIPE_INSTANCES,
            watched_volumes: cfg.watched_volumes,
            surge_rules: cfg.surge_rules,
            enable_usn_journal_if_inactive: cfg.enable_usn_journal_if_inactive,
            persist_config_updates: true,
            start_usn_monitor: true,
            pinned_client_pid: None,
        })
    }
}

/// Shared runtime state accessed concurrently by the Named Pipe workers and USN monitor thread.
pub struct ServiceRuntimeState {
    started_at: Instant,
    pipe_name: String,
    data_paths: ServiceDataPaths,
    enforce_data_acl: bool,
    persist_config_updates: bool,
    config: RwLock<ServiceConfig>,
    usn: UsnCoordinator,
    live_snapshot_cache: RwLock<HashMap<String, CachedLiveSnapshot>>,
    live_snapshot_cache_epoch: AtomicU64,
    inflight_snapshots: Mutex<HashMap<String, Arc<InFlightSnapshot>>>,
}

impl ServiceRuntimeState {
    pub fn new(server_cfg: &ServiceServerConfig) -> Self {
        Self::with_driver(server_cfg, Arc::new(Win32UsnVolumeDriver))
    }

    pub fn with_driver(server_cfg: &ServiceServerConfig, driver: Arc<dyn UsnVolumeDriver>) -> Self {
        let svc_cfg = ServiceConfig {
            allowed_sids: server_cfg.allowed_sids.clone(),
            ui_exe_path: server_cfg
                .image_policy
                .ui_exe_path()
                .map(|p| p.to_string_lossy().into_owned()),
            watched_volumes: server_cfg.watched_volumes.clone(),
            surge_rules: server_cfg.surge_rules.clone(),
            enable_usn_journal_if_inactive: server_cfg.enable_usn_journal_if_inactive,
            demand_start: false,
        };
        let usn = UsnCoordinator::new(
            server_cfg.data_paths.cache_dir.clone(),
            &svc_cfg.watched_volumes,
            driver,
        );
        Self {
            started_at: Instant::now(),
            pipe_name: server_cfg.pipe_name.clone(),
            data_paths: server_cfg.data_paths.clone(),
            enforce_data_acl: server_cfg.enforce_data_acl,
            persist_config_updates: server_cfg.persist_config_updates,
            config: RwLock::new(svc_cfg),
            usn,
            live_snapshot_cache: RwLock::new(HashMap::new()),
            live_snapshot_cache_epoch: AtomicU64::new(0),
            inflight_snapshots: Mutex::new(HashMap::new()),
        }
    }

    pub fn uptime_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }

    /// Advances all monitored volumes' USN Change Journal state machines once at `now_ms`.
    pub fn step_usn_monitor(&self, now_ms: i64) {
        let (watched, surge_rules, enable_if_inactive) = match self.config.read() {
            Ok(cfg) => (
                cfg.watched_volumes.clone(),
                cfg.surge_rules.clone(),
                cfg.enable_usn_journal_if_inactive,
            ),
            Err(_) => return,
        };
        let changed_vols =
            self.usn
                .step_all_with_changed(&watched, &surge_rules, enable_if_inactive, now_ms);
        for vol in &changed_vols {
            self.invalidate_live_snapshot_cache(Some(vol));
        }
        self.evict_expired_live_snapshot_cache();
    }

    pub fn invalidate_live_snapshot_cache(&self, canonical_vol: Option<&str>) {
        let mut removed = false;
        if let Ok(mut map) = self.live_snapshot_cache.write() {
            // Bump the monotonic invalidation epoch while holding the cache write lock so any
            // in-flight snapshot build started before this invalidation will observe a mismatched
            // epoch and skip caching its stale payload instead of poisoning the RAM cache.
            self.live_snapshot_cache_epoch
                .fetch_add(1, Ordering::AcqRel);
            match canonical_vol {
                Some(vol) => {
                    removed = map.remove(vol).is_some();
                }
                None => {
                    removed = !map.is_empty();
                    map.clear();
                }
            }
        } else {
            self.live_snapshot_cache_epoch
                .fetch_add(1, Ordering::AcqRel);
        }
        if removed {
            let _ = trim_current_process_working_set();
        }
    }

    fn evict_expired_live_snapshot_cache(&self) {
        let has_expired = self.live_snapshot_cache.read().ok().is_some_and(|map| {
            map.values()
                .any(|entry| entry.cached_at.elapsed() >= LIVE_SNAPSHOT_RAM_CACHE_TTL)
        });
        if !has_expired {
            return;
        }
        let mut removed = false;
        if let Ok(mut map) = self.live_snapshot_cache.write() {
            let before = map.len();
            map.retain(|_, entry| entry.cached_at.elapsed() < LIVE_SNAPSHOT_RAM_CACHE_TTL);
            removed = map.len() < before;
        }
        if removed {
            let _ = trim_current_process_working_set();
        }
    }

    fn get_cached_live_snapshot(&self, canonical_vol: &str) -> Option<(ScanVolumeMeta, Arc<[u8]>)> {
        let map = self.live_snapshot_cache.read().ok()?;
        let entry = map.get(canonical_vol)?;
        if entry.cached_at.elapsed() < LIVE_SNAPSHOT_RAM_CACHE_TTL {
            Some((entry.meta.clone(), Arc::clone(&entry.binary)))
        } else {
            None
        }
    }

    fn put_cached_live_snapshot(
        &self,
        canonical_vol: &str,
        meta: ScanVolumeMeta,
        binary: Arc<[u8]>,
        expected_epoch: Option<u64>,
    ) {
        let new_len = binary.len();
        if new_len > MAX_LIVE_SNAPSHOT_RAM_CACHE_BYTES {
            // Do not retain oversized snapshots in long-lived RAM cache (preserves 30 MiB budget);
            // evict any stale entry for this volume so callers never observe an older cached copy.
            self.invalidate_live_snapshot_cache(Some(canonical_vol));
            return;
        }
        if let Ok(mut map) = self.live_snapshot_cache.write() {
            if let Some(exp) = expected_epoch {
                if self.live_snapshot_cache_epoch.load(Ordering::Acquire) != exp {
                    // A write action, USN change, or forced rescan invalidated the cache while
                    // this snapshot was being built; drop from RAM cache to avoid stale poisoning.
                    return;
                }
            }
            map.retain(|_, entry| entry.cached_at.elapsed() < LIVE_SNAPSHOT_RAM_CACHE_TTL);
            map.remove(canonical_vol);
            let mut total_bytes: usize = map.values().map(|e| e.binary.len()).sum();
            while total_bytes.saturating_add(new_len) > MAX_LIVE_SNAPSHOT_RAM_CACHE_BYTES {
                let oldest_key = map
                    .iter()
                    .min_by_key(|(_, e)| e.cached_at)
                    .map(|(k, _)| k.clone());
                let Some(k) = oldest_key else {
                    break;
                };
                if let Some(removed) = map.remove(&k) {
                    total_bytes = total_bytes.saturating_sub(removed.binary.len());
                }
            }
            map.insert(
                canonical_vol.to_string(),
                CachedLiveSnapshot {
                    meta,
                    binary,
                    cached_at: Instant::now(),
                },
            );
        }
    }

    /// Resolves a volume's `BinaryTreeV1` snapshot concurrently:
    /// 1. Lock-free `RwLock::read()` hit on the short-TTL RAM cache (microseconds, zero disk I/O).
    /// 2. Per-volume single-flight coalescing so N parallel Agent commands on an uncached volume
    ///    share a single cold-baseline read or MFT scan instead of thrashing disk I/O N times.
    ///    If a single-flight leader cancels, uncancelled waiters retry and elect a new leader.
    pub fn get_or_build_live_tree_snapshot(
        &self,
        volume: &str,
        force_rescan: bool,
        cancel: &CancelToken,
        emit_progress: &mut dyn FnMut(IpcProgressEvent),
    ) -> SnapshotBuildResult {
        let canonical = normalize_volume(volume).map_err(|_| {
            IpcError::new(
                IpcErrorCode::InvalidRequest,
                format!("invalid volume identifier: '{volume}'"),
            )
        })?;

        if !force_rescan {
            for attempt in 0..=MAX_INFLIGHT_LEADER_RETRY {
                if cancel.is_cancelled() {
                    return Err(IpcError::new(
                        IpcErrorCode::OperationCancelled,
                        "live tree snapshot cancelled",
                    ));
                }
                if let Some(hit) = self.get_cached_live_snapshot(&canonical) {
                    return Ok(hit);
                }

                // Single-flight coalescing: join an existing in-flight build for the same volume if
                // one is already running, otherwise become the leader.
                let existing_flight = {
                    let mut map = self.inflight_snapshots.lock().map_err(|_| {
                        IpcError::new(
                            IpcErrorCode::InternalError,
                            "in-flight snapshots mutex poisoned",
                        )
                    })?;
                    if let Some(flight) = map.get(&canonical) {
                        Some(Arc::clone(flight))
                    } else {
                        let created = Arc::new(InFlightSnapshot::new());
                        map.insert(canonical.clone(), Arc::clone(&created));
                        drop(map);
                        let guard = InFlightGuard {
                            map: &self.inflight_snapshots,
                            key: canonical.clone(),
                            flight: created,
                            completed: false,
                        };
                        let start_epoch = self.live_snapshot_cache_epoch.load(Ordering::Acquire);
                        let res = self.build_live_snapshot_uncached(
                            &canonical,
                            false,
                            cancel,
                            emit_progress,
                        );
                        if let Ok((ref meta, ref bin)) = res {
                            self.put_cached_live_snapshot(
                                &canonical,
                                meta.clone(),
                                Arc::clone(bin),
                                Some(start_epoch),
                            );
                        }
                        return guard.finish(res);
                    }
                };
                if let Some(flight) = existing_flight {
                    match flight.wait(cancel)? {
                        InFlightOutcome::Completed(res) => return *res,
                        InFlightOutcome::LeaderCancelled => {
                            if attempt < MAX_INFLIGHT_LEADER_RETRY {
                                continue;
                            }
                            return Err(IpcError::new(
                                IpcErrorCode::OperationCancelled,
                                "in-flight snapshot leaders repeatedly cancelled",
                            ));
                        }
                    }
                }
            }
        }

        // Invalidate existing cache & bump epoch before `force_rescan` so any concurrent older
        // single-flight leader cannot overwrite our fresher result.
        if force_rescan {
            self.invalidate_live_snapshot_cache(Some(&canonical));
        }
        let start_epoch = self.live_snapshot_cache_epoch.load(Ordering::Acquire);
        let res =
            self.build_live_snapshot_uncached(&canonical, force_rescan, cancel, emit_progress);
        if let Ok((ref meta, ref bin)) = res {
            self.put_cached_live_snapshot(
                &canonical,
                meta.clone(),
                Arc::clone(bin),
                Some(start_epoch),
            );
        }
        res
    }

    fn build_live_snapshot_uncached(
        &self,
        canonical_vol: &str,
        force_rescan: bool,
        cancel: &CancelToken,
        emit_progress: &mut dyn FnMut(IpcProgressEvent),
    ) -> SnapshotBuildResult {
        if !force_rescan {
            if let Some((meta, binary)) = self.try_read_live_tree_snapshot(canonical_vol) {
                return Ok((meta, Arc::from(binary)));
            }
        }
        let scan_req = ScanVolumeIpcRequest::new(canonical_vol);
        let (meta, binary) = execute_scan_volume(&scan_req, Some(self), cancel, emit_progress)?;
        let _ = trim_current_process_working_set();
        Ok((meta, Arc::from(binary)))
    }

    /// Flushes any uncompacted USN patches into generation-versioned cold cache on graceful
    /// service shutdown so the next startup resumes cleanly without missing events.
    pub fn compact_on_shutdown(&self, now_ms: i64) {
        self.usn.compact_all(now_ms);
    }

    /// Queries current telemetry snapshot including live Working Set memory (`GetProcessMemoryInfo`).
    pub fn query_telemetry(
        &self,
        volume_filter: Option<&str>,
    ) -> Result<UsnTelemetrySnapshot, IpcError> {
        let filter_norm = match volume_filter {
            Some(v) if !v.trim().is_empty() => Some(normalize_volume(v).map_err(|_| {
                IpcError::new(
                    IpcErrorCode::InvalidRequest,
                    format!("invalid volume filter '{v}'"),
                )
            })?),
            _ => None,
        };

        let watched = self
            .config
            .read()
            .map(|c| c.watched_volumes.clone())
            .unwrap_or_else(|_| vec!["C:".to_string()]);
        let now_ms = unix_now_ms();

        let volumes = self
            .usn
            .query_volume_telemetries(&watched, filter_norm.as_deref(), now_ms);
        let alerts = self.usn.alerts_snapshot(filter_norm.as_deref());

        let working_set = query_current_process_working_set_bytes().unwrap_or(0);
        Ok(UsnTelemetrySnapshot {
            volumes,
            alerts,
            service_memory_working_set_bytes: working_set,
            service_uptime_ms: self.uptime_ms(),
            collected_at_ms: now_ms,
        })
    }

    pub fn acknowledge_alerts(&self, alert_ids: &[String]) -> usize {
        self.usn.acknowledge_alerts(alert_ids)
    }

    pub fn configure_watch(&self, req: &ConfigureServiceWatchRequest) -> Result<(), IpcError> {
        let mut cfg = self.config.write().map_err(|_| {
            IpcError::new(IpcErrorCode::InternalError, "service config lock poisoned")
        })?;
        let mut next = cfg.clone();
        if !req.watched_volumes.is_empty() {
            next.watched_volumes = req.watched_volumes.clone();
        }
        next.surge_rules = req.surge_rules.clone();
        next.enable_usn_journal_if_inactive = req.enable_usn_journal_if_inactive;
        next.sanitize()?;

        if self.persist_config_updates {
            save_service_config(&self.data_paths, &next, self.enforce_data_acl)?;
        }
        let watched_copy = next.watched_volumes.clone();
        *cfg = next;
        drop(cfg);

        self.usn.sync_watched_volumes(&watched_copy);
        Ok(())
    }

    /// Captures a pre-scan USN Journal anchor before running a regular volume scan (P1-01).
    pub fn capture_journal_anchor(
        &self,
        canonical_vol: &str,
    ) -> Option<crate::usn_journal::UsnJournalMeta> {
        self.usn.capture_journal_anchor(canonical_vol)
    }

    /// Materializes a live `BinaryTreeV1` snapshot from active cold baseline + `UsnOpLog` patches
    /// without retaining `DirectoryTree` in RAM or blocking other volumes (P2-01).
    pub fn try_read_live_tree_snapshot(&self, volume: &str) -> Option<(ScanVolumeMeta, Vec<u8>)> {
        let now_ms = unix_now_ms();
        self.usn.get_live_tree_snapshot(volume, now_ms)?.ok()
    }

    /// Persists compact topology + cold index for a freshly scanned tree anchored at the pre-scan
    /// USN cursor (P1-01), preventing concurrent USN increments from being silently dropped.
    fn record_scanned_tree_with_anchor(
        &self,
        canonical_vol: &str,
        tree: &core_mft::DirectoryTree,
        meta: ScanVolumeMeta,
        pre_scan_anchor: Option<crate::usn_journal::UsnJournalMeta>,
    ) -> Result<(), IpcError> {
        let now_ms = unix_now_ms();
        self.usn
            .record_scanned_tree_with_anchor(canonical_vol, tree, meta, pre_scan_anchor, now_ms)
    }
}

/// Handle returned by [`run_pipe_server_with_handle`] for deterministic in-process tests.
#[cfg(windows)]
pub struct ServicePipeServerHandle {
    stop_event: crate::security::OwnedHandle,
    join_handle: Option<std::thread::JoinHandle<Result<(), IpcError>>>,
}

#[cfg(windows)]
impl ServicePipeServerHandle {
    /// Signals `stop_event` and joins the background server thread cleanly.
    pub fn stop(mut self) -> Result<(), IpcError> {
        use windows::Win32::System::Threading::SetEvent;
        unsafe {
            let _ = SetEvent(self.stop_event.raw());
        }
        if let Some(handle) = self.join_handle.take() {
            handle.join().map_err(|_| {
                IpcError::new(
                    IpcErrorCode::InternalError,
                    "service pipe server thread panicked",
                )
            })??;
        }
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for ServicePipeServerHandle {
    fn drop(&mut self) {
        use windows::Win32::System::Threading::SetEvent;
        unsafe {
            let _ = SetEvent(self.stop_event.raw());
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

/// Starts the multi-instance Named Pipe server on a background thread and returns a stop handle.
#[cfg(windows)]
pub fn run_pipe_server_with_handle(
    config: ServiceServerConfig,
) -> Result<ServicePipeServerHandle, IpcError> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Threading::{CreateEventW, SetEvent};

    let raw_stop = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InternalError,
            "CreateEventW failed for service stop_event",
            err.to_string(),
        )
    })?;
    let stop_event =
        unsafe { crate::security::OwnedHandle::from_raw(raw_stop) }.ok_or_else(|| {
            IpcError::new(
                IpcErrorCode::InternalError,
                "CreateEventW returned invalid handle",
            )
        })?;

    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), IpcError>>();
    let stop_raw_addr = stop_event.raw().0 as usize;
    let join_handle = std::thread::spawn(move || {
        let stop_handle =
            windows::Win32::Foundation::HANDLE(stop_raw_addr as *mut std::ffi::c_void);
        run_pipe_server_internal(config, stop_handle, Some(ready_tx))
    });

    match ready_rx.recv() {
        Ok(Ok(())) => Ok(ServicePipeServerHandle {
            stop_event,
            join_handle: Some(join_handle),
        }),
        Ok(Err(err)) => {
            unsafe {
                let _ = SetEvent(stop_event.raw());
            }
            let _ = join_handle.join();
            Err(err)
        }
        Err(_) => {
            unsafe {
                let _ = SetEvent(stop_event.raw());
            }
            let _ = join_handle.join();
            Err(IpcError::new(
                IpcErrorCode::InternalError,
                "service pipe server exited before signaling readiness",
            ))
        }
    }
}

/// Runs the multi-instance Named Pipe server synchronously until `stop_event` is signaled.
#[cfg(windows)]
pub fn run_pipe_server(
    config: ServiceServerConfig,
    stop_event: windows::Win32::Foundation::HANDLE,
) -> Result<(), IpcError> {
    run_pipe_server_internal(config, stop_event, None)
}

#[cfg(windows)]
fn run_pipe_server_internal(
    config: ServiceServerConfig,
    stop_event: windows::Win32::Foundation::HANDLE,
    ready_tx: Option<std::sync::mpsc::Sender<Result<(), IpcError>>>,
) -> Result<(), IpcError> {
    use crate::pipe::{AcceptOutcome, NextRequestOutcome, ServicePipeInstance};
    use crate::security::verify_pipe_client_pre_io;

    let fail_early = |err: IpcError, tx: Option<std::sync::mpsc::Sender<Result<(), IpcError>>>| {
        if let Some(sender) = tx {
            let _ = sender.send(Err(err.clone()));
        }
        Err(err)
    };

    if config.allowed_sids.is_empty() {
        return fail_early(
            IpcError::new(
                IpcErrorCode::InvalidRequest,
                "allowed_sids must not be empty",
            ),
            ready_tx,
        );
    }
    for sid in &config.allowed_sids {
        if let Err(err) = validate_windows_sid(sid) {
            return fail_early(err, ready_tx);
        }
    }
    if let Err(err) = ensure_service_data_dirs(&config.data_paths, config.enforce_data_acl) {
        return fail_early(err, ready_tx);
    }

    let sddl = match build_service_pipe_sddl(&config.allowed_sids) {
        Ok(s) => s,
        Err(err) => return fail_early(err, ready_tx),
    };
    let max_instances = config.max_instances.clamp(1, MAX_SERVICE_PIPE_INSTANCES);

    // Instance #0 MUST carry FILE_FLAG_FIRST_PIPE_INSTANCE; fail immediately if squatted.
    let first_instance =
        match ServicePipeInstance::create(&config.pipe_name, &sddl, max_instances, true) {
            Ok(inst) => inst,
            Err(err) => return fail_early(err, ready_tx),
        };

    let mut instances = Vec::with_capacity(max_instances as usize);
    instances.push(first_instance);

    // Instances #1..#3 OMIT FILE_FLAG_FIRST_PIPE_INSTANCE.
    for _ in 1..max_instances {
        match ServicePipeInstance::create(&config.pipe_name, &sddl, max_instances, false) {
            Ok(inst) => instances.push(inst),
            Err(err) => return fail_early(err, ready_tx),
        }
    }

    let runtime = Arc::new(ServiceRuntimeState::new(&config));
    let _ = trim_current_process_working_set();

    if let Some(tx) = ready_tx {
        let _ = tx.send(Ok(()));
    }

    let is_elevated = is_current_process_elevated();
    let stop_addr = stop_event.0 as usize;
    let allowed_sids = Arc::new(config.allowed_sids.clone());
    let image_policy = Arc::new(config.image_policy.clone());
    let pinned_client_pid = config.pinned_client_pid;

    let mut workers = Vec::with_capacity(instances.len() + usize::from(config.start_usn_monitor));
    if config.start_usn_monitor {
        let rt_usn = Arc::clone(&runtime);
        let usn_handle = std::thread::Builder::new()
            .name("diskpulse-svc-usn-monitor".to_string())
            .spawn(move || {
                use windows::Win32::Foundation::WAIT_OBJECT_0;
                use windows::Win32::System::Threading::WaitForSingleObject;

                let stop_h = windows::Win32::Foundation::HANDLE(stop_addr as *mut std::ffi::c_void);
                loop {
                    rt_usn.step_usn_monitor(unix_now_ms());
                    let wait = unsafe { WaitForSingleObject(stop_h, USN_MONITOR_POLL_MS) };
                    if wait == WAIT_OBJECT_0 {
                        rt_usn.compact_on_shutdown(unix_now_ms());
                        break;
                    }
                }
            })
            .map_err(|err| {
                IpcError::with_detail(
                    IpcErrorCode::InternalError,
                    "failed to spawn USN monitor thread",
                    err.to_string(),
                )
            })?;
        workers.push(usn_handle);
    }

    for (idx, mut pipe) in instances.into_iter().enumerate() {
        let rt = Arc::clone(&runtime);
        let sids = Arc::clone(&allowed_sids);
        let policy = Arc::clone(&image_policy);

        let handle = std::thread::Builder::new()
            .name(format!("diskpulse-svc-pipe-{idx}"))
            .spawn(move || {
                let stop_h = windows::Win32::Foundation::HANDLE(stop_addr as *mut std::ffi::c_void);
                loop {
                    match pipe.accept_with_stop(stop_h) {
                        Ok(AcceptOutcome::StopRequested) => break,
                        Ok(AcceptOutcome::Connected) => {
                            let verified = match verify_pipe_client_pre_io(
                                pipe.raw_handle(),
                                &sids,
                                &policy,
                                pinned_client_pid,
                            ) {
                                Ok(v) => v,
                                Err(err) => {
                                    eprintln!(
                                        "[DiskPulseService] rejected unauthorized pipe client before I/O: {err}"
                                    );
                                    pipe.disconnect_rejected();
                                    continue;
                                }
                            };

                            loop {
                                let req = match pipe.read_next_request_envelope(stop_h) {
                                    Ok(NextRequestOutcome::StopRequested) => {
                                        pipe.disconnect_clean();
                                        return;
                                    }
                                    Ok(NextRequestOutcome::PeerDisconnected) => {
                                        pipe.disconnect_rejected();
                                        break;
                                    }
                                    Ok(NextRequestOutcome::Request(req)) => req,
                                    Err(err) => {
                                        eprintln!(
                                            "[DiskPulseService] request read error on instance {idx}: {err}"
                                        );
                                        pipe.disconnect_rejected();
                                        break;
                                    }
                                };

                                let cancel = CancelToken::new();
                                let mut progress_broken = false;
                                let mut last_phase: Option<(String, bool)> = None;
                                let mut last_sent = Instant::now() - Duration::from_secs(1);

                                let (resp_env, binary_attachment) = {
                                    let cancel_cb = cancel.clone();
                                    let mut emit_progress = |ev: IpcProgressEvent| {
                                        if progress_broken {
                                            return;
                                        }
                                        let is_terminal =
                                            matches!(ev.phase.as_str(), "done" | "cancelled" | "failed");
                                        let changed = last_phase.as_ref().is_none_or(|(p, c)| {
                                            *p != ev.phase || *c != ev.cancellable
                                        });
                                        if !is_terminal
                                            && !changed
                                            && last_sent.elapsed() < Duration::from_millis(80)
                                        {
                                            return;
                                        }
                                        last_phase = Some((ev.phase.clone(), ev.cancellable));
                                        last_sent = Instant::now();
                                        let mut writer =
                                            pipe.writer(Duration::from_secs(5), stop_h);
                                        if write_progress_frame(&mut writer, &ev).is_err() {
                                            progress_broken = true;
                                            cancel_cb.cancel();
                                        }
                                    };
                                    dispatch_service_request(
                                        &req,
                                        &verified,
                                        &rt,
                                        is_elevated,
                                        &cancel,
                                        &mut emit_progress,
                                    )
                                };

                                if progress_broken {
                                    pipe.disconnect_rejected();
                                    break;
                                }

                                let write_res = {
                                    let mut writer = pipe.writer(RESPONSE_WRITE_TIMEOUT, stop_h);
                                    write_json_frame(&mut writer, &resp_env).and_then(|()| {
                                        if let Some(binary) = binary_attachment {
                                            write_binary_attachment(
                                                &mut writer,
                                                &binary,
                                                DEFAULT_BINARY_CHUNK_BYTES,
                                            )
                                        } else {
                                            Ok(())
                                        }
                                    })
                                };
                                if let Err(err) = write_res {
                                    eprintln!(
                                        "[DiskPulseService] response write error on instance {idx}: {err}"
                                    );
                                    pipe.disconnect_rejected();
                                    break;
                                }
                            }
                        }
                        Err(err) => {
                            eprintln!("[DiskPulseService] accept error on instance {idx}: {err}");
                            pipe.disconnect_rejected();
                            std::thread::sleep(Duration::from_millis(50));
                        }
                    }
                }
            })
            .map_err(|err| {
                IpcError::with_detail(
                    IpcErrorCode::InternalError,
                    format!("failed to spawn pipe worker thread {idx}"),
                    err.to_string(),
                )
            })?;
        workers.push(handle);
    }

    for worker in workers {
        let _ = worker.join();
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn run_pipe_server(_config: ServiceServerConfig, _stop_event: ()) -> Result<(), IpcError> {
    Err(IpcError::new(
        IpcErrorCode::InternalError,
        "DiskPulseSvc Named Pipe server is only supported on Windows",
    ))
}

/// Enforces the server-side IPC command allowlist per authenticated [`PipeClientRole`]
/// (Spec 10 §7.1).
///
/// Hard invariant: `HeadlessCliReadOnly` (`diskpulse-cli.exe`) is ONLY permitted to invoke
/// `Ping`, `GetUsnTelemetry`, `GetLiveTreeSnapshot`, `ScanVolume`, and `CollectSoftwareInventory`.
/// Every mutating, privileged, alert-acknowledgement, or watch-configuration RPC is hard-denied.
pub const fn is_command_allowed_for_role(role: PipeClientRole, command: &IpcCommand) -> bool {
    match role {
        PipeClientRole::DesktopUi => true,
        PipeClientRole::HeadlessCliReadOnly => matches!(
            command,
            IpcCommand::Ping
                | IpcCommand::GetUsnTelemetry { .. }
                | IpcCommand::GetLiveTreeSnapshot { .. }
                | IpcCommand::ScanVolume(_)
                | IpcCommand::CollectSoftwareInventory { .. }
        ),
    }
}

const fn ipc_command_label(command: &IpcCommand) -> &'static str {
    match command {
        IpcCommand::Ping => "ping",
        IpcCommand::GetStatus => "get_status",
        IpcCommand::ListVolumes => "list_volumes",
        IpcCommand::ScanVolume(_) => "scan_volume",
        IpcCommand::CollectSoftwareInventory { .. } => "collect_software_inventory",
        IpcCommand::Shutdown { .. } => "shutdown",
        IpcCommand::ExecuteCommandTemplate { .. } => "execute_command_template",
        IpcCommand::ExecuteQuarantineAction { .. } => "execute_quarantine_action",
        IpcCommand::ExecuteJunctionAction { .. } => "execute_junction_action",
        IpcCommand::ReservedAction { .. } => "reserved_action",
        IpcCommand::ReservedUsn { .. } => "reserved_usn",
        IpcCommand::GetUsnTelemetry { .. } => "get_usn_telemetry",
        IpcCommand::GetLiveTreeSnapshot { .. } => "get_live_tree_snapshot",
        IpcCommand::AcknowledgeUsnAlerts { .. } => "acknowledge_usn_alerts",
        IpcCommand::ConfigureServiceWatch(_) => "configure_service_watch",
    }
}

fn dispatch_service_request(
    req: &IpcRequestEnvelope,
    verified_client: &VerifiedPipeClient,
    runtime: &ServiceRuntimeState,
    is_elevated: bool,
    cancel: &CancelToken,
    emit_progress: &mut dyn FnMut(IpcProgressEvent),
) -> (IpcResponseEnvelope, Option<Arc<[u8]>>) {
    let make_err = |err: IpcError| {
        (
            IpcResponseEnvelope {
                protocol_version: IPC_PROTOCOL_VERSION,
                request_id: req.request_id,
                result: Err(err.to_payload()),
                has_binary_attachment: false,
            },
            None,
        )
    };

    // Layer 5 Pre-dispatch check: protocol_version + UserContext validity + SID match.
    if req.protocol_version != IPC_PROTOCOL_VERSION {
        return make_err(IpcError::new(
            IpcErrorCode::ProtocolVersionMismatch,
            format!(
                "unsupported protocol_version {}, expected {}",
                req.protocol_version, IPC_PROTOCOL_VERSION
            ),
        ));
    }

    if let Err(err) = req.user_context.validate() {
        return make_err(err);
    }

    if !req
        .user_context
        .user_sid
        .eq_ignore_ascii_case(&verified_client.sid)
    {
        return make_err(IpcError::new(
            IpcErrorCode::AuthRejected,
            "request user_context.user_sid does not match authenticated client token SID",
        ));
    }

    // Spec 10 §7.1: Server-side hard enforcement of CLI read-only command subset BEFORE dispatch.
    if !is_command_allowed_for_role(verified_client.client_role, &req.command) {
        return make_err(IpcError::with_detail(
            IpcErrorCode::AuthRejected,
            "cli_readonly_access_denied",
            format!(
                "headless CLI connection is strictly restricted to read-only commands; '{}' is denied",
                ipc_command_label(&req.command)
            ),
        ));
    }

    let uptime_ms = runtime.uptime_ms();

    match &req.command {
        IpcCommand::Ping => (
            IpcResponseEnvelope {
                protocol_version: IPC_PROTOCOL_VERSION,
                request_id: req.request_id,
                result: Ok(IpcResponse::Pong(PongInfo {
                    helper_pid: std::process::id(),
                    helper_version: env!("CARGO_PKG_VERSION").to_string(),
                    is_elevated,
                    uptime_ms,
                    idle_timeout_ms: 0,
                    remaining_idle_ms: 0,
                    capabilities: match verified_client.client_role {
                        PipeClientRole::DesktopUi => vec![
                            CAP_WOF_COMPACT_PRIVILEGED_V1.to_string(),
                            CAP_JUNCTION_PRIVILEGED_V1.to_string(),
                        ],
                        PipeClientRole::HeadlessCliReadOnly => Vec::new(),
                    },
                })),
                has_binary_attachment: false,
            },
            None,
        ),
        IpcCommand::GetStatus => (
            IpcResponseEnvelope {
                protocol_version: IPC_PROTOCOL_VERSION,
                request_id: req.request_id,
                result: Ok(IpcResponse::Status(HelperStatus {
                    backend_kind: BackendKind::WindowsService,
                    state: HelperConnectionState::Connected,
                    helper_pid: Some(std::process::id()),
                    is_elevated,
                    pipe_name: Some(runtime.pipe_name.clone()),
                    uptime_ms: Some(uptime_ms),
                    idle_timeout_ms: 0,
                    remaining_idle_ms: None,
                    last_error: None,
                })),
                has_binary_attachment: false,
            },
            None,
        ),
        IpcCommand::ListVolumes => (
            IpcResponseEnvelope {
                protocol_version: IPC_PROTOCOL_VERSION,
                request_id: req.request_id,
                result: Ok(IpcResponse::Volumes(list_local_volumes())),
                has_binary_attachment: false,
            },
            None,
        ),
        IpcCommand::ScanVolume(scan_req) => {
            let cache_vol = if scan_req.fallback_root_override.is_none() {
                normalize_volume(&scan_req.volume).ok()
            } else {
                None
            };
            if let Some(ref canonical) = cache_vol {
                runtime.invalidate_live_snapshot_cache(Some(canonical));
            }
            let start_epoch = runtime.live_snapshot_cache_epoch.load(Ordering::Acquire);
            match execute_scan_volume(scan_req, Some(runtime), cancel, emit_progress) {
                Ok((meta, binary)) => {
                    let shared: Arc<[u8]> = Arc::from(binary);
                    if let Some(ref canonical) = cache_vol {
                        runtime.put_cached_live_snapshot(
                            canonical,
                            meta.clone(),
                            Arc::clone(&shared),
                            Some(start_epoch),
                        );
                    }
                    let _ = trim_current_process_working_set();
                    (
                        IpcResponseEnvelope {
                            protocol_version: IPC_PROTOCOL_VERSION,
                            request_id: req.request_id,
                            result: Ok(IpcResponse::ScanVolumeMeta(meta)),
                            has_binary_attachment: true,
                        },
                        Some(shared),
                    )
                }
                Err(err) => make_err(err),
            }
        }
        IpcCommand::GetLiveTreeSnapshot {
            volume,
            force_rescan,
        } => match runtime.get_or_build_live_tree_snapshot(
            volume,
            *force_rescan,
            cancel,
            emit_progress,
        ) {
            Ok((meta, binary)) => (
                IpcResponseEnvelope {
                    protocol_version: IPC_PROTOCOL_VERSION,
                    request_id: req.request_id,
                    result: Ok(IpcResponse::ScanVolumeMeta(meta)),
                    has_binary_attachment: true,
                },
                Some(binary),
            ),
            Err(err) => make_err(err),
        },
        IpcCommand::GetUsnTelemetry { volume } => {
            match runtime.query_telemetry(volume.as_deref()) {
                Ok(snapshot) => (
                    IpcResponseEnvelope {
                        protocol_version: IPC_PROTOCOL_VERSION,
                        request_id: req.request_id,
                        result: Ok(IpcResponse::UsnTelemetry(snapshot)),
                        has_binary_attachment: false,
                    },
                    None,
                ),
                Err(err) => make_err(err),
            }
        }
        IpcCommand::AcknowledgeUsnAlerts { alert_ids } => {
            let count = runtime.acknowledge_alerts(alert_ids);
            (
                IpcResponseEnvelope {
                    protocol_version: IPC_PROTOCOL_VERSION,
                    request_id: req.request_id,
                    result: Ok(IpcResponse::Ack {
                        message: format!("acknowledged {count} alert(s)"),
                    }),
                    has_binary_attachment: false,
                },
                None,
            )
        }
        IpcCommand::ConfigureServiceWatch(cfg_req) => match runtime.configure_watch(cfg_req) {
            Ok(()) => (
                IpcResponseEnvelope {
                    protocol_version: IPC_PROTOCOL_VERSION,
                    request_id: req.request_id,
                    result: Ok(IpcResponse::Ack {
                        message: "updated service watch configuration".to_string(),
                    }),
                    has_binary_attachment: false,
                },
                None,
            ),
            Err(err) => make_err(err),
        },
        IpcCommand::CollectSoftwareInventory {
            include_machine_hives,
        } => {
            let expand_env = core_rules::EnvContext::from_user_context(
                &req.user_context.user_profile,
                Some(req.user_context.local_app_data.as_str()).filter(|s| !s.trim().is_empty()),
                &req.user_context.user_env_overrides,
            );
            let mut inventory = InstalledSoftwareInventory::collect_for_user_sid_with_env(
                Some(&req.user_context.user_sid),
                &expand_env,
            );
            if !include_machine_hives {
                let warnings = inventory.diagnostics.warnings.clone();
                let user_uninstall = inventory
                    .uninstall_entries
                    .into_iter()
                    .filter(|e| {
                        matches!(e.source, UninstallSource::Hkcu | UninstallSource::HkuUser)
                    })
                    .collect();
                let user_appx = inventory
                    .appx_packages
                    .into_iter()
                    .filter(|p| matches!(p.source, AppxSource::UserRepository))
                    .collect();
                inventory = InstalledSoftwareInventory::from_entries(user_uninstall, user_appx);
                inventory.diagnostics.warnings = warnings;
            }
            match serde_json::to_string(&inventory) {
                Ok(json) => (
                    IpcResponseEnvelope {
                        protocol_version: IPC_PROTOCOL_VERSION,
                        request_id: req.request_id,
                        result: Ok(IpcResponse::SoftwareInventoryJson { json }),
                        has_binary_attachment: false,
                    },
                    None,
                ),
                Err(err) => make_err(IpcError::with_detail(
                    IpcErrorCode::InternalError,
                    "failed to serialize software inventory",
                    err.to_string(),
                )),
            }
        }
        IpcCommand::ExecuteCommandTemplate {
            template_json,
            dry_run,
            stream_progress,
        } => match execute_command_template_ipc(
            &req.user_context,
            &verified_client.sid,
            template_json,
            *dry_run,
            *stream_progress,
            cancel,
            emit_progress,
        ) {
            Ok(json) => {
                if !*dry_run {
                    runtime.invalidate_live_snapshot_cache(None);
                }
                (
                    IpcResponseEnvelope {
                        protocol_version: IPC_PROTOCOL_VERSION,
                        request_id: req.request_id,
                        result: Ok(IpcResponse::CommandExecutionJson { json }),
                        has_binary_attachment: false,
                    },
                    None,
                )
            }
            Err(err) => make_err(err),
        },
        IpcCommand::ExecuteQuarantineAction {
            action_json,
            dry_run,
        } => match execute_quarantine_action_ipc(&req.user_context, action_json, *dry_run) {
            Ok(json) => {
                if !*dry_run {
                    runtime.invalidate_live_snapshot_cache(None);
                }
                (
                    IpcResponseEnvelope {
                        protocol_version: IPC_PROTOCOL_VERSION,
                        request_id: req.request_id,
                        result: Ok(IpcResponse::QuarantineActionJson { json }),
                        has_binary_attachment: false,
                    },
                    None,
                )
            }
            Err(err) => make_err(err),
        },
        IpcCommand::ExecuteJunctionAction {
            action_json,
            dry_run,
            stream_progress,
        } => match execute_junction_action_ipc(
            &req.user_context,
            VerifiedJunctionCaller {
                sid: &verified_client.sid,
                is_admin_token: verified_client.is_admin_token,
            },
            action_json,
            *dry_run,
            *stream_progress,
            cancel,
            emit_progress,
        ) {
            Ok(json) => {
                if !*dry_run {
                    runtime.invalidate_live_snapshot_cache(None);
                }
                (
                    IpcResponseEnvelope {
                        protocol_version: IPC_PROTOCOL_VERSION,
                        request_id: req.request_id,
                        result: Ok(IpcResponse::JunctionActionJson { json }),
                        has_binary_attachment: false,
                    },
                    None,
                )
            }
            Err(err) => make_err(err),
        },
        IpcCommand::Shutdown { .. } => make_err(IpcError::new(
            IpcErrorCode::UnsupportedCommand,
            "Windows Service lifecycle is managed by SCM; IPC Shutdown is not permitted",
        )),
        IpcCommand::ReservedAction { action } => make_err(IpcError::new(
            IpcErrorCode::UnsupportedCommand,
            format!("reserved action command '{action}' is disabled"),
        )),
        IpcCommand::ReservedUsn { operation } => make_err(IpcError::new(
            IpcErrorCode::UnsupportedCommand,
            format!(
                "legacy ReservedUsn command '{operation}' is superseded by typed V1.5 USN commands"
            ),
        )),
    }
}

fn execute_scan_volume(
    req: &ScanVolumeIpcRequest,
    runtime: Option<&ServiceRuntimeState>,
    cancel: &CancelToken,
    emit_progress: &mut dyn FnMut(IpcProgressEvent),
) -> Result<(ScanVolumeMeta, Vec<u8>), IpcError> {
    let canonical = normalize_volume(&req.volume).map_err(|_| {
        IpcError::new(
            IpcErrorCode::InvalidRequest,
            format!("invalid volume identifier: '{}'", req.volume),
        )
    })?;
    let stream_progress = req.stream_progress;

    let scan_opts = ScanOptions {
        allow_fallback: req.allow_fallback,
        force_fallback: req.force_fallback,
        walk: WalkOptions::default(),
    };
    let reconcile_opts = ReconcileOptions {
        include_ntfs_meta_highlight: req.include_ntfs_meta_highlight,
        min_vhdx_bytes: 0,
        max_vhdx_highlights: req.max_vhdx_highlights,
        query_vss: req.query_vss,
    };

    // P1-01: Capture live USN journal anchor BEFORE scanning so concurrent USN events emitted
    // while the full volume scan runs are replayed instead of dropped when installing the baseline.
    let pre_scan_anchor = if req.fallback_root_override.is_none() {
        runtime.and_then(|rt| rt.capture_journal_anchor(&canonical))
    } else {
        None
    };

    let reconciled = if let Some(override_root) = req.fallback_root_override.as_deref() {
        if !req.force_fallback {
            return Err(IpcError::new(
                IpcErrorCode::InvalidRequest,
                "fallback_root_override requires force_fallback = true",
            ));
        }
        let root_path = Path::new(override_root);
        let normalized_root = override_root.replace('/', "\\");
        let expected_prefix = format!(r"{canonical}\");
        if !normalized_root
            .get(..expected_prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(&expected_prefix))
            && !normalized_root.eq_ignore_ascii_case(&canonical)
        {
            return Err(IpcError::new(
                IpcErrorCode::InvalidRequest,
                format!(
                    "fallback_root_override '{override_root}' does not belong to volume '{canonical}'"
                ),
            ));
        }
        if !root_path.is_dir() {
            return Err(IpcError::new(
                IpcErrorCode::InvalidRequest,
                format!("fallback_root_override does not exist or is not a directory: '{override_root}'"),
            ));
        }
        let canon_path = fs::canonicalize(root_path).map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InvalidRequest,
                format!("failed to canonicalize fallback_root_override '{override_root}'"),
                err.to_string(),
            )
        })?;
        let canon_str = canon_path.to_string_lossy().replace('/', "\\");
        let stripped = canon_str.strip_prefix(r"\\?\").unwrap_or(&canon_str);
        if !stripped
            .get(..expected_prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(&expected_prefix))
            && !stripped.eq_ignore_ascii_case(&canonical)
        {
            return Err(IpcError::new(
                IpcErrorCode::InvalidRequest,
                format!(
                    "canonical fallback_root_override '{stripped}' resolves outside volume '{canonical}'"
                ),
            ));
        }

        let started = Instant::now();
        let tree = walk_directory_tree_with_progress_and_cancel(
            root_path,
            &canonical,
            &scan_opts.walk,
            Some(cancel),
            &mut |wp| {
                if stream_progress {
                    emit_progress(IpcProgressEvent {
                        phase: "walking_fs".to_string(),
                        phase_label: "正在遍历目录树".to_string(),
                        files_done: wp.files_done,
                        files_total: None,
                        bytes_done: wp.bytes_done,
                        bytes_total: None,
                        percent: None,
                        cancellable: true,
                        current_item: wp.current_item,
                    });
                }
            },
        )
        .map_err(|err| match err {
            MftError::Cancelled => IpcError::new(
                IpcErrorCode::OperationCancelled,
                format!("fallback scan cancelled on '{override_root}'"),
            ),
            other => IpcError::with_detail(
                IpcErrorCode::ScanFailed,
                format!("fallback scan failed on '{override_root}'"),
                other.to_string(),
            ),
        })?;
        if cancel.is_cancelled() {
            return Err(IpcError::new(
                IpcErrorCode::OperationCancelled,
                format!("fallback scan cancelled on '{override_root}'"),
            ));
        }
        if stream_progress {
            emit_progress(IpcProgressEvent {
                phase: "reconciling".to_string(),
                phase_label: "正在执行物理空间三方对账".to_string(),
                files_done: tree.len() as u64,
                files_total: Some(tree.len() as u64),
                bytes_done: 0,
                bytes_total: None,
                percent: Some(92),
                cancellable: true,
                current_item: None,
            });
        }
        let fs_info = query_volume_filesystem(&canonical).ok();
        let scan = VolumeScanResult {
            volume: canonical.clone(),
            volume_label: fs_info
                .as_ref()
                .map(|i| i.label.clone())
                .filter(|l| !l.is_empty()),
            filesystem: fs_info.map(|i| i.filesystem),
            scan_mode: ScanMode::WalkFallback,
            tree,
            mft_stats: None,
            fallback_reason: Some("forced fallback walk on override root".to_string()),
            scan_duration_ms: started.elapsed().as_millis() as u64,
        };
        let summary = reconcile_scan_result(&scan, &reconcile_opts).map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::ScanFailed,
                format!("volume reconciliation failed for '{canonical}'"),
                err.to_string(),
            )
        })?;
        core_mft::ReconciledVolumeScan { scan, summary }
    } else {
        scan_and_reconcile_volume_with_progress_and_cancel(
            &canonical,
            &scan_opts,
            &reconcile_opts,
            Some(cancel),
            &mut |sp| {
                if stream_progress {
                    emit_progress(IpcProgressEvent {
                        phase: sp.phase,
                        phase_label: sp.phase_label,
                        files_done: sp.files_done,
                        files_total: sp.files_total,
                        bytes_done: sp.bytes_done,
                        bytes_total: sp.bytes_total,
                        percent: sp.percent,
                        cancellable: true,
                        current_item: sp.current_item,
                    });
                }
            },
        )
        .map_err(|err| match err {
            MftError::Cancelled => IpcError::new(
                IpcErrorCode::OperationCancelled,
                format!("volume scan cancelled for '{canonical}'"),
            ),
            other => IpcError::with_detail(
                IpcErrorCode::ScanFailed,
                format!("volume scan failed for '{canonical}'"),
                other.to_string(),
            ),
        })?
    };

    let binary_node_count = u32::try_from(reconciled.scan.tree.len()).map_err(|_| {
        IpcError::new(
            IpcErrorCode::ScanFailed,
            "directory tree node count exceeded u32::MAX",
        )
    })?;
    let binary = encode_tree_binary(&reconciled.scan.tree).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InternalError,
            "failed to encode BinaryTreeV1 payload",
            err.to_string(),
        )
    })?;
    let mft_record_count = reconciled
        .scan
        .mft_stats
        .as_ref()
        .map(|stats| stats.total_record_slots);

    let meta = ScanVolumeMeta {
        summary: reconciled.summary,
        fallback_reason: reconciled.scan.fallback_reason,
        mft_record_count,
        binary_node_count,
        binary_byte_len: binary.len() as u64,
    };

    if let Some(rt) = runtime {
        // Persist compact topology & cold index ONLY for real volume scans (not bounded overrides),
        // anchored at `pre_scan_anchor` (P1-01).
        if req.fallback_root_override.is_none() {
            if let Err(err) = rt.record_scanned_tree_with_anchor(
                &canonical,
                &reconciled.scan.tree,
                meta.clone(),
                pre_scan_anchor,
            ) {
                eprintln!(
                    "[DiskPulseSvc] failed to seed scanned baseline for {canonical}: {}",
                    err.message
                );
            }
        }
    }

    Ok((meta, binary))
}

fn execute_command_template_ipc(
    user_ctx: &core_protocol::UserContext,
    verified_client_sid: &str,
    template_json: &str,
    dry_run: bool,
    stream_progress: bool,
    cancel: &CancelToken,
    emit_progress: &mut dyn FnMut(IpcProgressEvent),
) -> Result<String, IpcError> {
    let template: CommandTemplate = serde_json::from_str(template_json).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InvalidRequest,
            "invalid strongly-typed CommandTemplate payload",
            err.to_string(),
        )
    })?;

    if !template.requires_elevation() {
        return Err(IpcError::new(
            IpcErrorCode::InvalidRequest,
            format!(
                "command template '{}' does not require elevation and must run in normal-privilege UI context",
                template.template_id()
            ),
        ));
    }

    if !dry_run
        && matches!(
            template,
            CommandTemplate::CompactVhdx {
                shutdown_wsl_first: true,
                ..
            }
        )
    {
        return Err(IpcError::new(
            IpcErrorCode::InvalidRequest,
            "CompactVhdx with shutdown_wsl_first=true is forbidden in elevated Service context; run `wsl --shutdown` in the normal-privilege user session first and pass shutdown_wsl_first=false",
        ));
    }

    // P1-2: Never trust client-supplied `user_context.local_app_data` / `user_context.user_profile`
    // for privileged WOF allowlists; resolve user profile strictly from HKLM ProfileList for the
    // kernel-authenticated `verified_client_sid`.
    let guard = PathGuard::from_privileged_ipc_context(user_ctx, verified_client_sid);

    // E4.4c: Independently authorize `WofCompactPrivileged` on the privileged service side
    // (app-root whitelist + `ActionKind::Compress` + bounded relative paths + cmdline/frame caps),
    // never trusting frontend elevation hints.
    if let CommandTemplate::WofCompactPrivileged(ref wof_req) = template {
        if let Err(err) = validate_wof_batch_request(
            wof_req,
            template.template_id(),
            &guard,
            true,
            !dry_run,
            None,
        ) {
            return Err(IpcError::with_detail(
                IpcErrorCode::InvalidRequest,
                format!(
                    "command template '{}' authorization/validation rejected [{}]",
                    template.template_id(),
                    err.code()
                ),
                err.to_string(),
            ));
        }
    }

    // E5.5b: `DiskPulseSvc.exe` runs under LocalSystem (`S-1-5-18 != interactive user SID`), so
    // MSIX PackageManager operations MUST be unconditionally rejected in both dry-run and execute
    // modes (`BlockedCrossAccountOrService`, Spec 09 §9.1).
    if matches!(template, CommandTemplate::MsixMovePackage(_)) {
        return Err(IpcError::with_detail(
            IpcErrorCode::InvalidRequest,
            "msix_blocked_cross_account_or_service",
            MSIX_CROSS_ACCOUNT_FALLBACK_GUIDANCE,
        ));
    }

    let executor = CommandExecutor::new_windows(guard);

    if dry_run {
        let plan = executor.plan(&template).map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InvalidRequest,
                format!(
                    "command template '{}' dry-run failed",
                    template.template_id()
                ),
                err.to_string(),
            )
        })?;
        serde_json::to_string(&plan).map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InternalError,
                "failed to serialize ValidatedCommandPlan",
                err.to_string(),
            )
        })
    } else {
        let report = executor
            .execute_with_progress_and_cancel(&template, None, Some(cancel), &mut |ap| {
                if stream_progress {
                    emit_progress(IpcProgressEvent {
                        phase: ap.phase,
                        phase_label: ap.phase_label,
                        files_done: ap.files_done,
                        files_total: ap.files_total,
                        bytes_done: ap.bytes_done,
                        bytes_total: ap.bytes_total,
                        percent: ap.percent,
                        cancellable: ap.cancellable,
                        current_item: ap.current_item,
                    });
                }
            })
            .map_err(|err| match err {
                ActionError::Cancelled { message, .. } => {
                    IpcError::new(IpcErrorCode::OperationCancelled, message)
                }
                ActionError::LockedByProcesses { .. } => IpcError::with_detail(
                    IpcErrorCode::InternalError,
                    format!(
                        "command template '{}' blocked: locked_by_processes",
                        template.template_id()
                    ),
                    err.to_string(),
                ),
                other => IpcError::with_detail(
                    IpcErrorCode::InternalError,
                    format!(
                        "command template '{}' execution failed",
                        template.template_id()
                    ),
                    other.to_string(),
                ),
            })?;
        serde_json::to_string(&report).map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::InternalError,
                "failed to serialize CommandExecutionReport",
                err.to_string(),
            )
        })
    }
}

fn execute_quarantine_action_ipc(
    user_ctx: &core_protocol::UserContext,
    action_json: &str,
    dry_run: bool,
) -> Result<String, IpcError> {
    let op: PrivilegedQuarantineOp = serde_json::from_str(action_json).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InvalidRequest,
            "invalid strongly-typed PrivilegedQuarantineOp payload",
            err.to_string(),
        )
    })?;

    if dry_run == op.is_mutating() {
        return Err(IpcError::new(
            IpcErrorCode::InvalidRequest,
            "ExecuteQuarantineAction dry_run flag does not match PrivilegedQuarantineOp kind",
        ));
    }

    let mode_policy = match &op {
        PrivilegedQuarantineOp::PlanQuarantine { mode_policy, .. }
        | PrivilegedQuarantineOp::ExecuteQuarantine { mode_policy, .. } => *mode_policy,
        _ => QuarantineModePolicy::Auto,
    };

    let guard = PathGuard::from_user_context(user_ctx);
    let rm = WindowsRestartManager;
    let vol_probe = WindowsVolumeProbe;
    let cfg = QuarantineConfig {
        mode_policy,
        ..QuarantineConfig::default()
    };
    let mgr = QuarantineManager::new(&guard, &rm, &vol_probe, cfg);
    let response = mgr.execute_privileged_op(&op);
    serde_json::to_string(&response).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InternalError,
            "failed to serialize PrivilegedQuarantineResponse",
            err.to_string(),
        )
    })
}

#[derive(Debug, Clone, Copy)]
struct VerifiedJunctionCaller<'a> {
    sid: &'a str,
    is_admin_token: bool,
}

fn execute_junction_action_ipc(
    user_ctx: &core_protocol::UserContext,
    caller: VerifiedJunctionCaller<'_>,
    action_json: &str,
    dry_run: bool,
    stream_progress: bool,
    cancel: &CancelToken,
    emit_progress: &mut dyn FnMut(IpcProgressEvent),
) -> Result<String, IpcError> {
    let op: PrivilegedJunctionOp = serde_json::from_str(action_json).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InvalidRequest,
            "invalid strongly-typed PrivilegedJunctionOp payload",
            err.to_string(),
        )
    })?;

    if dry_run == op.is_mutating() {
        return Err(IpcError::new(
            IpcErrorCode::InvalidRequest,
            "ExecuteJunctionAction dry_run flag does not match PrivilegedJunctionOp kind",
        ));
    }

    // Zero-trust of client-supplied UserContext for allowlists: anchor strictly to the kernel-
    // authenticated `caller.sid` via HKLM ProfileList (Spec 09 §3.3).
    let guard = PathGuard::from_privileged_ipc_context(user_ctx, caller.sid);

    // P0-2: Non-admin interactive clients talking to the passwordless LocalSystem service MUST NOT
    // mutate or redirect system-protected roots (`Program Files`, `Program Files (x86)`,
    // `ProgramData`); require an active admin token or on-demand UAC Helper approval.
    let op_source_str = match &op {
        PrivilegedJunctionOp::PlanMigrate { source_path, .. }
        | PrivilegedJunctionOp::CopyAndVerifyStaging { source_path, .. }
        | PrivilegedJunctionOp::SwapAndActivate { source_path, .. } => {
            source_path.to_string_lossy().into_owned()
        }
        PrivilegedJunctionOp::RecoverInterrupted { entry, .. }
        | PrivilegedJunctionOp::RestoreActive { entry } => entry.source_path.clone(),
    };
    if let Ok(PrivilegedJunctionSourceDomain::SystemProtected) =
        guard.classify_privileged_junction_source_domain(&op_source_str)
    {
        if !caller.is_admin_token {
            return Err(IpcError::with_detail(
                IpcErrorCode::InvalidRequest,
                "privileged_junction_admin_token_required",
                format!(
                    "系统受保护目录 '{}' 禁止由非管理员客户端经免 UAC 常驻服务迁移，请通过管理员提权助手执行",
                    op_source_str
                ),
            ));
        }
    }

    let rm = WindowsRestartManager;
    let vol_probe = WindowsVolumeProbe;
    let mgr = JunctionManager::new(&guard, &rm, &vol_probe, JunctionConfig::default());

    let response = mgr
        .execute_privileged_op_with_progress_and_cancel(
            &op,
            Some(caller.sid),
            None,
            Some(cancel),
            |ap| {
                if stream_progress {
                    emit_progress(IpcProgressEvent {
                        phase: ap.phase,
                        phase_label: ap.phase_label,
                        files_done: ap.files_done,
                        files_total: ap.files_total,
                        bytes_done: ap.bytes_done,
                        bytes_total: ap.bytes_total,
                        percent: ap.percent,
                        cancellable: ap.cancellable,
                        current_item: ap.current_item,
                    });
                }
            },
        )
        .map_err(|err| match err {
            ActionError::Cancelled { message, .. } => {
                IpcError::new(IpcErrorCode::OperationCancelled, message)
            }
            ref auth_err if is_privileged_junction_auth_error(auth_err) => IpcError::with_detail(
                IpcErrorCode::InvalidRequest,
                format!(
                    "privileged junction authorization rejected [{}]",
                    auth_err.code()
                ),
                auth_err.to_string(),
            ),
            other => IpcError::with_detail(
                IpcErrorCode::InternalError,
                "privileged junction execution failed",
                other.to_string(),
            ),
        })?;

    serde_json::to_string(&response).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InternalError,
            "failed to serialize PrivilegedJunctionResponse",
            err.to_string(),
        )
    })
}

fn unix_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod p0_security_tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use core_actions::PrivilegedJunctionOp;
    use core_protocol::{CancelToken, IpcErrorCode, UserContext};

    use super::{execute_junction_action_ipc, VerifiedJunctionCaller};

    #[test]
    fn p0_2_service_rejects_non_admin_client_for_program_files_and_program_data() {
        let user_ctx = UserContext {
            user_sid: "S-1-5-21-1001-1002-1003-1001".to_string(),
            user_profile: r"C:\Users\StandardUser".to_string(),
            local_app_data: r"C:\Users\StandardUser\AppData\Local".to_string(),
            username: Some("StandardUser".to_string()),
            user_env_overrides: BTreeMap::new(),
        };
        let cancel = CancelToken::new();

        for (src, op_json, dry_run) in [
            (
                r"C:\Program Files\VendorService",
                serde_json::to_string(&PrivilegedJunctionOp::PlanMigrate {
                    source_path: PathBuf::from(r"C:\Program Files\VendorService"),
                    target_path: PathBuf::from(r"D:\DiskPulseMoved\VendorService"),
                })
                .unwrap(),
                true,
            ),
            (
                r"C:\Program Files (x86)\LegacySvc",
                serde_json::to_string(&PrivilegedJunctionOp::CopyAndVerifyStaging {
                    source_path: PathBuf::from(r"C:\Program Files (x86)\LegacySvc"),
                    target_path: PathBuf::from(r"D:\DiskPulseMoved\LegacySvc"),
                })
                .unwrap(),
                false,
            ),
            (
                r"C:\ProgramData\VendorDaemon",
                serde_json::to_string(&PrivilegedJunctionOp::SwapAndActivate {
                    source_path: PathBuf::from(r"C:\ProgramData\VendorDaemon"),
                    target_path: PathBuf::from(r"D:\DiskPulseMoved\VendorDaemon"),
                    expected_sha256_root: "0".repeat(64),
                })
                .unwrap(),
                false,
            ),
        ] {
            let err = execute_junction_action_ipc(
                &user_ctx,
                VerifiedJunctionCaller {
                    sid: &user_ctx.user_sid,
                    is_admin_token: false, // non-admin standard interactive user token
                },
                &op_json,
                dry_run,
                false,
                &cancel,
                &mut |_| {},
            )
            .expect_err(&format!(
                "non-admin client must be denied for system-protected root '{src}'"
            ));
            assert_eq!(err.code, IpcErrorCode::InvalidRequest);
            assert!(
                err.message
                    .contains("privileged_junction_admin_token_required"),
                "unexpected error for '{src}': {err:?}"
            );
        }
    }

    #[test]
    fn e65a_cli_role_command_allowlist_permits_only_five_readonly_commands() {
        use core_protocol::{
            ConfigureServiceWatchRequest, IpcCommand, ScanVolumeIpcRequest, SurgeDetectionConfig,
        };

        use super::is_command_allowed_for_role;
        use crate::security::PipeClientRole;

        let allowed_for_cli = vec![
            IpcCommand::Ping,
            IpcCommand::GetUsnTelemetry { volume: None },
            IpcCommand::GetLiveTreeSnapshot {
                volume: "C:".to_string(),
                force_rescan: false,
            },
            IpcCommand::ScanVolume(ScanVolumeIpcRequest::new("C:")),
            IpcCommand::CollectSoftwareInventory {
                include_machine_hives: true,
            },
        ];

        for cmd in &allowed_for_cli {
            assert!(is_command_allowed_for_role(PipeClientRole::DesktopUi, cmd));
            assert!(
                is_command_allowed_for_role(PipeClientRole::HeadlessCliReadOnly, cmd),
                "CLI read-only role should allow {cmd:?}"
            );
        }

        let denied_for_cli = vec![
            IpcCommand::ExecuteCommandTemplate {
                template_json: "{}".to_string(),
                dry_run: true,
                stream_progress: false,
            },
            IpcCommand::ExecuteCommandTemplate {
                template_json: "{}".to_string(),
                dry_run: false,
                stream_progress: false,
            },
            IpcCommand::ExecuteQuarantineAction {
                action_json: "{}".to_string(),
                dry_run: true,
            },
            IpcCommand::ExecuteQuarantineAction {
                action_json: "{}".to_string(),
                dry_run: false,
            },
            IpcCommand::ExecuteJunctionAction {
                action_json: "{}".to_string(),
                dry_run: true,
                stream_progress: false,
            },
            IpcCommand::ExecuteJunctionAction {
                action_json: "{}".to_string(),
                dry_run: false,
                stream_progress: false,
            },
            IpcCommand::ConfigureServiceWatch(ConfigureServiceWatchRequest {
                watched_volumes: vec!["C:".to_string()],
                surge_rules: SurgeDetectionConfig::default(),
                enable_usn_journal_if_inactive: false,
            }),
            IpcCommand::AcknowledgeUsnAlerts {
                alert_ids: vec!["a1".to_string()],
            },
            IpcCommand::Shutdown {
                reason: "nope".to_string(),
            },
            IpcCommand::GetStatus,
            IpcCommand::ListVolumes,
            IpcCommand::ReservedAction {
                action: "x".to_string(),
            },
            IpcCommand::ReservedUsn {
                operation: "y".to_string(),
            },
        ];

        for cmd in &denied_for_cli {
            assert!(is_command_allowed_for_role(PipeClientRole::DesktopUi, cmd));
            assert!(
                !is_command_allowed_for_role(PipeClientRole::HeadlessCliReadOnly, cmd),
                "CLI read-only role MUST HARD-DENY {cmd:?}"
            );
        }
    }

    #[test]
    fn review_fixes_inflight_leader_cancel_does_not_fail_waiters_and_ram_cache_respects_budget_and_invalidation(
    ) {
        use std::sync::{Arc, Mutex};

        use core_protocol::{
            CancelToken, GhostBreakdown, IpcError, IpcErrorCode, ScanMode, ScanVolumeMeta,
            SurgeDetectionConfig, VolumeSummary,
        };

        use super::{
            InFlightGuard, InFlightOutcome, InFlightSnapshot, ServiceRuntimeState,
            ServiceServerConfig, MAX_LIVE_SNAPSHOT_RAM_CACHE_BYTES,
        };
        use crate::config::ServiceDataPaths;
        use crate::security::ClientImagePolicy;

        // 1. Singleflight leader cancellation emits `LeaderCancelled` so uncancelled waiters retry
        //    instead of receiving a spurious `OperationCancelled` error.
        let inflight_map: Mutex<std::collections::HashMap<String, Arc<InFlightSnapshot>>> =
            Mutex::new(std::collections::HashMap::new());
        let flight = Arc::new(InFlightSnapshot::new());
        inflight_map
            .lock()
            .unwrap()
            .insert("C:".to_string(), Arc::clone(&flight));

        let waiter_flight = Arc::clone(&flight);
        let waiter_cancel = CancelToken::new();
        let waiter_handle = std::thread::spawn(move || waiter_flight.wait(&waiter_cancel));

        let guard = InFlightGuard {
            map: &inflight_map,
            key: "C:".to_string(),
            flight,
            completed: false,
        };
        let leader_res = guard.finish(Err(IpcError::new(
            IpcErrorCode::OperationCancelled,
            "leader client disconnected",
        )));
        assert_eq!(
            leader_res.unwrap_err().code,
            IpcErrorCode::OperationCancelled
        );

        let waiter_outcome = waiter_handle
            .join()
            .expect("waiter thread must not panic")
            .expect("uncancelled waiter must wake cleanly");
        assert!(
            matches!(waiter_outcome, InFlightOutcome::LeaderCancelled),
            "uncancelled waiter must see LeaderCancelled to retry rather than inheriting leader error"
        );
        assert!(
            inflight_map.lock().unwrap().is_empty(),
            "completed flight must be removed from inflight map"
        );

        // 2. RAM cache enforces the 24 MiB hard cap, evicts oldest entries, rejects oversized
        //    payloads, and clears cleanly on write invalidation.
        let tmp_dir =
            std::env::temp_dir().join(format!("diskpulse_srv_cache_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let data_paths = ServiceDataPaths::from_root(tmp_dir.clone());
        let cfg = ServiceServerConfig {
            pipe_name: r"\\.\pipe\DiskPulse.Test.RamCache".to_string(),
            allowed_sids: vec!["S-1-5-21-1-2-3-1001".to_string()],
            image_policy: ClientImagePolicy::AllowCurrentProcessForTest,
            data_paths,
            enforce_data_acl: false,
            max_instances: 2,
            watched_volumes: vec!["C:".to_string()],
            surge_rules: SurgeDetectionConfig::default(),
            enable_usn_journal_if_inactive: false,
            persist_config_updates: false,
            start_usn_monitor: false,
            pinned_client_pid: None,
        };
        let runtime = ServiceRuntimeState::new(&cfg);

        let dummy_meta = |vol: &str, bytes: u64| ScanVolumeMeta {
            summary: VolumeSummary {
                volume: vol.to_string(),
                label: None,
                filesystem: Some("NTFS".to_string()),
                scan_mode: ScanMode::MftRaw,
                total_capacity: 100 * 1024 * 1024,
                free_bytes: 50 * 1024 * 1024,
                total_used: 50 * 1024 * 1024,
                file_allocated: bytes,
                ghost_bytes: 0,
                meta_file_bytes: 0,
                total_files: 1,
                total_dirs: 0,
                scanned_at: 1_760_000_000_000,
                scan_duration_ms: 1,
                ghost_breakdown: GhostBreakdown::from_ghost_and_vss(0, None),
                system_highlights: Vec::new(),
            },
            fallback_reason: None,
            mft_record_count: Some(1),
            binary_node_count: 1,
            binary_byte_len: bytes,
        };

        // Insert C: (14 MiB), then D: (14 MiB) -> exceeds 24 MiB cap, so oldest (C:) must be evicted.
        let fourteen_mib = 14 * 1024 * 1024;
        runtime.put_cached_live_snapshot(
            "C:",
            dummy_meta("C:", fourteen_mib as u64),
            Arc::from(vec![1u8; fourteen_mib]),
            None,
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
        runtime.put_cached_live_snapshot(
            "D:",
            dummy_meta("D:", fourteen_mib as u64),
            Arc::from(vec![2u8; fourteen_mib]),
            None,
        );
        assert!(
            runtime.get_cached_live_snapshot("C:").is_none(),
            "oldest volume C: must be evicted to stay within MAX_LIVE_SNAPSHOT_RAM_CACHE_BYTES"
        );
        assert!(runtime.get_cached_live_snapshot("D:").is_some());

        // Oversized payload (> 24 MiB) must NOT be cached and must invalidate any stale entry.
        runtime.put_cached_live_snapshot(
            "D:",
            dummy_meta("D:", (MAX_LIVE_SNAPSHOT_RAM_CACHE_BYTES + 1) as u64),
            Arc::from(vec![3u8; MAX_LIVE_SNAPSHOT_RAM_CACHE_BYTES + 1]),
            None,
        );
        assert!(
            runtime.get_cached_live_snapshot("D:").is_none(),
            "oversized snapshot must bypass RAM cache and evict stale entry"
        );

        // Explicit write invalidation clears remaining cached snapshots immediately.
        runtime.put_cached_live_snapshot(
            "E:",
            dummy_meta("E:", 1024),
            Arc::from(vec![4u8; 1024]),
            None,
        );
        assert!(runtime.get_cached_live_snapshot("E:").is_some());
        runtime.invalidate_live_snapshot_cache(None);
        assert!(runtime.get_cached_live_snapshot("E:").is_none());

        // Stale cache poisoning guard: if a build captured `epoch_before` and an invalidation
        // occurred mid-build, `put_cached_live_snapshot(..., Some(epoch_before))` MUST NOT insert
        // the stale snapshot back into RAM cache.
        let epoch_before = runtime
            .live_snapshot_cache_epoch
            .load(std::sync::atomic::Ordering::Acquire);
        runtime.invalidate_live_snapshot_cache(Some("C:"));
        runtime.put_cached_live_snapshot(
            "C:",
            dummy_meta("C:", 4096),
            Arc::from(vec![5u8; 4096]),
            Some(epoch_before),
        );
        assert!(
            runtime.get_cached_live_snapshot("C:").is_none(),
            "in-flight snapshot started before an invalidation must never poison RAM cache"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
