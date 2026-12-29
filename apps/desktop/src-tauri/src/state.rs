use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use core_actions::{
    ActionError, AutopilotFileLock, AutopilotLedgerStore, ImArchiveLedgerStore,
    RelocationLedgerStore, UninstallSessionStore, UsnAdvisoryCooldownStore, WofLedgerStore,
};
use core_mft::{
    decode_tree_binary, scan_and_reconcile_volume_with_progress_and_cancel, DirectoryTree,
    MftError, NodeId, ReconcileOptions, ScanOptions,
};
use core_protocol::{
    compute_path_hash, normalize_path_for_hash, normalize_volume, resolve_data_dir, signed_delta,
    BackendKind, CancelToken, ConfigureServiceWatchRequest, DataDirResolution, DiffNode,
    GhostBreakdown, HelperStatus, PrivilegedBackend, ScanVolumeIpcRequest, SnapshotMeta,
    SnapshotTrigger, SurgeDetectionConfig, SystemHighlightKind, UserContext, UsnJournalState,
    UsnSurgeAlert, UsnTelemetrySnapshot, VolumeDriveInfo, VolumeSummary,
    DEFAULT_DIFF_NOISE_THRESHOLD_BYTES, DEFAULT_SURGE_COOLDOWN_SECS, ROOT_PARENT_HASH,
    SERVICE_NAME,
};
use core_rules::{
    load_rules_with_user_overrides, probe_local_dynamic_paths, CompiledRuleEngine,
    DynamicPathHints, EnvContext, FingerprintConfig, InstalledSoftwareInventory,
    NodeClassification, OrphanConfig, PathExpansionOutcome, RiskLevel, RuleAction, RuleCategory,
    RuleSource, SoftwareAttribution, SoftwareAttributionIndex, TreeClassification,
};
use core_snapshot::{
    evaluate_auto_baseline, format_auto_baseline_label, generate_snapshot_id, DiffOptions,
    DiffSortMode, PruneOptions, SnapshotStore,
};
use diskpulse_helper::{
    collect_current_user_context, is_current_process_elevated, list_local_volumes,
    HelperClientConfig, OnDemandHelperBackend,
};
use diskpulse_service::WindowsServiceBackend;

use crate::backend_router::PrivilegedBackendRouter;

use crate::actions::CachedActionPlan;
use crate::dto::{
    encode_path_hash, is_path_ignored, match_origin_kind, sanitize_ignored_note,
    validate_and_normalize_ignored_path, AppBootstrapDto, AppConfig, ClassificationCountsDto,
    CommandError, HomeDeltaDto, HomeGrowthItemDto, HomeOverviewDto, HomeQuickWinDto,
    IgnoredPathEntry, OperationProgressEventDto, ProgressThrottler, RecycleBinSummaryDto,
    RiskStateDto, SaveSnapshotReportDto, ScanSessionDto, SentinelServiceStatusDto,
    SnapshotPreviewDirDto, StaleDownloadsHintDto, ThemeMode, TrendPointDto,
    UpdateUserPreferencesRequest, UserPreferencesConfig, UserPreferencesDto, WindowBoundsConfig,
    MAX_AUTO_SNAPSHOT_INTERVAL_HOURS, MAX_AUTO_SNAPSHOT_MAX_UNPINNED, MAX_IGNORED_PATHS,
    MAX_SENTINEL_POLL_INTERVAL_SECS, MAX_SURGE_10M_THRESHOLD_MB, MAX_SURGE_1H_THRESHOLD_MB,
    MIN_AUTO_SNAPSHOT_INTERVAL_HOURS, MIN_AUTO_SNAPSHOT_MAX_UNPINNED,
    MIN_SENTINEL_POLL_INTERVAL_SECS, MIN_SURGE_10M_THRESHOLD_MB, MIN_SURGE_1H_THRESHOLD_MB,
};
use crate::explorer::{build_classification_indices, CachedDiffTree};
use crate::notifier::{DesktopNotificationRequest, DesktopNotifier};
use crate::sentinel::{
    format_scheduled_snapshot_label, format_surge_alert_notification_with_advisory,
    normalize_watched_volumes, NoopSentinelController, SentinelController, Win32SentinelController,
};
use crate::software_icons::SoftwareIconCache;
use crate::usn_advisor::SurgeAdvisoryNotificationSummaryDto;

pub(crate) const RISK_MASK_SAFE: u8 = 1 << 0;
pub(crate) const RISK_MASK_COMMAND: u8 = 1 << 1;
pub(crate) const RISK_MASK_MIGRATE: u8 = 1 << 2;
pub(crate) const RISK_MASK_FORBIDDEN: u8 = 1 << 3;

/// Minimum physical size (500 MiB) for an unclassified directory to be counted as a heavyweight
/// unknown candidate on the Home Radar summary banner.
const UNKNOWN_HEAVYWEIGHT_MIN_BYTES: u64 = 500 * 1024 * 1024;
/// Maximum chronological points returned for the Home Radar usage trend chart.
const MAX_TREND_POINTS: usize = 14;
/// Maximum Top Growth rows returned on the Home Radar view.
const MAX_HOME_TOP_GROWTH: usize = 5;
/// Maximum High-Confidence Quick Win rows returned on the Home Radar view.
const MAX_HOME_QUICK_WINS: usize = 8;
/// Maximum top-level directory/entry rows returned for cold-start snapshot read-only preview.
const MAX_SNAPSHOT_PREVIEW_DIRS: usize = 12;
/// Minimum per-file physical size (50 MiB) for stale Downloads installer/archive hints (Spec 06 §6.3).
const STALE_DOWNLOADS_MIN_FILE_BYTES: u64 = 50 * 1024 * 1024;
/// Minimum aggregated size (200 MiB) to surface the stale Downloads recommendation card (Spec 06 §6.3).
const STALE_DOWNLOADS_MIN_TOTAL_BYTES: u64 = 200 * 1024 * 1024;
/// Minimum age in days (30 days) since last modification for stale Downloads hints (Spec 06 §6.3).
const STALE_DOWNLOADS_MIN_AGE_DAYS: u32 = 30;
const MILLIS_PER_DAY: i64 = 86_400_000;

/// Abstraction over Win32 `SHQueryRecycleBinW` so unit tests stay deterministic without touching
/// the host machine's Recycle Bin (Spec 06 §6.3).
pub trait RecycleBinQuerier: Send + Sync {
    fn query(&self, canonical_volume: &str) -> Option<RecycleBinSummaryDto>;
}

struct NoopRecycleBinQuerier;

impl RecycleBinQuerier for NoopRecycleBinQuerier {
    fn query(&self, _canonical_volume: &str) -> Option<RecycleBinSummaryDto> {
        None
    }
}

#[cfg(windows)]
struct Win32RecycleBinQuerier;

#[cfg(windows)]
impl RecycleBinQuerier for Win32RecycleBinQuerier {
    fn query(&self, canonical_volume: &str) -> Option<RecycleBinSummaryDto> {
        use std::ffi::OsStr;
        use std::mem::size_of;
        use std::os::windows::ffi::OsStrExt;

        use windows::core::PCWSTR;
        use windows::Win32::UI::Shell::{SHQueryRecycleBinW, SHQUERYRBINFO};

        let root = format!("{canonical_volume}\\");
        let wide: Vec<u16> = OsStr::new(&root)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut info = SHQUERYRBINFO {
            cbSize: size_of::<SHQUERYRBINFO>() as u32,
            i64Size: 0,
            i64NumItems: 0,
        };
        let hr = unsafe { SHQueryRecycleBinW(PCWSTR(wide.as_ptr()), &mut info) };
        if hr.is_ok() {
            Some(RecycleBinSummaryDto {
                volume: canonical_volume.to_string(),
                size_bytes: info.i64Size.max(0) as u64,
                item_count: info.i64NumItems.max(0) as u64,
            })
        } else {
            None
        }
    }
}

/// In-memory cache of the latest scan for a single volume.
///
/// Retained in normal-privilege UI memory so users can browse trees, Diff, and Treemap even after
/// the elevated Helper exits on idle timeout or explicit privilege release.
pub struct CachedVolumeScan {
    pub summary: VolumeSummary,
    pub tree: DirectoryTree,
    /// Directory-only `path_hash -> NodeId` lookup index (~50k–100k entries, ~2 MB) for O(1)
    /// lazy tree expansion without indexing millions of leaf files.
    pub dir_hash_index: HashMap<u64, NodeId>,
    pub classification: Option<TreeClassification>,
    pub(crate) class_by_node: HashMap<NodeId, usize>,
    pub(crate) class_by_norm_path: HashMap<String, usize>,
    pub(crate) risk_ancestor_mask: HashMap<NodeId, u8>,
    pub(crate) subtree_summaries: HashMap<NodeId, crate::dto::SubtreeGovernanceSummaryDto>,
    pub software_index: Arc<SoftwareAttributionIndex>,
    pub attributions_by_node: HashMap<NodeId, SoftwareAttribution>,
    pub fallback_reason: Option<String>,
    /// Exact snapshot ID persisted automatically for this live scan (used to avoid comparing a
    /// live scan against its own auto-snapshot even when classification takes > 5 seconds).
    pub auto_snapshot_id: Option<String>,
    /// Monotonically increasing scan generation token used to invalidate stale `ActionPlan`
    /// previews after a rescan or post-mutation tree reconciliation (Spec 08 §3.1).
    pub scan_generation: u64,
}

/// Static catalog entry extracted from built-in/user YAML `env_redirect` rules for the
/// Governance "源头引流（环境变量体检）" tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvRedirectCatalogEntry {
    pub rule_id: String,
    pub tool_name: String,
    pub category: RuleCategory,
    pub env_var: String,
    pub label: String,
    pub default_subdir: String,
    pub default_source_path: Option<String>,
    pub explain_summary: String,
}

/// Active long-running task handle stored in [`DesktopState::active_tasks`] (Spec 05 §5.1).
#[derive(Debug, Clone)]
pub(crate) struct ActiveTaskHandle {
    pub instance_id: u64,
    pub cancel: CancelToken,
}

/// RAII guard guaranteeing that a registered task ID is removed from
/// [`DesktopState::active_tasks`] upon completion, error, or panic ONLY when the map entry still
/// belongs to this exact task instance (R2-008).
pub(crate) struct ActiveTaskGuard<'a> {
    state: &'a DesktopState,
    task_id: String,
    instance_id: u64,
}

/// RAII guard removing an in-process WOF batch ID from [`DesktopState::active_wof_batches`] on drop.
pub(crate) struct ActiveWofBatchGuard<'a> {
    state: &'a DesktopState,
    batch_id: String,
}

impl Drop for ActiveWofBatchGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.active_wof_batches.lock() {
            guard.remove(&self.batch_id);
        }
    }
}

/// RAII guard removing an in-process relocation record ID from
/// `DesktopState::active_relocation_records` on drop (E5.1a, Spec 09 §3.2).
pub struct ActiveRelocationRecordGuard<'a> {
    state: &'a DesktopState,
    record_id: String,
}

impl Drop for ActiveRelocationRecordGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.active_relocation_records.lock() {
            guard.remove(&self.record_id);
        }
    }
}

/// RAII guard removing an in-process IM cold media archive batch ID from
/// `DesktopState::active_im_archive_batches` on drop (E5.1a, Spec 09 §3.2).
pub struct ActiveImArchiveBatchGuard<'a> {
    state: &'a DesktopState,
    batch_id: String,
}

impl Drop for ActiveImArchiveBatchGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.active_im_archive_batches.lock() {
            guard.remove(&self.batch_id);
        }
    }
}

/// RAII guard removing an in-process V1.8 autopilot run ID from
/// `DesktopState::active_autopilot_runs` on drop (E6.1a, Spec 10 §3.2).
pub struct ActiveAutopilotRunGuard<'a> {
    state: &'a DesktopState,
    run_id: String,
}

impl Drop for ActiveAutopilotRunGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.active_autopilot_runs.lock() {
            guard.remove(&self.run_id);
        }
    }
}

impl Drop for ActiveTaskGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut tasks) = self.state.active_tasks.lock() {
            let matches_self = tasks
                .get(&self.task_id)
                .is_some_and(|h| h.instance_id == self.instance_id);
            if matches_self {
                tasks.remove(&self.task_id);
            }
        }
    }
}

/// Structured outcome of a manual or periodic tray Sentinel surge inspection (P1-08 / E6.4b),
/// distinguishing disconnected service, healthy state, and active alerts with jumpable read-only
/// governance advisory summaries (never auto-deleting).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SentinelSurgeCheckOutcome {
    BackendUnavailable,
    Healthy,
    AlertsPresent {
        active_alert_count: usize,
        dispatched_toasts: usize,
        toast_disabled: bool,
        suppressed_by_advisor_count: usize,
        advisory_summaries: Vec<SurgeAdvisoryNotificationSummaryDto>,
    },
}

/// Event payload emitted on `"sentinel-surge-check"` so the desktop UI receives jumpable read-only
/// USN governance advisory summaries alongside refreshing live telemetry (`E6.4b`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SentinelSurgeCheckEventDto {
    pub checked_at_ms: i64,
    pub active_alert_count: usize,
    pub advisory_summaries: Vec<SurgeAdvisoryNotificationSummaryDto>,
}

/// Shared application state owned by the normal-privilege Tauri v2 desktop process.
pub struct DesktopState {
    app_version: String,
    data_dir: DataDirResolution,
    builtin_rules_dir: PathBuf,
    config: RwLock<AppConfig>,
    snapshot_store: Mutex<SnapshotStore>,
    rule_engine: RwLock<CompiledRuleEngine>,
    env_redirect_catalog: RwLock<Vec<EnvRedirectCatalogEntry>>,
    builtin_rule_count: RwLock<usize>,
    user_rule_count: RwLock<usize>,
    user_context: UserContext,
    is_ui_elevated: bool,
    backend: Arc<dyn PrivilegedBackend>,
    router: Option<Arc<PrivilegedBackendRouter>>,
    cached_scans: RwLock<HashMap<String, CachedVolumeScan>>,
    last_inventory: RwLock<Option<InstalledSoftwareInventory>>,
    diff_cache: RwLock<Option<CachedDiffTree>>,
    /// Monotonically incremented on every snapshot create, delete, or retention prune (P2-04)
    /// so `diff_cache` fast-path can never serve stale diffs after scheduled pruning.
    snapshot_revision: AtomicU64,
    /// Enables read-only local config probes (Steam VDF / WeChat / QQ custom paths) in production;
    /// disabled in deterministic `initialize_with` tests so host registry hives cannot leak into sandboxes.
    enable_local_path_probes: bool,
    /// Serializes mutating disk + SQLite ledger actions (quarantine, junction, env redirect,
    /// user YAML rule writes) in-process so concurrent Tauri commands cannot race on disk or DB.
    action_write_lock: Mutex<()>,
    /// Registry of active cancellable long-running operations keyed by `task_id` (Spec 05 §5.1).
    active_tasks: Mutex<HashMap<String, ActiveTaskHandle>>,
    /// Normal-privilege Recycle Bin usage querier (`SHQueryRecycleBinW` in production, Spec 06 §6.3).
    recycle_bin_querier: RwLock<Arc<dyn RecycleBinQuerier>>,
    /// Native Windows `Shell_NotifyIconW` desktop notification coordinator (Spec 06 §6.5).
    notifier: RwLock<Arc<DesktopNotifier>>,
    /// V1.5 Windows Sentinel Service lifecycle controller (SCM query + UAC runas installer).
    sentinel_controller: RwLock<Arc<dyn SentinelController>>,
    /// Tracks already-notified USN surge alert IDs to avoid duplicate desktop toast spam.
    notified_surge_alert_ids: Mutex<HashSet<String>>,
    /// Bounded in-process cache of extracted `32×32` software PNG icons (cap 256, Spec 06 §7.2).
    software_icon_cache: Mutex<SoftwareIconCache>,
    /// Monotonic counter allocating `CachedVolumeScan.scan_generation` tokens (Spec 08 §3.1).
    scan_generation_seq: AtomicU64,
    /// In-memory `ActionPlan` cache enforcing atomic `Previewed -> Executing -> Terminal` claims
    /// and anti-replay protection (Spec 08 §3.2).
    action_plans: Mutex<HashMap<String, CachedActionPlan>>,
    /// Currently executing in-process WOF batch IDs (excluded from stale `running` -> `interrupted`
    /// crash recovery while actively running, Spec 08 §6.4).
    active_wof_batches: Mutex<HashSet<String>>,
    /// Currently executing in-process V1.7 relocation record IDs (excluded from stale
    /// `running` -> `interrupted` crash recovery while actively running, Spec 09 §3.2).
    active_relocation_records: Mutex<HashSet<String>>,
    /// Currently executing in-process V1.7 IM cold media archive batch IDs (excluded from stale
    /// `running` -> `interrupted` crash recovery while actively running, Spec 09 §3.2).
    active_im_archive_batches: Mutex<HashSet<String>>,
    /// Currently executing in-process V1.8 autopilot run IDs (excluded from stale
    /// `running` -> `interrupted` crash recovery while actively running, Spec 10 §3.2).
    active_autopilot_runs: Mutex<HashSet<String>>,
    /// Bounded in-memory cache of verified V1.8 duplicate file discovery reports keyed by
    /// `discovery_id` and bound to `(volume, scan_generation)` (Spec 10 §5.1–§5.2).
    cached_duplicate_reports: Mutex<HashMap<String, crate::duplicates::CachedDuplicateDiscovery>>,
    /// Tracks active DiskPulse disk mutations & their `60s` post-completion grace windows so
    /// USN surge advisories never trigger self-referential feedback loops (E6.4a, Spec 10 §6.2).
    self_mutation_suppression: Mutex<crate::usn_advisor::SelfMutationSuppressionTracker>,
    /// Current-user Windows Task Scheduler controller (`\DiskPulse\Schedule-<id>`, `TASK_RUNLEVEL_LUA`;
    /// production COM `WindowsTaskScheduler` vs `MockOsTaskScheduler` in tests, `E6.5b`).
    os_task_scheduler: RwLock<Arc<dyn crate::autopilot::OsTaskScheduler>>,
    /// Optional override for sibling `diskpulse-cli.exe` location (used in tests).
    cli_exe_override: RwLock<Option<PathBuf>>,
    /// GitHub Releases self-update coordinator (zero third-party HTTP crates).
    updater: Arc<crate::updater::AppUpdateManager>,
}

impl DesktopState {
    /// Production startup initialization:
    /// 1. Probes `<exe_dir>\data` writable first, falling back silently to `%LOCALAPPDATA%\DiskPulse`.
    /// 2. Loads `<data_dir>/config.json` (defaulting to dark theme).
    /// 3. Opens SQLite `SnapshotStore` inside `<data_dir>/diskpulse.db`.
    /// 4. Loads built-in `rules/*.yaml` overlaid with `<data_dir>/rules/*.yaml` and compiles them.
    /// 5. Captures explicit interactive `UserContext` and prepares `PrivilegedBackendRouter` (without
    ///    triggering UAC at startup).
    pub fn initialize(resource_dir: Option<&Path>) -> Result<Self, String> {
        let data_dir = resolve_data_dir()
            .map_err(|err| format!("failed to resolve writable DiskPulse data directory: {err}"))?;
        let builtin_rules_dir = resolve_builtin_rules_dir(resource_dir).ok_or_else(|| {
            "failed to locate built-in DiskPulse rules directory (expected resource/rules or repo rules/)"
                .to_string()
        })?;
        let user_context = collect_current_user_context()
            .map_err(|err| format!("failed to collect current Windows UserContext: {err}"))?;
        let env = EnvContext::from_current_process();
        let is_ui_elevated = is_current_process_elevated();
        let router = Arc::new(PrivilegedBackendRouter::new(
            Arc::new(WindowsServiceBackend::new_default()),
            Arc::new(OnDemandHelperBackend::new(HelperClientConfig::default())),
        ));
        let backend: Arc<dyn PrivilegedBackend> = Arc::clone(&router) as Arc<dyn PrivilegedBackend>;
        let dynamic_paths = probe_local_dynamic_paths(&env, None, None);

        Self::initialize_with_dynamic_paths(
            env!("CARGO_PKG_VERSION").to_string(),
            data_dir,
            &builtin_rules_dir,
            env,
            user_context,
            is_ui_elevated,
            backend,
            Some(router),
            &dynamic_paths,
            true,
        )
    }

    /// Deterministic constructor accepting explicit dependencies for unit & integration tests.
    pub fn initialize_with(
        app_version: String,
        data_dir: DataDirResolution,
        builtin_rules_dir: &Path,
        env: EnvContext,
        user_context: UserContext,
        is_ui_elevated: bool,
        backend: Arc<dyn PrivilegedBackend>,
    ) -> Result<Self, String> {
        Self::initialize_with_dynamic_paths(
            app_version,
            data_dir,
            builtin_rules_dir,
            env,
            user_context,
            is_ui_elevated,
            backend,
            None,
            &DynamicPathHints::default(),
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn initialize_with_dynamic_paths(
        app_version: String,
        data_dir: DataDirResolution,
        builtin_rules_dir: &Path,
        env: EnvContext,
        user_context: UserContext,
        is_ui_elevated: bool,
        backend: Arc<dyn PrivilegedBackend>,
        router: Option<Arc<PrivilegedBackendRouter>>,
        dynamic_paths: &DynamicPathHints,
        enable_local_path_probes: bool,
    ) -> Result<Self, String> {
        let config = load_or_default_config(&data_dir.config_path())?;
        let snapshot_store = SnapshotStore::open_in_data_dir(&data_dir)
            .map_err(|err| format!("failed to open SQLite SnapshotStore: {err}"))?;

        // E4.4d startup crash recovery (Spec 08 §6.4): ensure WOF ledger tables exist and mark
        // any residual `running` batches from a prior crashed session as `interrupted`.
        {
            let mut wof_store = WofLedgerStore::open_in_data_dir(&data_dir)
                .map_err(|err| format!("failed to open SQLite WofLedgerStore: {err}"))?;
            let _ = wof_store
                .mark_stale_running_as_interrupted(&HashSet::new(), None)
                .map_err(|err| format!("failed to recover interrupted WOF batches: {err}"))?;
        }

        // E5.1a startup crash recovery (Spec 09 §3.2): ensure V1.7 relocation & IM archive ledger
        // tables exist and mark any residual `running` records/batches from a prior crashed
        // session as `interrupted` in the same SQLite transaction as `audit_logs`.
        {
            let mut reloc_store = RelocationLedgerStore::open_in_data_dir(&data_dir)
                .map_err(|err| format!("failed to open SQLite RelocationLedgerStore: {err}"))?;
            let _ = reloc_store
                .mark_stale_running_as_interrupted(&HashSet::new(), None)
                .map_err(|err| {
                    format!("failed to recover interrupted relocation records: {err}")
                })?;

            let mut im_store = ImArchiveLedgerStore::open_in_data_dir(&data_dir)
                .map_err(|err| format!("failed to open SQLite ImArchiveLedgerStore: {err}"))?;
            let _ = im_store
                .mark_stale_running_as_interrupted(&HashSet::new(), None)
                .map_err(|err| {
                    format!("failed to recover interrupted IM archive batches: {err}")
                })?;
        }

        // E6.1a startup schema initialization & crash recovery (Spec 10 §3.2):
        // ensure all 4 V1.8 tables (`uninstall_sessions`, `usn_advisory_cooldowns`,
        // `autopilot_schedules`, `autopilot_runs`) exist; acquire `<data_dir>/autopilot.lock`
        // non-blockingly before recovering residual `running -> interrupted` rows so a live
        // concurrent `diskpulse-cli.exe` run is never misclassified as interrupted.
        {
            let _uninstall_store = UninstallSessionStore::open_in_data_dir(&data_dir)
                .map_err(|err| format!("failed to open SQLite UninstallSessionStore: {err}"))?;
            let _cooldown_store = UsnAdvisoryCooldownStore::open_in_data_dir(&data_dir)
                .map_err(|err| format!("failed to open SQLite UsnAdvisoryCooldownStore: {err}"))?;
            let mut autopilot_store = AutopilotLedgerStore::open_in_data_dir(&data_dir)
                .map_err(|err| format!("failed to open SQLite AutopilotLedgerStore: {err}"))?;

            match AutopilotFileLock::try_acquire_in_data_dir(&data_dir) {
                Ok(_lock_guard) => {
                    let _ = autopilot_store
                        .mark_stale_running_as_interrupted(&HashSet::new(), None)
                        .map_err(|err| {
                            format!("failed to recover interrupted autopilot runs: {err}")
                        })?;
                }
                Err(ActionError::AutopilotLockBusy { .. }) => {
                    // Another active process (e.g. `diskpulse-cli.exe`) holds `autopilot.lock`;
                    // keep its live `running` row untouched.
                }
                Err(err) => {
                    return Err(format!(
                        "failed to acquire autopilot startup recovery lock: {err}"
                    ));
                }
            }
        }

        let user_rules_dir = data_dir.user_rules_dir();
        let (rule_engine, env_redirect_catalog, builtin_rule_count, user_rule_count) =
            load_and_compile_rules_with_fallback(
                builtin_rules_dir,
                &user_rules_dir,
                env,
                dynamic_paths,
            )?;

        let updates_dir = data_dir.root.join("updates");
        let updater = if enable_local_path_probes {
            Arc::new(crate::updater::AppUpdateManager::new_production(
                app_version.clone(),
                updates_dir,
            ))
        } else {
            let (owner, repo) = crate::updater::default_repo_slug();
            Arc::new(crate::updater::AppUpdateManager::with_dependencies(
                app_version.clone(),
                owner,
                repo,
                updates_dir,
                crate::updater::detect_install_environment(None, true),
                Arc::new(crate::updater::OfflineUpdateHttpClient),
            ))
        };

        Ok(Self {
            app_version,
            data_dir,
            builtin_rules_dir: builtin_rules_dir.to_path_buf(),
            config: RwLock::new(config),
            snapshot_store: Mutex::new(snapshot_store),
            rule_engine: RwLock::new(rule_engine),
            env_redirect_catalog: RwLock::new(env_redirect_catalog),
            builtin_rule_count: RwLock::new(builtin_rule_count),
            user_rule_count: RwLock::new(user_rule_count),
            user_context,
            is_ui_elevated,
            backend,
            router,
            cached_scans: RwLock::new(HashMap::new()),
            last_inventory: RwLock::new(None),
            diff_cache: RwLock::new(None),
            snapshot_revision: AtomicU64::new(1),
            enable_local_path_probes,
            action_write_lock: Mutex::new(()),
            active_tasks: Mutex::new(HashMap::new()),
            recycle_bin_querier: RwLock::new(if enable_local_path_probes {
                #[cfg(windows)]
                {
                    Arc::new(Win32RecycleBinQuerier)
                }
                #[cfg(not(windows))]
                {
                    Arc::new(NoopRecycleBinQuerier)
                }
            } else {
                Arc::new(NoopRecycleBinQuerier)
            }),
            notifier: RwLock::new(Arc::new(DesktopNotifier::new_production())),
            sentinel_controller: RwLock::new(if enable_local_path_probes {
                Arc::new(Win32SentinelController)
            } else {
                Arc::new(NoopSentinelController)
            }),
            notified_surge_alert_ids: Mutex::new(HashSet::new()),
            software_icon_cache: Mutex::new(SoftwareIconCache::new()),
            scan_generation_seq: AtomicU64::new(0),
            action_plans: Mutex::new(HashMap::new()),
            active_wof_batches: Mutex::new(HashSet::new()),
            active_relocation_records: Mutex::new(HashSet::new()),
            active_im_archive_batches: Mutex::new(HashSet::new()),
            active_autopilot_runs: Mutex::new(HashSet::new()),
            cached_duplicate_reports: Mutex::new(HashMap::new()),
            self_mutation_suppression: Mutex::new(
                crate::usn_advisor::SelfMutationSuppressionTracker::default(),
            ),
            os_task_scheduler: RwLock::new(if enable_local_path_probes {
                Arc::new(crate::autopilot::WindowsTaskScheduler)
            } else {
                Arc::new(crate::autopilot::MockOsTaskScheduler::new())
            }),
            cli_exe_override: RwLock::new(None),
            updater,
        })
    }

    /// Generates a unique fallback `task_id` when a caller omits one.
    pub(crate) fn next_task_id(prefix: &str) -> String {
        static TASK_SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = TASK_SEQ.fetch_add(1, Ordering::Relaxed);
        format!("{prefix}-{}-{seq}", current_epoch_ms())
    }

    /// Registers an active cancellable operation and returns `(task_id, cancel_token, drop_guard)`.
    pub(crate) fn register_active_task(
        &self,
        requested_task_id: Option<&str>,
        prefix: &str,
    ) -> Result<(String, CancelToken, ActiveTaskGuard<'_>), CommandError> {
        static TASK_INSTANCE_SEQ: AtomicU64 = AtomicU64::new(1);
        let instance_id = TASK_INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed);
        let task_id = requested_task_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| Self::next_task_id(prefix));
        let token = CancelToken::new();
        let mut guard = self
            .active_tasks
            .lock()
            .map_err(|_| CommandError::new("internal_error", "active_tasks lock poisoned"))?;
        if let Some(prev) = guard.insert(
            task_id.clone(),
            ActiveTaskHandle {
                instance_id,
                cancel: token.clone(),
            },
        ) {
            // Cancel any superseded task that reused the same ID so it cannot keep running
            // orphaned after its entry was replaced (R2-008).
            prev.cancel.cancel();
        }
        drop(guard);
        let drop_guard = ActiveTaskGuard {
            state: self,
            task_id: task_id.clone(),
            instance_id,
        };
        Ok((task_id, token, drop_guard))
    }

    /// Signals cooperative cancellation for an active task ID.
    ///
    /// Idempotent: returns `Ok(false)` if the task already finished or does not exist (Spec 05 §5.1).
    pub fn cancel_operation(&self, task_id: &str) -> Result<bool, CommandError> {
        let trimmed = task_id.trim();
        if trimmed.is_empty() {
            return Ok(false);
        }
        let guard = self
            .active_tasks
            .lock()
            .map_err(|_| CommandError::new("internal_error", "active_tasks lock poisoned"))?;
        if let Some(handle) = guard.get(trimmed) {
            handle.cancel.cancel();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Builds the startup [`AppBootstrapDto`] without triggering UAC elevation.
    pub fn build_bootstrap_dto(&self) -> Result<AppBootstrapDto, String> {
        let volumes = list_local_volumes();
        self.build_bootstrap_dto_with_volumes(volumes)
    }

    /// Builds [`AppBootstrapDto`] with an explicit volume list (used by tests & callers).
    pub fn build_bootstrap_dto_with_volumes(
        &self,
        volumes: Vec<VolumeDriveInfo>,
    ) -> Result<AppBootstrapDto, String> {
        let default_volume = select_default_volume(&volumes);
        let (theme, preferences, ignored_path_count) = {
            let cfg = self
                .config
                .read()
                .map_err(|_| "config lock poisoned".to_string())?;
            (
                cfg.theme,
                cfg.preferences.to_dto(&default_volume, &volumes),
                cfg.ignored_paths.len(),
            )
        };

        let builtin_rule_count = self.builtin_rule_count.read().map(|g| *g).unwrap_or(0);
        let user_rule_count = self.user_rule_count.read().map(|g| *g).unwrap_or(0);

        let sentinel_status = self.get_sentinel_status();

        Ok(AppBootstrapDto {
            app_version: self.app_version.clone(),
            data_dir: self.data_dir.clone(),
            db_path: self.data_dir.db_path().to_string_lossy().into_owned(),
            config_path: self.data_dir.config_path().to_string_lossy().into_owned(),
            user_rules_dir: self
                .data_dir
                .user_rules_dir()
                .to_string_lossy()
                .into_owned(),
            is_ui_elevated: self.is_ui_elevated,
            user_profile: self.user_context.user_profile.clone(),
            builtin_rule_count,
            user_rule_count,
            volumes,
            helper_status: self.backend.status(),
            default_volume,
            theme,
            preferences,
            ignored_path_count,
            sentinel_status: Some(sentinel_status),
        })
    }

    /// Updates and persists the UI theme to `<data_dir>/config.json`.
    pub fn set_theme(&self, theme: ThemeMode) -> Result<(), String> {
        let mut cfg = self
            .config
            .write()
            .map_err(|_| "config lock poisoned".to_string())?;
        let mut next = cfg.clone();
        next.theme = theme;
        save_config(&self.data_dir.config_path(), &next)?;
        *cfg = next;
        Ok(())
    }

    /// Returns a sanitized clone of the persisted [`UserPreferencesConfig`].
    pub fn user_preferences_config(&self) -> UserPreferencesConfig {
        self.config
            .read()
            .map(|cfg| cfg.preferences.sanitized())
            .unwrap_or_default()
    }

    /// Returns persisted window bounds ONLY when `remember_window_bounds` is enabled (Spec 06 §5.4).
    pub fn saved_window_bounds(&self) -> Option<WindowBoundsConfig> {
        let prefs = self.user_preferences_config();
        if prefs.remember_window_bounds {
            prefs.window_bounds.map(|b| b.sanitized())
        } else {
            None
        }
    }

    /// Atomically persists logical window bounds to `<data_dir>/config.json` when
    /// `remember_window_bounds` is enabled. Skips disk write if bounds are unchanged.
    pub fn save_window_bounds(&self, bounds: WindowBoundsConfig) -> Result<(), String> {
        let sanitized = bounds.sanitized();
        let mut cfg = self
            .config
            .write()
            .map_err(|_| "config lock poisoned".to_string())?;
        if !cfg.preferences.remember_window_bounds {
            return Ok(());
        }
        if cfg.preferences.window_bounds == Some(sanitized) {
            return Ok(());
        }
        let mut next = cfg.clone();
        next.preferences.window_bounds = Some(sanitized);
        save_config(&self.data_dir.config_path(), &next)?;
        *cfg = next;
        Ok(())
    }

    /// Returns a snapshot clone of persisted ignored (whitelisted) paths from `<data_dir>/config.json`.
    pub fn ignored_paths_snapshot(&self) -> Vec<IgnoredPathEntry> {
        self.config
            .read()
            .map(|cfg| cfg.ignored_paths.clone())
            .unwrap_or_default()
    }

    /// Lists all persisted ignored (whitelisted) paths sorted newest-first (Spec 05 §3.3 / §10.1).
    pub fn list_ignored_paths(&self) -> Result<Vec<IgnoredPathEntry>, CommandError> {
        let cfg = self
            .config
            .read()
            .map_err(|_| CommandError::new("internal_error", "config lock poisoned"))?;
        let mut items = cfg.ignored_paths.clone();
        items.sort_by(|a, b| {
            b.created_at_ms
                .cmp(&a.created_at_ms)
                .then_with(|| a.normalized_path.cmp(&b.normalized_path))
        });
        Ok(items)
    }

    /// Persists a path into `<data_dir>/config.json`'s `ignored_paths` list (Spec 05 §3.3).
    ///
    /// Rejects blank paths, relative paths, UNC paths, pure drive roots (e.g. `C:\`), and
    /// overflow beyond [`MAX_IGNORED_PATHS`]. Re-adding an already ignored path idempotently
    /// refreshes its note and timestamp.
    pub fn add_ignored_path(
        &self,
        path: &str,
        note: Option<&str>,
    ) -> Result<IgnoredPathEntry, CommandError> {
        let (normalized_path, display_path, volume) = validate_and_normalize_ignored_path(path)?;
        let sanitized_note = sanitize_ignored_note(note);
        let now_ms = current_epoch_ms();

        let mut cfg = self
            .config
            .write()
            .map_err(|_| CommandError::new("internal_error", "config lock poisoned"))?;
        let mut next = cfg.clone();

        let entry = IgnoredPathEntry {
            normalized_path: normalized_path.clone(),
            display_path,
            volume,
            note: sanitized_note,
            created_at_ms: now_ms,
        };

        if let Some(existing) = next
            .ignored_paths
            .iter_mut()
            .find(|item| item.normalized_path == normalized_path)
        {
            *existing = entry.clone();
        } else {
            if next.ignored_paths.len() >= MAX_IGNORED_PATHS {
                return Err(CommandError::new(
                    "ignored_paths_limit_reached",
                    format!(
                        "忽略列表已达到上限（最多 {MAX_IGNORED_PATHS} 项），请先恢复部分旧条目后再添加"
                    ),
                ));
            }
            next.ignored_paths.push(entry.clone());
        }

        save_config(&self.data_dir.config_path(), &next)
            .map_err(|err| CommandError::new("internal_error", err))?;
        *cfg = next;
        Ok(entry)
    }

    /// Removes a path from `<data_dir>/config.json`'s `ignored_paths` list (Spec 05 §3.3).
    ///
    /// Idempotently returns `Ok(false)` if the path was not present.
    pub fn remove_ignored_path(&self, path: &str) -> Result<bool, CommandError> {
        let norm = normalize_path_for_hash(path.trim().trim_matches('"').trim());
        if norm.is_empty() {
            return Ok(false);
        }

        let mut cfg = self
            .config
            .write()
            .map_err(|_| CommandError::new("internal_error", "config lock poisoned"))?;
        let before = cfg.ignored_paths.len();
        if !cfg
            .ignored_paths
            .iter()
            .any(|item| item.normalized_path == norm)
        {
            return Ok(false);
        }

        let mut next = cfg.clone();
        next.ignored_paths
            .retain(|item| item.normalized_path != norm);
        let removed = next.ignored_paths.len() != before;
        if removed {
            save_config(&self.data_dir.config_path(), &next)
                .map_err(|err| CommandError::new("internal_error", err))?;
            *cfg = next;
        }
        Ok(removed)
    }

    /// Returns resolved user preferences (including smart default clean mode for `volume`).
    pub fn get_user_preferences(
        &self,
        volume: Option<&str>,
    ) -> Result<UserPreferencesDto, CommandError> {
        let volumes = list_local_volumes();
        self.get_user_preferences_with_volumes(volume, &volumes)
    }

    /// Deterministic user preferences query accepting an explicit local volume list (used by tests).
    pub fn get_user_preferences_with_volumes(
        &self,
        volume: Option<&str>,
        volumes: &[VolumeDriveInfo],
    ) -> Result<UserPreferencesDto, CommandError> {
        let target_vol = match volume.map(str::trim).filter(|s| !s.is_empty()) {
            Some(v) => normalize_volume(v)
                .map_err(|err| CommandError::new("invalid_request", err.to_string()))?,
            None => select_default_volume(volumes),
        };
        let cfg = self
            .config
            .read()
            .map_err(|_| CommandError::new("internal_error", "config lock poisoned"))?;
        Ok(cfg.preferences.to_dto(&target_vol, volumes))
    }

    /// Partially updates and atomically persists user cleanup/migration/auto-snapshot preferences
    /// in `<data_dir>/config.json` (Spec 05 §3.1–§3.2).
    pub fn update_user_preferences(
        &self,
        req: &UpdateUserPreferencesRequest,
    ) -> Result<UserPreferencesDto, CommandError> {
        let volumes = list_local_volumes();
        self.update_user_preferences_with_volumes(req, &volumes)
    }

    /// Deterministic preference updater accepting an explicit local volume list (used by tests).
    pub fn update_user_preferences_with_volumes(
        &self,
        req: &UpdateUserPreferencesRequest,
        volumes: &[VolumeDriveInfo],
    ) -> Result<UserPreferencesDto, CommandError> {
        let target_vol = match req
            .volume
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(v) => normalize_volume(v)
                .map_err(|err| CommandError::new("invalid_request", err.to_string()))?,
            None => select_default_volume(volumes),
        };

        let mut cfg = self
            .config
            .write()
            .map_err(|_| CommandError::new("internal_error", "config lock poisoned"))?;
        let mut next = cfg.clone();

        if let Some(opt_clean_mode) = req.default_clean_mode {
            next.preferences.default_clean_mode = opt_clean_mode;
        }
        if let Some(policy) = req.default_quarantine_policy {
            next.preferences.default_quarantine_policy = policy;
        }
        if let Some(ref opt_drive) = req.default_migrate_drive {
            next.preferences.default_migrate_drive = match opt_drive
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                None => None,
                Some(raw) => Some(normalize_volume(raw).map_err(|err| {
                    CommandError::new(
                        "invalid_request",
                        format!("无效的默认搬家目标盘符 '{raw}': {err}"),
                    )
                })?),
            };
        }
        if let Some(enabled) = req.auto_snapshot_enabled {
            next.preferences.auto_snapshot_enabled = enabled;
        }
        if let Some(hours) = req.auto_snapshot_interval_hours {
            next.preferences.auto_snapshot_interval_hours = hours.clamp(
                MIN_AUTO_SNAPSHOT_INTERVAL_HOURS,
                MAX_AUTO_SNAPSHOT_INTERVAL_HOURS,
            );
        }
        if let Some(max_unpinned) = req.auto_snapshot_max_unpinned_per_volume {
            next.preferences.auto_snapshot_max_unpinned_per_volume = max_unpinned.clamp(
                MIN_AUTO_SNAPSHOT_MAX_UNPINNED,
                MAX_AUTO_SNAPSHOT_MAX_UNPINNED,
            );
        }
        if let Some(scan_mode) = req.default_scan_mode {
            next.preferences.default_scan_mode = scan_mode;
        }
        if let Some(auto_scan) = req.auto_scan_on_startup {
            next.preferences.auto_scan_on_startup = auto_scan;
        }
        if let Some(notify_enabled) = req.desktop_notifications_enabled {
            next.preferences.desktop_notifications_enabled = notify_enabled;
        }
        if let Some(notify_bg) = req.notify_only_when_background {
            next.preferences.notify_only_when_background = notify_bg;
        }
        if let Some(remember_bounds) = req.remember_window_bounds {
            next.preferences.remember_window_bounds = remember_bounds;
        }
        if let Some(opt_bounds) = req.window_bounds {
            next.preferences.window_bounds = opt_bounds.map(|b| b.sanitized());
        }
        if let Some(poll_secs) = req.sentinel_poll_interval_secs {
            next.preferences.sentinel_poll_interval_secs = poll_secs.clamp(
                MIN_SENTINEL_POLL_INTERVAL_SECS,
                MAX_SENTINEL_POLL_INTERVAL_SECS,
            );
        }
        if let Some(minimize_tray) = req.minimize_to_tray_on_close {
            next.preferences.minimize_to_tray_on_close = minimize_tray;
        }
        if let Some(surge_toast) = req.surge_alert_toast_enabled {
            next.preferences.surge_alert_toast_enabled = surge_toast;
        }
        if let Some(surge_10m) = req.surge_10m_threshold_mb {
            next.preferences.surge_10m_threshold_mb =
                surge_10m.clamp(MIN_SURGE_10M_THRESHOLD_MB, MAX_SURGE_10M_THRESHOLD_MB);
        }
        if let Some(surge_1h) = req.surge_1h_threshold_mb {
            next.preferences.surge_1h_threshold_mb =
                surge_1h.clamp(MIN_SURGE_1H_THRESHOLD_MB, MAX_SURGE_1H_THRESHOLD_MB);
        }
        if let Some(auto_check) = req.update_auto_check_enabled {
            next.preferences.update_auto_check_enabled = auto_check;
        }
        if let Some(include_pre) = req.update_include_prerelease {
            next.preferences.update_include_prerelease = include_pre;
        }
        if let Some(ref opt_skip) = req.update_skipped_version {
            next.preferences.update_skipped_version = opt_skip
                .as_deref()
                .and_then(crate::updater::normalize_semver_string);
        }

        next.preferences = next.preferences.sanitized();
        save_config(&self.data_dir.config_path(), &next)
            .map_err(|err| CommandError::new("internal_error", err))?;
        let dto = next.preferences.to_dto(&target_vol, volumes);
        *cfg = next;
        Ok(dto)
    }

    /// Enumerates all local volumes directly under normal user privilege (no UAC).
    pub fn list_volumes(&self) -> Vec<VolumeDriveInfo> {
        list_local_volumes()
    }

    /// Queries the current privileged backend status without triggering UAC.
    pub fn get_helper_status(&self) -> HelperStatus {
        self.backend.status()
    }

    /// Checks GitHub Releases for a newer DiskPulse version.
    pub fn check_app_updates(
        &self,
        req: &crate::updater::AppUpdateCheckRequest,
    ) -> crate::updater::AppUpdateCheckResultDto {
        let prefs = self.user_preferences_config();
        let include_prerelease = req
            .include_prerelease
            .unwrap_or(prefs.update_include_prerelease);
        self.updater.check_for_updates(
            req.force,
            include_prerelease,
            prefs.update_skipped_version.as_deref(),
        )
    }

    /// Returns the last cached update check status (if any).
    pub fn get_app_update_status(&self) -> Option<crate::updater::AppUpdateCheckResultDto> {
        let prefs = self.user_preferences_config();
        self.updater
            .get_cached_status(prefs.update_skipped_version.as_deref())
    }

    /// Returns the live download / verification / install state snapshot.
    pub fn get_app_update_download_state(&self) -> crate::updater::AppUpdateDownloadStateDto {
        self.updater.get_download_state()
    }

    /// Downloads and strictly SHA-256 verifies the latest portable release archive.
    pub fn download_app_update<F>(
        &self,
        emit_progress: F,
    ) -> crate::updater::AppUpdateDownloadStateDto
    where
        F: FnMut(&crate::updater::AppUpdateDownloadStateDto),
    {
        let prefs = self.user_preferences_config();
        self.updater.download_latest_update(
            prefs.update_include_prerelease,
            prefs.update_skipped_version.as_deref(),
            emit_progress,
        )
    }

    /// Cancels an active update download if one is running.
    pub fn cancel_app_update_download(&self) -> crate::updater::AppUpdateDownloadStateDto {
        self.updater.cancel_download()
    }

    /// Validates pre-conditions (including sentinel service & active tasks) and launches the
    /// detached portable self-update helper.
    pub fn prepare_and_launch_app_update(
        &self,
        req: &crate::updater::AppUpdateInstallRequest,
    ) -> crate::updater::AppUpdateInstallResultDto {
        let sentinel_running = self.backend.backend_kind() == BackendKind::WindowsService
            || self.get_sentinel_status().running;
        let has_active_tasks = self
            .active_tasks
            .lock()
            .map(|g| !g.is_empty())
            .unwrap_or(false);
        self.updater.prepare_and_launch_install(
            sentinel_running,
            has_active_tasks,
            req.confirmed_active_tasks,
        )
    }

    /// Opens an allowlisted GitHub repository or Releases URL in the default browser.
    pub fn open_external_url(&self, url: &str) -> Result<(), CommandError> {
        let (owner, repo) = self.updater.repo_slug();
        crate::updater::open_github_release_url(url, owner, repo)
    }

    /// Immediately sends `Shutdown` to release administrator privileges while preserving all
    /// in-memory volume scan caches for uninterrupted UI exploration.
    pub fn release_helper(&self) -> Result<HelperStatus, CommandError> {
        self.backend.shutdown().map_err(CommandError::from_ipc)?;
        Ok(self.backend.status())
    }

    /// Executes a single-volume scan (via on-demand Helper `$MFT` when `prefer_mft == true`, or
    /// directly in normal-privilege fallback walk mode when `prefer_mft == false`), runs Layer 1
    /// rule/fingerprint/orphan classification locally, caches the tree in UI memory, and
    /// optionally persists a pruned snapshot to SQLite.
    ///
    /// Preserves V1 semantics (`apply_auto_baseline == false`); UI scans should call
    /// [`Self::scan_volume_with_baseline`] with `apply_auto_baseline = true`.
    pub fn scan_volume(
        &self,
        volume: &str,
        prefer_mft: bool,
        auto_save_snapshot: bool,
        snapshot_label: Option<String>,
    ) -> Result<ScanSessionDto, CommandError> {
        self.scan_volume_with_baseline(
            volume,
            prefer_mft,
            auto_save_snapshot,
            snapshot_label,
            false,
        )
    }

    /// Executes a single-volume scan with optional V1.3 automatic baseline snapshot policy
    /// evaluation (`apply_auto_baseline`, Spec 05 §4.1).
    pub fn scan_volume_with_baseline(
        &self,
        volume: &str,
        prefer_mft: bool,
        auto_save_snapshot: bool,
        snapshot_label: Option<String>,
        apply_auto_baseline: bool,
    ) -> Result<ScanSessionDto, CommandError> {
        self.scan_volume_with_progress_and_cancel(
            volume,
            prefer_mft,
            auto_save_snapshot,
            snapshot_label,
            apply_auto_baseline,
            None,
            |_| {},
        )
    }

    /// Executes a single-volume scan with streaming throttled progress events (`operation-progress`)
    /// and cooperative cancellation via `active_tasks` / `CancelToken` (Spec 05 §5).
    #[allow(clippy::too_many_arguments)]
    pub fn scan_volume_with_progress_and_cancel<F>(
        &self,
        volume: &str,
        prefer_mft: bool,
        auto_save_snapshot: bool,
        snapshot_label: Option<String>,
        apply_auto_baseline: bool,
        task_id: Option<String>,
        on_progress: F,
    ) -> Result<ScanSessionDto, CommandError>
    where
        F: FnMut(OperationProgressEventDto),
    {
        let inventory = InstalledSoftwareInventory::collect_local();
        self.scan_volume_with_inventory_baseline_progress_and_cancel(
            volume,
            prefer_mft,
            auto_save_snapshot,
            snapshot_label,
            apply_auto_baseline,
            task_id,
            &inventory,
            on_progress,
        )
    }

    /// Deterministic scan entry point accepting an explicit [`InstalledSoftwareInventory`] for
    /// unit/integration testing without touching host registry hives.
    pub fn scan_volume_with_inventory(
        &self,
        volume: &str,
        prefer_mft: bool,
        auto_save_snapshot: bool,
        snapshot_label: Option<String>,
        inventory: &InstalledSoftwareInventory,
    ) -> Result<ScanSessionDto, CommandError> {
        self.scan_volume_with_inventory_and_baseline(
            volume,
            prefer_mft,
            auto_save_snapshot,
            snapshot_label,
            false,
            inventory,
        )
    }

    /// Deterministic scan entry point accepting both an explicit [`InstalledSoftwareInventory`]
    /// and the V1.3 `apply_auto_baseline` switch (Spec 05 §4.1).
    pub fn scan_volume_with_inventory_and_baseline(
        &self,
        volume: &str,
        prefer_mft: bool,
        auto_save_snapshot: bool,
        snapshot_label: Option<String>,
        apply_auto_baseline: bool,
        inventory: &InstalledSoftwareInventory,
    ) -> Result<ScanSessionDto, CommandError> {
        self.scan_volume_with_inventory_baseline_progress_and_cancel(
            volume,
            prefer_mft,
            auto_save_snapshot,
            snapshot_label,
            apply_auto_baseline,
            None,
            inventory,
            |_| {},
        )
    }

    /// Deterministic scan entry point accepting explicit inventory, auto-baseline switch,
    /// optional `task_id` for cancellation, and streaming progress callback (Spec 05 §5).
    #[allow(clippy::too_many_arguments)]
    pub fn scan_volume_with_inventory_baseline_progress_and_cancel<F>(
        &self,
        volume: &str,
        prefer_mft: bool,
        auto_save_snapshot: bool,
        snapshot_label: Option<String>,
        apply_auto_baseline: bool,
        task_id: Option<String>,
        inventory: &InstalledSoftwareInventory,
        mut on_progress: F,
    ) -> Result<ScanSessionDto, CommandError>
    where
        F: FnMut(OperationProgressEventDto),
    {
        let canonical = normalize_volume(volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;
        let (resolved_task_id, cancel, _task_guard) =
            self.register_active_task(task_id.as_deref(), "scan")?;
        let mut throttler = ProgressThrottler::new();
        let target_label = format!("{canonical}\\");

        let emit_event = |throttler: &mut ProgressThrottler,
                          cb: &mut F,
                          phase: &str,
                          phase_label: String,
                          files_done: u64,
                          files_total: Option<u64>,
                          bytes_done: u64,
                          bytes_total: Option<u64>,
                          percent: Option<u8>,
                          cancellable: bool,
                          current_item: Option<String>| {
            let ev = OperationProgressEventDto {
                task_id: resolved_task_id.clone(),
                operation_kind: "scan_volume".to_string(),
                target_label: target_label.clone(),
                phase: phase.to_string(),
                phase_label,
                files_done,
                files_total,
                bytes_done,
                bytes_total,
                percent,
                cancellable,
                current_item,
                elapsed_ms: throttler.elapsed_ms(),
            };
            throttler.emit_if_allowed(ev, cb);
        };

        let result: Result<ScanSessionDto, CommandError> = (|| {
            if cancel.is_cancelled() {
                return Err(CommandError::new("operation_cancelled", "卷扫描已取消"));
            }

            let (summary, tree, fallback_reason) = if prefer_mft {
                emit_event(
                    &mut throttler,
                    &mut on_progress,
                    "launching_helper",
                    format!("正在连接特权扫描助手以读取 {canonical} $MFT"),
                    0,
                    None,
                    0,
                    None,
                    None,
                    true,
                    Some(target_label.clone()),
                );

                let mut ipc_req = ScanVolumeIpcRequest::new(&canonical);
                ipc_req.stream_progress = true;
                let output = self
                    .backend
                    .scan_volume_with_progress(
                        &self.user_context,
                        &ipc_req,
                        Some(&cancel),
                        &mut |ipc_ev| {
                            emit_event(
                                &mut throttler,
                                &mut on_progress,
                                &ipc_ev.phase,
                                ipc_ev.phase_label,
                                ipc_ev.files_done,
                                ipc_ev.files_total,
                                ipc_ev.bytes_done,
                                ipc_ev.bytes_total,
                                ipc_ev.percent,
                                ipc_ev.cancellable,
                                ipc_ev.current_item,
                            );
                        },
                    )
                    .map_err(CommandError::from_ipc)?;

                if cancel.is_cancelled() {
                    return Err(CommandError::new("operation_cancelled", "卷扫描已取消"));
                }

                let tree = decode_tree_binary(&output.binary_tree_payload).map_err(|err| {
                    CommandError::with_detail(
                        "scan_failed",
                        "failed to decode BinaryTreeV1 payload from Helper",
                        err.to_string(),
                    )
                })?;
                (output.meta.summary, tree, output.meta.fallback_reason)
            } else {
                let scan_opts = ScanOptions {
                    allow_fallback: true,
                    force_fallback: true,
                    ..ScanOptions::default()
                };
                let reconcile_opts = ReconcileOptions {
                    query_vss: false,
                    ..ReconcileOptions::default()
                };
                let reconciled = scan_and_reconcile_volume_with_progress_and_cancel(
                    &canonical,
                    &scan_opts,
                    &reconcile_opts,
                    Some(&cancel),
                    &mut |sp| {
                        emit_event(
                            &mut throttler,
                            &mut on_progress,
                            &sp.phase,
                            sp.phase_label,
                            sp.files_done,
                            sp.files_total,
                            sp.bytes_done,
                            sp.bytes_total,
                            sp.percent,
                            true,
                            sp.current_item,
                        );
                    },
                )
                .map_err(|err| match err {
                    MftError::Cancelled => CommandError::new("operation_cancelled", "卷扫描已取消"),
                    other => CommandError::with_detail(
                        "scan_failed",
                        format!("普通权限降级扫描 {canonical} 失败"),
                        other.to_string(),
                    ),
                })?;
                let reason = reconciled
                    .scan
                    .fallback_reason
                    .or_else(|| Some("用户主动选择普通权限降级扫描（免 UAC）".to_string()));
                (reconciled.summary, reconciled.scan.tree, reason)
            };

            if cancel.is_cancelled() {
                return Err(CommandError::new("operation_cancelled", "卷扫描已取消"));
            }

            let stats = *tree.stats();
            emit_event(
                &mut throttler,
                &mut on_progress,
                "classifying",
                format!("正在运行规则库与软件归属分析 ({canonical})"),
                stats.total_files,
                Some(stats.total_files),
                stats.file_allocated,
                Some(stats.file_allocated),
                Some(92),
                true,
                Some(target_label.clone()),
            );

            self.ingest_scan_result_with_baseline_and_cancel(
                canonical.clone(),
                summary,
                tree,
                fallback_reason,
                auto_save_snapshot,
                apply_auto_baseline,
                snapshot_label,
                inventory,
                Some(&cancel),
            )
        })();

        match &result {
            Ok(session) => {
                emit_event(
                    &mut throttler,
                    &mut on_progress,
                    "done",
                    format!("{canonical} 扫描完成"),
                    session.tree_stats.total_files,
                    Some(session.tree_stats.total_files),
                    session.tree_stats.file_allocated,
                    Some(session.tree_stats.file_allocated),
                    Some(100),
                    false,
                    None,
                );
            }
            Err(err) if err.code == "operation_cancelled" => {
                emit_event(
                    &mut throttler,
                    &mut on_progress,
                    "cancelled",
                    format!("{canonical} 扫描已取消，保留原扫描状态"),
                    0,
                    None,
                    0,
                    None,
                    None,
                    false,
                    None,
                );
            }
            Err(err) => {
                emit_event(
                    &mut throttler,
                    &mut on_progress,
                    "failed",
                    err.message.clone(),
                    0,
                    None,
                    0,
                    None,
                    None,
                    false,
                    None,
                );
            }
        }

        result
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn ingest_scan_result(
        &self,
        canonical_volume: String,
        summary: VolumeSummary,
        tree: DirectoryTree,
        fallback_reason: Option<String>,
        auto_save_snapshot: bool,
        snapshot_label: Option<String>,
        inventory: &InstalledSoftwareInventory,
    ) -> Result<ScanSessionDto, CommandError> {
        self.ingest_scan_result_with_baseline(
            canonical_volume,
            summary,
            tree,
            fallback_reason,
            auto_save_snapshot,
            false,
            snapshot_label,
            inventory,
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn ingest_scan_result_with_baseline(
        &self,
        canonical_volume: String,
        summary: VolumeSummary,
        tree: DirectoryTree,
        fallback_reason: Option<String>,
        auto_save_snapshot: bool,
        apply_auto_baseline: bool,
        snapshot_label: Option<String>,
        inventory: &InstalledSoftwareInventory,
    ) -> Result<ScanSessionDto, CommandError> {
        self.ingest_scan_result_with_baseline_and_cancel(
            canonical_volume,
            summary,
            tree,
            fallback_reason,
            auto_save_snapshot,
            apply_auto_baseline,
            snapshot_label,
            inventory,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn ingest_scan_result_with_baseline_and_cancel(
        &self,
        canonical_volume: String,
        summary: VolumeSummary,
        tree: DirectoryTree,
        fallback_reason: Option<String>,
        auto_save_snapshot: bool,
        apply_auto_baseline: bool,
        snapshot_label: Option<String>,
        inventory: &InstalledSoftwareInventory,
        cancel: Option<&CancelToken>,
    ) -> Result<ScanSessionDto, CommandError> {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(CommandError::new("operation_cancelled", "卷扫描已取消"));
        }
        let dir_hash_index = build_dir_hash_index(&tree);
        if !inventory.is_empty() {
            if let Ok(mut inv_guard) = self.last_inventory.write() {
                *inv_guard = Some(inventory.clone());
            }
        }
        let software_index = Arc::new(SoftwareAttributionIndex::build(inventory));
        let (classification, indices, attributions_by_node) = {
            let engine = self
                .rule_engine
                .read()
                .map_err(|_| CommandError::new("internal_error", "rule_engine lock poisoned"))?;
            let cls =
                engine.classify_tree_with_inventory(&tree, inventory, &OrphanConfig::default());
            let indices = build_classification_indices(&tree, &cls, &engine);
            let attrs =
                software_index.attribute_tree(&tree, engine.env(), engine.blacklist(), Some(&cls));
            (cls, indices, attrs)
        };
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(CommandError::new("operation_cancelled", "卷扫描已取消"));
        }
        let classification_counts = count_classifications(&classification);
        let tree_stats = *tree.stats();

        let auto_policy = self.user_preferences_config().to_auto_baseline_policy();
        let explicit_label = snapshot_label
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let (saved_snapshot, pruned_auto_snapshot_count) = if auto_save_snapshot {
            let label = explicit_label.unwrap_or_else(|| format!("自动扫描 ({canonical_volume})"));
            let id_ts = current_epoch_ms().max(summary.scanned_at);
            let snap_created_at = if summary.scanned_at > 0 {
                summary.scanned_at
            } else {
                id_ts
            };
            let mut meta = SnapshotMeta::from_volume_summary(
                generate_snapshot_id(id_ts),
                SnapshotTrigger::AutoScan,
                label,
                &summary,
            );
            meta.created_at = snap_created_at;
            meta.is_pinned = false;

            let mut store = self
                .snapshot_store
                .lock()
                .map_err(|_| CommandError::new("internal_error", "snapshot_store lock poisoned"))?;
            // P1-07: Check cancellation AFTER acquiring snapshot_store lock and BEFORE entering
            // the atomic SQLite commit point so waiting on DB lock remains cleanly cancellable.
            if cancel.is_some_and(CancelToken::is_cancelled) {
                return Err(CommandError::new("operation_cancelled", "卷扫描已取消"));
            }
            let keep_unpinned = auto_policy
                .enabled
                .then_some(auto_policy.max_unpinned_per_volume);
            let (report, retention) = store
                .save_directory_tree_and_prune(meta, &tree, &PruneOptions::default(), keep_unpinned)
                .map_err(CommandError::from_snapshot)?;
            (
                Some(SaveSnapshotReportDto::from(report)),
                retention.deleted_snapshot_ids.len(),
            )
        } else if apply_auto_baseline && auto_policy.enabled {
            let mut store = self
                .snapshot_store
                .lock()
                .map_err(|_| CommandError::new("internal_error", "snapshot_store lock poisoned"))?;
            if cancel.is_some_and(CancelToken::is_cancelled) {
                return Err(CommandError::new("operation_cancelled", "卷扫描已取消"));
            }
            let existing = store
                .list_snapshots(Some(&canonical_volume))
                .map_err(CommandError::from_snapshot)?;
            let id_ts = current_epoch_ms().max(summary.scanned_at);
            let snap_created_at = if summary.scanned_at > 0 {
                summary.scanned_at
            } else {
                id_ts
            };
            let decision = evaluate_auto_baseline(&auto_policy, &existing, snap_created_at);
            if decision.should_save() {
                let label = explicit_label.unwrap_or_else(|| {
                    let formatted_hm = store.format_local_timestamp_hm(snap_created_at);
                    format_auto_baseline_label(decision, &formatted_hm)
                        .unwrap_or_else(|| format!("自动基线 ({formatted_hm})"))
                });
                let mut meta = SnapshotMeta::from_volume_summary(
                    generate_snapshot_id(id_ts),
                    SnapshotTrigger::AutoScan,
                    label,
                    &summary,
                );
                meta.created_at = snap_created_at;
                meta.is_pinned = false;

                let (report, retention) = store
                    .save_directory_tree_and_prune(
                        meta,
                        &tree,
                        &PruneOptions::default(),
                        Some(auto_policy.max_unpinned_per_volume),
                    )
                    .map_err(CommandError::from_snapshot)?;
                (
                    Some(SaveSnapshotReportDto::from(report)),
                    retention.deleted_snapshot_ids.len(),
                )
            } else {
                (None, 0)
            }
        } else {
            (None, 0)
        };
        let auto_snapshot_id = saved_snapshot.as_ref().map(|s| s.meta.id.clone());
        if saved_snapshot.is_some() || pruned_auto_snapshot_count > 0 {
            self.bump_snapshot_revision_and_clear_diff_cache();
        }

        // P1-07: Once SQLite has committed the new snapshot (and any retention pruning), we have
        // crossed the point-of-no-return: do NOT return `operation_cancelled` after durable DB
        // mutation, or UI/cache would diverge from persisted snapshots. Only honor late cancel
        // when no snapshot mutation was committed.
        if saved_snapshot.is_none() && cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(CommandError::new("operation_cancelled", "卷扫描已取消"));
        }

        let mut published_to_cache = false;
        {
            let mut cache = self
                .cached_scans
                .write()
                .map_err(|_| CommandError::new("internal_error", "cached_scans lock poisoned"))?;
            let newer_already_cached = cache
                .get(&canonical_volume)
                .is_some_and(|existing| existing.summary.scanned_at > summary.scanned_at);
            if !newer_already_cached {
                let scan_generation = self.next_scan_generation();
                cache.insert(
                    canonical_volume,
                    CachedVolumeScan {
                        summary: summary.clone(),
                        tree,
                        dir_hash_index,
                        classification: Some(classification),
                        class_by_node: indices.class_by_node,
                        class_by_norm_path: indices.class_by_norm_path,
                        risk_ancestor_mask: indices.risk_ancestor_mask,
                        subtree_summaries: indices.subtree_summaries,
                        software_index,
                        attributions_by_node,
                        fallback_reason: fallback_reason.clone(),
                        auto_snapshot_id,
                        scan_generation,
                    },
                );
                published_to_cache = true;
            }
        }
        if published_to_cache {
            if let Ok(mut diff_guard) = self.diff_cache.write() {
                *diff_guard = None;
            }
        }

        Ok(ScanSessionDto {
            summary,
            tree_stats,
            fallback_reason,
            saved_snapshot,
            pruned_auto_snapshot_count,
            classification_counts,
            helper_status: self.backend.status(),
        })
    }

    /// Lists stored snapshots (newest-first), optionally filtered to a single volume.
    pub fn list_snapshots(&self, volume: Option<&str>) -> Result<Vec<SnapshotMeta>, CommandError> {
        let store = self
            .snapshot_store
            .lock()
            .map_err(|_| CommandError::new("internal_error", "snapshot_store lock poisoned"))?;
        store
            .list_snapshots(volume)
            .map_err(CommandError::from_snapshot)
    }

    /// Creates a manual pruned snapshot from the in-memory cached scan for `volume`.
    pub fn create_snapshot(
        &self,
        volume: &str,
        label: &str,
        is_pinned: bool,
    ) -> Result<SaveSnapshotReportDto, CommandError> {
        let canonical = normalize_volume(volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;
        let trimmed_label = label.trim();
        let effective_label = if trimmed_label.is_empty() {
            format!("手动快照 ({canonical})")
        } else {
            trimmed_label.to_string()
        };

        let cache = self
            .cached_scans
            .read()
            .map_err(|_| CommandError::new("internal_error", "cached_scans lock poisoned"))?;
        let Some(cached) = cache.get(&canonical) else {
            return Err(CommandError::new(
                "not_scanned",
                format!("卷 {canonical} 尚未在当前会话扫描，请先执行扫描后再拍快照"),
            ));
        };

        let now_ms = current_epoch_ms().max(cached.summary.scanned_at);
        let mut meta = SnapshotMeta::from_volume_summary(
            generate_snapshot_id(now_ms),
            SnapshotTrigger::Manual,
            effective_label,
            &cached.summary,
        );
        meta.created_at = now_ms;
        meta.is_pinned = is_pinned;

        let mut store = self
            .snapshot_store
            .lock()
            .map_err(|_| CommandError::new("internal_error", "snapshot_store lock poisoned"))?;
        let report = store
            .save_directory_tree(meta, &cached.tree, &PruneOptions::default())
            .map_err(CommandError::from_snapshot)?;
        drop(store);
        self.bump_snapshot_revision_and_clear_diff_cache();
        Ok(SaveSnapshotReportDto::from(report))
    }

    /// Renames a stored snapshot's human-readable label.
    pub fn rename_snapshot(&self, id: &str, label: &str) -> Result<SnapshotMeta, CommandError> {
        let trimmed = label.trim();
        if trimmed.is_empty() {
            return Err(CommandError::new("invalid_request", "快照标签不能为空"));
        }
        let mut store = self
            .snapshot_store
            .lock()
            .map_err(|_| CommandError::new("internal_error", "snapshot_store lock poisoned"))?;
        store
            .rename_label(id, trimmed)
            .map_err(CommandError::from_snapshot)
    }

    /// Toggles pin protection on a stored snapshot.
    pub fn set_snapshot_pinned(
        &self,
        id: &str,
        is_pinned: bool,
    ) -> Result<SnapshotMeta, CommandError> {
        let mut store = self
            .snapshot_store
            .lock()
            .map_err(|_| CommandError::new("internal_error", "snapshot_store lock poisoned"))?;
        store
            .set_pinned(id, is_pinned)
            .map_err(CommandError::from_snapshot)
    }

    /// Deletes a stored snapshot unless it is pinned and `force_if_pinned` is `false`.
    pub fn delete_snapshot(&self, id: &str, force_if_pinned: bool) -> Result<bool, CommandError> {
        let mut store = self
            .snapshot_store
            .lock()
            .map_err(|_| CommandError::new("internal_error", "snapshot_store lock poisoned"))?;
        let deleted = store
            .delete_snapshot(id, force_if_pinned)
            .map_err(CommandError::from_snapshot)?;
        if deleted {
            self.bump_snapshot_revision_and_clear_diff_cache();
        }
        Ok(deleted)
    }

    /// Builds the Home Radar overview payload (`HomeOverviewDto`) for a single volume.
    pub fn get_home_overview(
        &self,
        volume: &str,
        base_snapshot_id: Option<&str>,
    ) -> Result<HomeOverviewDto, CommandError> {
        let volumes = list_local_volumes();
        self.build_home_overview_with_volumes(volume, base_snapshot_id, &volumes)
    }

    /// Deterministic Home Radar builder accepting an explicit volume list (used by tests).
    pub fn build_home_overview_with_volumes(
        &self,
        volume: &str,
        base_snapshot_id: Option<&str>,
        volumes: &[VolumeDriveInfo],
    ) -> Result<HomeOverviewDto, CommandError> {
        let canonical = normalize_volume(volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;
        let drive_info = volumes
            .iter()
            .find(|v| v.volume.eq_ignore_ascii_case(&canonical))
            .cloned();

        let cache = self
            .cached_scans
            .read()
            .map_err(|_| CommandError::new("internal_error", "cached_scans lock poisoned"))?;
        let cached = cache.get(&canonical);

        // Acquire `snapshot_store`, finish all SQLite reads/diffs, and release it BEFORE
        // acquiring `rule_engine`. Keeping `snapshot_store` and `rule_engine` strictly non-overlapping
        // eliminates the 3-thread AB-BA deadlock with `explorer.rs` and `reload_rules_and_reclassify`.
        let (
            snapshots,
            active_base_snapshot_id,
            trend_points,
            delta_vs_base,
            raw_diff_nodes,
            is_snapshot_preview,
            preview_snapshot,
            preview_top_dirs,
        ) = {
            let store = self
                .snapshot_store
                .lock()
                .map_err(|_| CommandError::new("internal_error", "snapshot_store lock poisoned"))?;
            let snapshots = store
                .list_snapshots(Some(&canonical))
                .map_err(CommandError::from_snapshot)?;

            let active_base = select_active_base_snapshot(
                &snapshots,
                base_snapshot_id,
                cached.map(|c| &c.summary),
                cached.and_then(|c| c.auto_snapshot_id.as_deref()),
            );
            let active_base_snapshot_id = active_base.map(|s| s.id.clone());

            let trend_points = build_trend_points(
                &snapshots,
                cached.map(|c| &c.summary),
                cached.and_then(|c| c.auto_snapshot_id.as_deref()),
            );

            let (delta_vs_base, raw_diff_nodes) = match (active_base, cached) {
                (Some(base), Some(live)) => {
                    let delta = HomeDeltaDto {
                        base_snapshot_id: base.id.clone(),
                        base_label: base.label.clone(),
                        base_created_at: base.created_at,
                        delta_total_used: signed_delta(live.summary.total_used, base.total_used),
                        delta_file_allocated: signed_delta(
                            live.summary.file_allocated,
                            base.file_allocated,
                        ),
                        delta_ghost_bytes: signed_delta(live.summary.ghost_bytes, base.ghost_bytes),
                    };

                    let diff_opts = DiffOptions {
                        noise_threshold_bytes: DEFAULT_DIFF_NOISE_THRESHOLD_BYTES,
                        include_unchanged: false,
                        preserve_ancestor_dirs: false,
                        resolve_full_paths: true,
                        sort_mode: DiffSortMode::DeltaDesc,
                        limit: Some(64),
                    };
                    let nodes = store
                        .diff_snapshot_with_tree(
                            &base.id,
                            &live.summary,
                            &live.tree,
                            &PruneOptions::default(),
                            &diff_opts,
                        )
                        .map(|d| d.nodes)
                        .unwrap_or_default();
                    (Some(delta), nodes)
                }
                (Some(base), None) => {
                    if let Some(latest) = snapshots.first().filter(|s| s.id != base.id) {
                        let delta = HomeDeltaDto {
                            base_snapshot_id: base.id.clone(),
                            base_label: base.label.clone(),
                            base_created_at: base.created_at,
                            delta_total_used: signed_delta(latest.total_used, base.total_used),
                            delta_file_allocated: signed_delta(
                                latest.file_allocated,
                                base.file_allocated,
                            ),
                            delta_ghost_bytes: signed_delta(latest.ghost_bytes, base.ghost_bytes),
                        };
                        let diff_opts = DiffOptions {
                            noise_threshold_bytes: DEFAULT_DIFF_NOISE_THRESHOLD_BYTES,
                            include_unchanged: false,
                            preserve_ancestor_dirs: false,
                            resolve_full_paths: true,
                            sort_mode: DiffSortMode::DeltaDesc,
                            limit: Some(64),
                        };
                        let nodes = store
                            .diff_snapshots(&base.id, &latest.id, &diff_opts)
                            .map(|d| d.nodes)
                            .unwrap_or_default();
                        (Some(delta), nodes)
                    } else {
                        (None, Vec::new())
                    }
                }
                (None, _) => (None, Vec::new()),
            };

            // Cold-start read-only snapshot preview (Spec 05 §4.2):
            // Never fabricate a live VolumeSummary when `cached` is None; surface latest snapshot
            // metadata and Top 12 root children strictly for read-only display.
            let (is_snapshot_preview, preview_snapshot, preview_top_dirs) =
                match (cached, snapshots.first()) {
                    (None, Some(latest)) => {
                        let top_dirs =
                            load_snapshot_preview_top_dirs(&store, &latest.id, &canonical);
                        (true, Some(latest.clone()), top_dirs)
                    }
                    _ => (false, None, Vec::new()),
                };

            (
                snapshots,
                active_base_snapshot_id,
                trend_points,
                delta_vs_base,
                raw_diff_nodes,
                is_snapshot_preview,
                preview_snapshot,
                preview_top_dirs,
            )
        };

        let ignored_paths = self.ignored_paths_snapshot();
        let ignored_count_on_volume = ignored_paths
            .iter()
            .filter(|entry| entry.volume.eq_ignore_ascii_case(&canonical))
            .count();

        let engine = self
            .rule_engine
            .read()
            .map_err(|_| CommandError::new("internal_error", "rule_engine lock poisoned"))?;

        let top_growth = if raw_diff_nodes.is_empty() {
            Vec::new()
        } else {
            build_top_growth_items(
                &raw_diff_nodes,
                cached.and_then(|live| live.classification.as_ref()),
                &engine,
                &ignored_paths,
            )
        };

        let (
            quick_wins,
            reclaimable_estimate_bytes,
            unknown_heavyweights_count,
            unknown_heavyweights_bytes,
        ) = if let Some(live) = cached {
            let (wins, reclaimable) = build_quick_wins_and_reclaimable(
                live.classification.as_ref(),
                &live.summary,
                &ignored_paths,
            );
            let (unk_count, unk_bytes) = compute_unknown_heavyweights(
                &live.tree,
                live.classification.as_ref(),
                &engine,
                &ignored_paths,
            );
            (wins, reclaimable, unk_count, unk_bytes)
        } else {
            (Vec::new(), 0, 0, 0)
        };

        let recycle_bin = self.query_recycle_bin(&canonical);
        let stale_downloads_hint = cached.and_then(|live| {
            compute_stale_downloads_hint(
                &live.tree,
                &live.dir_hash_index,
                &self.user_context.user_profile,
                &canonical,
                &ignored_paths,
                current_epoch_ms(),
            )
        });

        Ok(HomeOverviewDto {
            volume: canonical,
            drive_info,
            summary: cached.map(|c| c.summary.clone()),
            tree_stats: cached.map(|c| *c.tree.stats()),
            fallback_reason: cached.and_then(|c| c.fallback_reason.clone()),
            snapshots,
            active_base_snapshot_id,
            trend_points,
            delta_vs_base,
            top_growth,
            quick_wins,
            unknown_heavyweights_count,
            unknown_heavyweights_bytes,
            reclaimable_estimate_bytes,
            is_snapshot_preview,
            preview_snapshot,
            preview_top_dirs,
            ignored_count_on_volume,
            recycle_bin,
            stale_downloads_hint,
        })
    }

    /// Queries the current volume's Recycle Bin usage under normal user privilege (`SHQueryRecycleBinW`).
    pub fn query_recycle_bin(&self, canonical_volume: &str) -> Option<RecycleBinSummaryDto> {
        let querier = self
            .recycle_bin_querier
            .read()
            .ok()
            .map(|g| Arc::clone(&*g))?;
        querier.query(canonical_volume)
    }

    /// Evaluates user notification preferences and dispatches a native Windows desktop notification
    /// (Spec 06 §6.5). Never persists registry keys and suppresses notifications while focused when
    /// `notify_only_when_background` is enabled.
    pub fn send_desktop_notification_with_context(
        &self,
        hwnd: Option<isize>,
        is_window_focused: bool,
        request: &DesktopNotificationRequest,
    ) -> Result<bool, CommandError> {
        let prefs = self.user_preferences_config();
        if !DesktopNotifier::should_dispatch(&prefs, is_window_focused, request.force_when_focused)
        {
            return Ok(false);
        }
        let dedup_key = request
            .dedup_key
            .as_deref()
            .map(str::trim)
            .filter(|k| !k.is_empty());
        // Atomically reserve `dedup_key` before dispatching so concurrent foreground/background
        // callers cannot both pass the contains-check and fire duplicate toasts (REV-R3-004).
        let mut reserved_dedup_key: Option<String> = None;
        if let Some(key) = dedup_key {
            if let Ok(mut set) = self.notified_surge_alert_ids.lock() {
                if !request.force_when_focused && set.contains(key) {
                    return Ok(false);
                }
                if set.len() >= 2048 {
                    set.clear();
                }
                if set.insert(key.to_string()) {
                    reserved_dedup_key = Some(key.to_string());
                }
            }
        }
        let notifier = self
            .notifier
            .read()
            .map_err(|_| CommandError::new("internal_error", "notifier lock poisoned"))?;
        let dispatch_res = notifier.notify(hwnd.unwrap_or(0), request).map_err(|err| {
            CommandError::with_detail("notification_failed", "系统桌面通知发送失败", err)
        });
        match dispatch_res {
            Ok(true) => Ok(true),
            Ok(false) => {
                if let Some(key) = reserved_dedup_key {
                    if let Ok(mut set) = self.notified_surge_alert_ids.lock() {
                        set.remove(&key);
                    }
                }
                Ok(false)
            }
            Err(err) => {
                if let Some(key) = reserved_dedup_key {
                    if let Ok(mut set) = self.notified_surge_alert_ids.lock() {
                        set.remove(&key);
                    }
                }
                Err(err)
            }
        }
    }

    // -----------------------------------------------------------------------
    // V1.5 Windows Sentinel Service & USN Telemetry Lifecycle (Spec 07 §6.2)
    // -----------------------------------------------------------------------

    fn invalidate_router_probe(&self) {
        if let Some(ref router) = self.router {
            router.invalidate_service_probe();
        }
    }

    /// Queries V1.5 Windows Sentinel Service runtime status without triggering UAC.
    pub fn get_sentinel_status(&self) -> SentinelServiceStatusDto {
        let controller = self
            .sentinel_controller
            .read()
            .ok()
            .map(|g| Arc::clone(&*g));
        let svc_exe = controller.as_ref().and_then(|c| c.resolve_service_exe());
        let scm_res = controller
            .as_ref()
            .map(|c| c.query_scm_status())
            .unwrap_or_else(|| {
                Err(CommandError::new(
                    "internal_error",
                    "sentinel_controller lock poisoned",
                ))
            });

        let mut last_error: Option<String> = None;
        let scm = match scm_res {
            Ok(s) => s,
            Err(err) => {
                last_error = Some(err.to_string());
                diskpulse_service::ServiceRuntimeStatus {
                    service_name: SERVICE_NAME.to_string(),
                    ..Default::default()
                }
            }
        };

        let backend_kind = self.backend.backend_kind();
        let backend_status = self.backend.status();
        let pipe_connected = backend_kind == BackendKind::WindowsService;
        let running = scm.running || pipe_connected;
        let installed = scm.installed || pipe_connected;

        let mut watched_volumes: Vec<String> = Vec::new();
        let mut service_memory_working_set_bytes: Option<u64> = None;
        let mut service_uptime_ms: Option<u64> = None;

        if pipe_connected {
            match self.backend.query_usn_telemetry(&self.user_context, None) {
                Ok(snap) => {
                    watched_volumes = snap.volumes.into_iter().map(|v| v.volume).collect();
                    service_memory_working_set_bytes = Some(snap.service_memory_working_set_bytes);
                    service_uptime_ms = Some(snap.service_uptime_ms);
                }
                Err(err) => {
                    if last_error.is_none() {
                        last_error = Some(err.to_string());
                    }
                }
            }
        }
        if last_error.is_none() {
            last_error = backend_status.last_error;
        }

        SentinelServiceStatusDto {
            service_name: scm.service_name,
            installed,
            running,
            pid: scm.pid.or(backend_status.helper_pid),
            start_type: scm.start_type,
            binary_path: scm.binary_path,
            service_account: scm.service_account,
            state_label: if pipe_connected && scm.state_label == "not_installed" {
                "running".to_string()
            } else {
                scm.state_label
            },
            service_exe_available: svc_exe.is_some(),
            service_exe_path: svc_exe.map(|p| p.to_string_lossy().into_owned()),
            backend_kind,
            pipe_connected,
            watched_volumes,
            service_memory_working_set_bytes,
            service_uptime_ms,
            last_error,
        }
    }

    /// Installs and starts `DiskPulseService` via a single UAC prompt (`ShellExecuteExW("runas")`),
    /// immediately invalidates the router cache, and pushes the user's surge thresholds.
    pub fn install_sentinel_service(
        &self,
        watched_volumes: Vec<String>,
    ) -> Result<SentinelServiceStatusDto, CommandError> {
        let normalized_vols = normalize_watched_volumes(&watched_volumes)?;
        let controller = self
            .sentinel_controller
            .read()
            .map_err(|_| CommandError::new("internal_error", "sentinel_controller lock poisoned"))?
            .clone();
        let svc_exe = controller.resolve_service_exe().ok_or_else(|| {
            CommandError::new(
                "helper_not_found",
                "未在程序同级目录找到后台哨兵服务程序 DiskPulseSvc.exe",
            )
        })?;
        let ui_exe = std::env::current_exe().map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "无法获取当前桌面程序 diskpulse.exe 路径",
                err.to_string(),
            )
        })?;

        controller.install_service(
            &svc_exe,
            &self.user_context.user_sid,
            &ui_exe,
            &normalized_vols,
        )?;
        self.invalidate_router_probe();

        if self.backend.backend_kind() == BackendKind::WindowsService {
            let prefs = self.user_preferences_config();
            let ignored_prefixes: Vec<String> = self
                .ignored_paths_snapshot()
                .into_iter()
                .map(|entry| entry.display_path)
                .collect();
            let watch_req = ConfigureServiceWatchRequest {
                watched_volumes: normalized_vols,
                surge_rules: SurgeDetectionConfig {
                    enabled: true,
                    surge_10m_threshold_bytes: prefs.surge_10m_threshold_mb * 1024 * 1024,
                    surge_1h_threshold_bytes: prefs.surge_1h_threshold_mb * 1024 * 1024,
                    cooldown_secs: DEFAULT_SURGE_COOLDOWN_SECS,
                    ignored_alert_prefixes: ignored_prefixes,
                },
                enable_usn_journal_if_inactive: false,
            };
            let _ = self
                .backend
                .configure_service_watch(&self.user_context, &watch_req);
        }

        Ok(self.get_sentinel_status())
    }

    /// Stops and removes `DiskPulseService` via a single UAC prompt (`ShellExecuteExW("runas")`),
    /// optionally purging `%ProgramData%\DiskPulse\`.
    pub fn uninstall_sentinel_service(
        &self,
        purge_config: bool,
    ) -> Result<SentinelServiceStatusDto, CommandError> {
        let controller = self
            .sentinel_controller
            .read()
            .map_err(|_| CommandError::new("internal_error", "sentinel_controller lock poisoned"))?
            .clone();
        let svc_exe = controller.resolve_service_exe().ok_or_else(|| {
            CommandError::new(
                "helper_not_found",
                "未在程序同级目录找到后台哨兵服务程序 DiskPulseSvc.exe",
            )
        })?;

        controller.uninstall_service(&svc_exe, purge_config)?;
        self.invalidate_router_probe();
        let _ = self.backend.shutdown();
        if let Ok(mut notified) = self.notified_surge_alert_ids.lock() {
            notified.clear();
        }
        Ok(self.get_sentinel_status())
    }

    /// Queries live USN Change Journal rolling window telemetry and unacknowledged surge alerts
    /// without triggering UAC.
    pub fn get_usn_telemetry(
        &self,
        volume: Option<&str>,
    ) -> Result<UsnTelemetrySnapshot, CommandError> {
        let normalized_vol = match volume.map(str::trim).filter(|s| !s.is_empty()) {
            Some(v) => Some(
                normalize_volume(v)
                    .map_err(|err| CommandError::new("invalid_request", err.to_string()))?,
            ),
            None => None,
        };
        self.backend
            .query_usn_telemetry(&self.user_context, normalized_vol.as_deref())
            .map_err(CommandError::from_ipc)
    }

    /// Acknowledges one or more USN surge alerts inside the service's ring buffer.
    pub fn acknowledge_usn_alerts(&self, alert_ids: &[String]) -> Result<(), CommandError> {
        if alert_ids.is_empty() {
            return Ok(());
        }
        self.backend
            .acknowledge_usn_alerts(&self.user_context, alert_ids)
            .map_err(CommandError::from_ipc)
    }

    /// Updates monitored volumes and surge alert thresholds on the running Windows Service and
    /// persists the threshold preferences in `<data_dir>/config.json`.
    pub fn update_sentinel_watch_config(
        &self,
        watched_volumes: Vec<String>,
        surge_10m_mb: u64,
        surge_1h_mb: u64,
    ) -> Result<(), CommandError> {
        let normalized_vols = normalize_watched_volumes(&watched_volumes)?;
        let clamped_10m_mb =
            surge_10m_mb.clamp(MIN_SURGE_10M_THRESHOLD_MB, MAX_SURGE_10M_THRESHOLD_MB);
        let clamped_1h_mb = surge_1h_mb.clamp(MIN_SURGE_1H_THRESHOLD_MB, MAX_SURGE_1H_THRESHOLD_MB);
        let ignored_prefixes: Vec<String> = self
            .ignored_paths_snapshot()
            .into_iter()
            .map(|entry| entry.display_path)
            .collect();

        let req = ConfigureServiceWatchRequest {
            watched_volumes: normalized_vols,
            surge_rules: SurgeDetectionConfig {
                enabled: true,
                surge_10m_threshold_bytes: clamped_10m_mb * 1024 * 1024,
                surge_1h_threshold_bytes: clamped_1h_mb * 1024 * 1024,
                cooldown_secs: DEFAULT_SURGE_COOLDOWN_SECS,
                ignored_alert_prefixes: ignored_prefixes,
            },
            enable_usn_journal_if_inactive: false,
        };

        self.backend
            .configure_service_watch(&self.user_context, &req)
            .map_err(CommandError::from_ipc)?;

        let pref_req = UpdateUserPreferencesRequest {
            surge_10m_threshold_mb: Some(clamped_10m_mb),
            surge_1h_threshold_mb: Some(clamped_1h_mb),
            ..Default::default()
        };
        let _ = self.update_user_preferences(&pref_req)?;
        Ok(())
    }

    /// Zero-UAC `< 200ms` startup synchronization from `DiskPulseService`'s USN-reconciled live
    /// tree (`IpcCommand::GetLiveTreeSnapshot`). Never triggers UAC fallback.
    pub fn sync_from_sentinel_live_tree<F>(
        &self,
        volume: &str,
        auto_save_snapshot: bool,
        snapshot_label: Option<String>,
        apply_auto_baseline: bool,
        task_id: Option<String>,
        mut on_progress: F,
    ) -> Result<ScanSessionDto, CommandError>
    where
        F: FnMut(OperationProgressEventDto),
    {
        let inventory = InstalledSoftwareInventory::collect_local();
        self.sync_from_sentinel_live_tree_with_inventory(
            volume,
            auto_save_snapshot,
            snapshot_label,
            apply_auto_baseline,
            task_id,
            &inventory,
            &mut on_progress,
        )
    }

    /// Deterministic variant of [`Self::sync_from_sentinel_live_tree`] for tests.
    #[allow(clippy::too_many_arguments)]
    pub fn sync_from_sentinel_live_tree_with_inventory<F>(
        &self,
        volume: &str,
        auto_save_snapshot: bool,
        snapshot_label: Option<String>,
        apply_auto_baseline: bool,
        task_id: Option<String>,
        inventory: &InstalledSoftwareInventory,
        on_progress: &mut F,
    ) -> Result<ScanSessionDto, CommandError>
    where
        F: FnMut(OperationProgressEventDto),
    {
        if self.backend.backend_kind() != BackendKind::WindowsService {
            return Err(CommandError::new(
                "unsupported_command",
                "后台哨兵服务未连接，无法执行免 UAC 秒开同步",
            ));
        }
        let canonical = normalize_volume(volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;
        let (resolved_task_id, cancel, _task_guard) =
            self.register_active_task(task_id.as_deref(), "sentinel-sync")?;
        let mut throttler = ProgressThrottler::new();
        throttler.emit_if_allowed(
            OperationProgressEventDto {
                task_id: resolved_task_id.clone(),
                operation_kind: "scan_volume".to_string(),
                target_label: format!("{canonical}\\"),
                phase: "syncing_sentinel".to_string(),
                phase_label: format!("正在从后台哨兵读取 {canonical} 实时目录树（免 UAC）"),
                files_done: 0,
                files_total: None,
                bytes_done: 0,
                bytes_total: None,
                percent: None,
                cancellable: true,
                current_item: None,
                elapsed_ms: throttler.elapsed_ms(),
            },
            on_progress,
        );

        // P1-02: Only permit automatic durable baseline persistence from a Sentinel live tree when
        // the volume is strictly caught up (`Tracking`) with zero error_detail; CatchingUp or
        // Error trees remain preview-only so un-replayed trees never pollute snapshot baselines.
        let baseline_safe = self
            .backend
            .query_usn_telemetry(&self.user_context, Some(&canonical))
            .ok()
            .is_some_and(|tel| {
                tel.volumes.iter().any(|v| {
                    v.volume.eq_ignore_ascii_case(&canonical)
                        && v.journal_status == UsnJournalState::Tracking
                        && v.error_detail.is_none()
                })
            });
        let effective_auto_save = auto_save_snapshot && baseline_safe;
        let effective_auto_baseline = apply_auto_baseline && baseline_safe;

        let output = self
            .backend
            .get_live_tree_snapshot(&self.user_context, &canonical, false)
            .map_err(CommandError::from_ipc)?;
        if cancel.is_cancelled() {
            return Err(CommandError::new("operation_cancelled", "卷同步已取消"));
        }
        let tree = decode_tree_binary(&output.binary_tree_payload).map_err(|err| {
            CommandError::with_detail(
                "scan_failed",
                "failed to decode BinaryTreeV1 payload from Sentinel Service",
                err.to_string(),
            )
        })?;
        let session = self.ingest_scan_result_with_baseline_and_cancel(
            canonical.clone(),
            output.meta.summary,
            tree,
            output.meta.fallback_reason,
            effective_auto_save,
            effective_auto_baseline,
            snapshot_label,
            inventory,
            Some(&cancel),
        )?;

        throttler.emit_if_allowed(
            OperationProgressEventDto {
                task_id: resolved_task_id,
                operation_kind: "scan_volume".to_string(),
                target_label: format!("{canonical}\\"),
                phase: "done".to_string(),
                phase_label: format!("{canonical} 实时同步完成"),
                files_done: session.tree_stats.total_files,
                files_total: Some(session.tree_stats.total_files),
                bytes_done: session.tree_stats.file_allocated,
                bytes_total: Some(session.tree_stats.file_allocated),
                percent: Some(100),
                cancellable: false,
                current_item: None,
                elapsed_ms: throttler.elapsed_ms(),
            },
            on_progress,
        );
        Ok(session)
    }

    /// Background daily silent snapshot task (`SnapshotTrigger::Scheduled`, Spec 07 §6.2):
    /// checks every monitored volume against `auto_snapshot_interval_hours`, fetches live trees
    /// from `WindowsServiceBackend::get_live_tree_snapshot` (zero UAC), persists scheduled
    /// snapshots, and prunes old unpinned snapshots while respecting pinned protection.
    pub fn run_scheduled_sentinel_snapshots_if_due(
        &self,
        now_ms: i64,
    ) -> Result<Vec<SaveSnapshotReportDto>, CommandError> {
        let prefs = self.user_preferences_config();
        if !prefs.auto_snapshot_enabled {
            return Ok(Vec::new());
        }
        if self.backend.backend_kind() != BackendKind::WindowsService {
            return Ok(Vec::new());
        }

        let telemetry = self
            .backend
            .query_usn_telemetry(&self.user_context, None)
            .map_err(CommandError::from_ipc)?;
        let auto_policy = prefs.to_auto_baseline_policy();
        let mut reports = Vec::new();

        for vol_tel in telemetry.volumes {
            // P1-02: Strictly require `Tracking` with no `error_detail` before persisting durable
            // scheduled snapshots; CatchingUp/Error/stale live_summary must never become baselines.
            let is_ready_vol = vol_tel.journal_status == UsnJournalState::Tracking
                && vol_tel.error_detail.is_none();
            if !is_ready_vol {
                continue;
            }
            let Ok(canonical_vol) = normalize_volume(&vol_tel.volume) else {
                continue;
            };

            let due = {
                let store = self.snapshot_store.lock().map_err(|_| {
                    CommandError::new("internal_error", "snapshot_store lock poisoned")
                })?;
                let existing = store
                    .list_snapshots(Some(&canonical_vol))
                    .map_err(CommandError::from_snapshot)?;
                evaluate_auto_baseline(&auto_policy, &existing, now_ms).should_save()
            };
            if !due {
                continue;
            }

            let output = self
                .backend
                .get_live_tree_snapshot(&self.user_context, &canonical_vol, false)
                .map_err(CommandError::from_ipc)?;
            let tree = decode_tree_binary(&output.binary_tree_payload).map_err(|err| {
                CommandError::with_detail(
                    "scan_failed",
                    "failed to decode BinaryTreeV1 for scheduled snapshot",
                    err.to_string(),
                )
            })?;

            let mut store = self
                .snapshot_store
                .lock()
                .map_err(|_| CommandError::new("internal_error", "snapshot_store lock poisoned"))?;
            let existing = store
                .list_snapshots(Some(&canonical_vol))
                .map_err(CommandError::from_snapshot)?;
            if !evaluate_auto_baseline(&auto_policy, &existing, now_ms).should_save() {
                continue;
            }

            let snap_created_at = now_ms.max(output.meta.summary.scanned_at);
            let formatted_hm = store.format_local_timestamp_hm(snap_created_at);
            let label = format_scheduled_snapshot_label(&formatted_hm);
            let mut meta = SnapshotMeta::from_volume_summary(
                generate_snapshot_id(snap_created_at),
                SnapshotTrigger::Scheduled,
                label,
                &output.meta.summary,
            );
            meta.created_at = snap_created_at;
            meta.is_pinned = false;

            let (report, _retention) = store
                .save_directory_tree_and_prune(
                    meta,
                    &tree,
                    &PruneOptions::default(),
                    Some(auto_policy.max_unpinned_per_volume),
                )
                .map_err(CommandError::from_snapshot)?;
            drop(store);
            // P2-04: Invalidate Diff cache and bump snapshot revision after scheduled persistence
            // & retention pruning so stale cached Diffs for deleted baselines are never served.
            self.bump_snapshot_revision_and_clear_diff_cache();
            reports.push(SaveSnapshotReportDto::from(report));
        }

        Ok(reports)
    }

    /// Queries the resident sentinel for unacknowledged USN surge alerts, evaluates deterministic
    /// read-only governance advisories (with cooldown, permanent mute, escalation, and 60s
    /// self-mutation suppression), dispatches upgraded desktop toast notifications with jumpable
    /// advisory summaries via [`DesktopNotifier`], and returns a structured outcome (`P1-08` /
    /// `E6.4b`, Spec 10 §6).
    ///
    /// Hard architectural red line: strictly read-only advisory & notification; NEVER auto-deletes
    /// or mutates any files on disk.
    pub fn inspect_sentinel_surge_and_notify(
        &self,
        hwnd: Option<isize>,
        is_window_focused: bool,
        force_when_focused: bool,
    ) -> Result<SentinelSurgeCheckOutcome, CommandError> {
        self.inspect_sentinel_surge_and_notify_at(
            hwnd,
            is_window_focused,
            force_when_focused,
            crate::actions::current_epoch_ms_desktop(),
        )
    }

    /// Deterministic-clock variant of [`Self::inspect_sentinel_surge_and_notify`].
    pub fn inspect_sentinel_surge_and_notify_at(
        &self,
        hwnd: Option<isize>,
        is_window_focused: bool,
        force_when_focused: bool,
        now_ms: i64,
    ) -> Result<SentinelSurgeCheckOutcome, CommandError> {
        if self.backend.backend_kind() != BackendKind::WindowsService {
            return Ok(SentinelSurgeCheckOutcome::BackendUnavailable);
        }
        let prefs = self.user_preferences_config();
        let telemetry = self
            .backend
            .query_usn_telemetry(&self.user_context, None)
            .map_err(CommandError::from_ipc)?;
        let active_alerts: Vec<UsnSurgeAlert> = telemetry
            .alerts
            .into_iter()
            .filter(|a| !a.acknowledged)
            .collect();
        if active_alerts.is_empty() {
            return Ok(SentinelSurgeCheckOutcome::Healthy);
        }

        let eval_report = self.evaluate_usn_surge_advisories_at(&active_alerts, None, now_ms)?;
        let advisory_summaries: Vec<SurgeAdvisoryNotificationSummaryDto> = eval_report
            .advisories
            .iter()
            .map(SurgeAdvisoryNotificationSummaryDto::from)
            .collect();
        debug_assert!(advisory_summaries.iter().all(|s| s.read_only_advisory));

        // Pick the highest-priority advisory summary per `alert_id` (already priority/delta sorted).
        let mut top_summary_by_alert: HashMap<&str, &SurgeAdvisoryNotificationSummaryDto> =
            HashMap::new();
        for summary in &advisory_summaries {
            top_summary_by_alert
                .entry(summary.alert_id.as_str())
                .or_insert(summary);
        }

        let toast_disabled =
            !prefs.surge_alert_toast_enabled || !prefs.desktop_notifications_enabled;
        let mut dispatched = 0usize;
        let mut suppressed_by_advisor_count = 0usize;

        for alert in &active_alerts {
            if eval_report.suppressed_alert_ids.contains(&alert.alert_id) {
                suppressed_by_advisor_count += 1;
                continue;
            }
            let has_positive_contributors =
                alert.top_contributors.iter().any(|c| c.delta_bytes > 0);
            let matched_summary = top_summary_by_alert.get(alert.alert_id.as_str()).copied();

            // If this alert had positive contributors that were deduplicated into another winning
            // active alert for the same (volume, prefix, recipe), avoid firing a duplicate toast.
            if has_positive_contributors && matched_summary.is_none() {
                continue;
            }

            if toast_disabled {
                continue;
            }
            let mut req = format_surge_alert_notification_with_advisory(alert, matched_summary);
            req.force_when_focused = force_when_focused;
            if self.send_desktop_notification_with_context(hwnd, is_window_focused, &req)? {
                dispatched += 1;
            }
        }
        Ok(SentinelSurgeCheckOutcome::AlertsPresent {
            active_alert_count: active_alerts.len(),
            dispatched_toasts: dispatched,
            toast_disabled,
            suppressed_by_advisor_count,
            advisory_summaries,
        })
    }

    /// Queries the resident sentinel for unacknowledged USN surge alerts and dispatches desktop
    /// toast notifications via [`DesktopNotifier`] (deduped by `alert_id` in-session).
    pub fn check_sentinel_surge_and_notify(
        &self,
        hwnd: Option<isize>,
        is_window_focused: bool,
        force_when_focused: bool,
    ) -> Result<usize, CommandError> {
        match self.inspect_sentinel_surge_and_notify(hwnd, is_window_focused, force_when_focused)? {
            SentinelSurgeCheckOutcome::AlertsPresent {
                dispatched_toasts, ..
            } => Ok(dispatched_toasts),
            SentinelSurgeCheckOutcome::BackendUnavailable | SentinelSurgeCheckOutcome::Healthy => {
                Ok(0)
            }
        }
    }

    #[cfg(test)]
    pub fn set_recycle_bin_querier_for_test(&self, querier: Arc<dyn RecycleBinQuerier>) {
        if let Ok(mut guard) = self.recycle_bin_querier.write() {
            *guard = querier;
        }
    }

    #[cfg(test)]
    pub fn set_notifier_for_test(&self, notifier: Arc<DesktopNotifier>) {
        if let Ok(mut guard) = self.notifier.write() {
            *guard = notifier;
        }
    }

    #[cfg(test)]
    pub fn set_sentinel_controller_for_test(&self, controller: Arc<dyn SentinelController>) {
        if let Ok(mut guard) = self.sentinel_controller.write() {
            *guard = controller;
        }
    }

    #[cfg(test)]
    pub fn with_router_for_test(mut self, router: Arc<PrivilegedBackendRouter>) -> Self {
        self.router = Some(router);
        self
    }

    /// Gracefully releases the on-demand Helper process and removes any temporary tray icon when
    /// the desktop window closes.
    pub fn shutdown_backend(&self) {
        if let Ok(notifier) = self.notifier.read() {
            notifier.cleanup_now();
        }
        let _ = self.backend.shutdown();
    }

    /// Exposes the current desktop application version string (e.g. `"1.3.0"`).
    pub fn app_version(&self) -> &str {
        &self.app_version
    }

    /// Exposes the resolved data directory metadata.
    pub fn data_dir(&self) -> &DataDirResolution {
        &self.data_dir
    }

    /// Exposes the built-in read-only rules directory path.
    pub fn builtin_rules_dir(&self) -> &Path {
        &self.builtin_rules_dir
    }

    /// Returns `(builtin_rule_count, user_rule_count)` currently active in `rule_engine`.
    pub fn rule_counts(&self) -> (usize, usize) {
        let builtin = self.builtin_rule_count.read().map(|g| *g).unwrap_or(0);
        let user = self.user_rule_count.read().map(|g| *g).unwrap_or(0);
        (builtin, user)
    }

    /// Exposes the snapshot store mutex for upcoming P2.8 commands.
    pub fn snapshot_store(&self) -> &Mutex<SnapshotStore> {
        &self.snapshot_store
    }

    /// Exposes the compiled rule engine lock for upcoming P2.8 commands.
    pub fn rule_engine(&self) -> &RwLock<CompiledRuleEngine> {
        &self.rule_engine
    }

    /// Exposes the privileged backend handle for upcoming P2.8 commands.
    pub fn backend(&self) -> &Arc<dyn PrivilegedBackend> {
        &self.backend
    }

    /// Exposes the interactive user's context for upcoming P2.8 commands.
    pub fn user_context(&self) -> &UserContext {
        &self.user_context
    }

    /// Returns `true` when the desktop UI process itself is running elevated.
    pub fn is_ui_elevated(&self) -> bool {
        self.is_ui_elevated
    }

    /// Exposes the in-memory per-volume scan cache for Explorer queries.
    pub fn cached_scans(&self) -> &RwLock<HashMap<String, CachedVolumeScan>> {
        &self.cached_scans
    }

    /// Exposes the cached nested Diff tree for Explorer queries.
    pub(crate) fn diff_cache(&self) -> &RwLock<Option<CachedDiffTree>> {
        &self.diff_cache
    }

    pub(crate) fn snapshot_revision(&self) -> u64 {
        self.snapshot_revision.load(Ordering::Acquire)
    }

    pub(crate) fn bump_snapshot_revision_and_clear_diff_cache(&self) {
        self.snapshot_revision.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut diff_guard) = self.diff_cache.write() {
            *diff_guard = None;
        }
    }

    /// Exposes the bounded in-process extracted software icon cache (Spec 06 §7.2).
    pub(crate) fn software_icon_cache(&self) -> &Mutex<SoftwareIconCache> {
        &self.software_icon_cache
    }

    /// Serializes mutating disk + SQLite governance/remediation operations in-process.
    pub(crate) fn action_write_lock(&self) -> &Mutex<()> {
        &self.action_write_lock
    }

    /// Allocates the next monotonically increasing `scan_generation` token (Spec 08 §3.1).
    pub(crate) fn next_scan_generation(&self) -> u64 {
        self.scan_generation_seq.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Returns the cached `scan_generation` for `canonical_volume`, or `None` if unscanned.
    pub(crate) fn current_scan_generation(&self, canonical_volume: &str) -> Option<u64> {
        self.cached_scans
            .read()
            .ok()
            .and_then(|cache| cache.get(canonical_volume).map(|s| s.scan_generation))
    }

    /// Exposes the in-memory `ActionPlan` lifecycle cache (Spec 08 §3.2).
    pub(crate) fn action_plans(&self) -> &Mutex<HashMap<String, CachedActionPlan>> {
        &self.action_plans
    }

    /// Snapshots active in-process WOF batch IDs so crash recovery does not mark live runs interrupted.
    pub(crate) fn active_wof_batch_ids_snapshot(&self) -> HashSet<String> {
        self.active_wof_batches
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Registers an in-process WOF batch ID until the returned guard is dropped.
    pub(crate) fn register_active_wof_batch(&self, batch_id: String) -> ActiveWofBatchGuard<'_> {
        if let Ok(mut guard) = self.active_wof_batches.lock() {
            guard.insert(batch_id.clone());
        }
        ActiveWofBatchGuard {
            state: self,
            batch_id,
        }
    }

    /// Snapshots active in-process V1.7 relocation record IDs so crash recovery does not mark
    /// live relocations interrupted (Spec 09 §3.2).
    pub fn active_relocation_record_ids_snapshot(&self) -> HashSet<String> {
        self.active_relocation_records
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Registers an in-process V1.7 relocation record ID until the returned guard is dropped.
    pub fn register_active_relocation_record(
        &self,
        record_id: String,
    ) -> ActiveRelocationRecordGuard<'_> {
        if let Ok(mut guard) = self.active_relocation_records.lock() {
            guard.insert(record_id.clone());
        }
        ActiveRelocationRecordGuard {
            state: self,
            record_id,
        }
    }

    /// Snapshots active in-process V1.7 IM archive batch IDs so crash recovery does not mark
    /// live archive runs interrupted (Spec 09 §3.2).
    pub fn active_im_archive_batch_ids_snapshot(&self) -> HashSet<String> {
        self.active_im_archive_batches
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Registers an in-process V1.7 IM archive batch ID until the returned guard is dropped.
    pub fn register_active_im_archive_batch(
        &self,
        batch_id: String,
    ) -> ActiveImArchiveBatchGuard<'_> {
        if let Ok(mut guard) = self.active_im_archive_batches.lock() {
            guard.insert(batch_id.clone());
        }
        ActiveImArchiveBatchGuard {
            state: self,
            batch_id,
        }
    }

    /// Snapshots active in-process V1.8 autopilot run IDs so crash recovery does not mark
    /// live scheduled or manual runs interrupted (Spec 10 §3.2).
    pub fn active_autopilot_run_ids_snapshot(&self) -> HashSet<String> {
        self.active_autopilot_runs
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Registers an in-process V1.8 autopilot run ID until the returned guard is dropped.
    pub fn register_active_autopilot_run(&self, run_id: String) -> ActiveAutopilotRunGuard<'_> {
        if let Ok(mut guard) = self.active_autopilot_runs.lock() {
            guard.insert(run_id.clone());
        }
        ActiveAutopilotRunGuard {
            state: self,
            run_id,
        }
    }

    /// Exposes the bounded in-memory duplicate discovery report cache (E6.3b).
    pub(crate) fn cached_duplicate_reports(
        &self,
    ) -> &Mutex<HashMap<String, crate::duplicates::CachedDuplicateDiscovery>> {
        &self.cached_duplicate_reports
    }

    /// Exposes the V1.8 USN self-mutation suppression tracker (E6.4a, Spec 10 §6.2).
    pub(crate) fn self_mutation_suppression(
        &self,
    ) -> &Mutex<crate::usn_advisor::SelfMutationSuppressionTracker> {
        &self.self_mutation_suppression
    }

    /// Returns the active current-user OS Task Scheduler controller (E6.5b).
    pub(crate) fn os_task_scheduler(&self) -> Arc<dyn crate::autopilot::OsTaskScheduler> {
        self.os_task_scheduler
            .read()
            .map(|g| Arc::clone(&g))
            .unwrap_or_else(|_| Arc::new(crate::autopilot::MockOsTaskScheduler::new()))
    }

    /// Replaces the OS Task Scheduler controller (for deterministic unit/integration tests).
    pub fn set_os_task_scheduler_for_tests(
        &self,
        scheduler: Arc<dyn crate::autopilot::OsTaskScheduler>,
    ) {
        if let Ok(mut guard) = self.os_task_scheduler.write() {
            *guard = scheduler;
        }
    }

    /// Returns an optional test override path for `diskpulse-cli.exe`.
    pub(crate) fn cli_exe_override(&self) -> Option<PathBuf> {
        self.cli_exe_override.read().ok().and_then(|g| g.clone())
    }

    /// Sets an explicit `diskpulse-cli.exe` path override for deterministic tests.
    pub fn set_cli_exe_override_for_tests(&self, path: Option<PathBuf>) {
        if let Ok(mut guard) = self.cli_exe_override.write() {
            *guard = path;
        }
    }

    /// Returns whether host-side read-only probes (OneDrive CloudFilter, Known Folders, etc.) are
    /// enabled (always `true` in production; `false` in deterministic `initialize_with` tests).
    pub(crate) fn local_path_probes_enabled(&self) -> bool {
        self.enable_local_path_probes
    }

    /// Exposes extracted `env_redirect` catalog entries from loaded YAML rules.
    pub fn env_redirect_catalog(&self) -> Vec<EnvRedirectCatalogEntry> {
        self.env_redirect_catalog
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Returns a cloned snapshot of the last collected [`InstalledSoftwareInventory`], if any.
    pub fn last_inventory(&self) -> Option<InstalledSoftwareInventory> {
        self.last_inventory
            .read()
            .ok()
            .and_then(|guard| guard.clone())
    }

    /// Stores an [`InstalledSoftwareInventory`] snapshot into the in-memory cache.
    pub fn set_last_inventory(&self, inventory: InstalledSoftwareInventory) {
        if let Ok(mut guard) = self.last_inventory.write() {
            *guard = Some(inventory);
        }
    }

    /// Returns the cached [`InstalledSoftwareInventory`] if already collected, otherwise performs
    /// a lightweight normal-privilege local registry/Appx collection and caches non-empty results.
    pub fn get_or_collect_local_inventory(&self) -> InstalledSoftwareInventory {
        if let Some(cached) = self.last_inventory() {
            return cached;
        }
        let collected = InstalledSoftwareInventory::collect_local();
        if !collected.is_empty() {
            self.set_last_inventory(collected.clone());
        }
        collected
    }

    /// Hot-reloads built-in + `<data_dir>/rules/*.yaml` rules and re-classifies all in-memory
    /// cached volume scans immediately.
    pub fn reload_rules_and_reclassify(&self) -> Result<(usize, usize), CommandError> {
        let user_rules_dir = self.data_dir.user_rules_dir();
        let rule_set =
            load_rules_with_user_overrides(&self.builtin_rules_dir, Some(&user_rules_dir))
                .map_err(|err| {
                    CommandError::with_detail(
                        "rule_reload_failed",
                        "重新加载规则库失败",
                        err.to_string(),
                    )
                })?;

        let builtin_count = rule_set
            .rules()
            .iter()
            .filter(|r| r.source == RuleSource::Builtin)
            .count();
        let user_count = rule_set
            .rules()
            .iter()
            .filter(|r| r.source == RuleSource::User)
            .count();

        let env = {
            let guard = self
                .rule_engine
                .read()
                .map_err(|_| CommandError::new("internal_error", "rule_engine lock poisoned"))?;
            guard.env().clone()
        };

        let inventory_opt = self.last_inventory();
        let dynamic_paths = if self.enable_local_path_probes {
            probe_local_dynamic_paths(&env, inventory_opt.as_ref(), None)
        } else {
            DynamicPathHints::default()
        };

        let next_catalog = extract_env_redirect_catalog(rule_set.rules(), &env);
        let next_engine = CompiledRuleEngine::compile_with_dynamic_paths(
            rule_set,
            env,
            FingerprintConfig::default(),
            &dynamic_paths,
        )
        .map_err(|err| {
            CommandError::with_detail("rule_reload_failed", "编译规则引擎失败", err.to_string())
        })?;

        {
            let mut eng = self
                .rule_engine
                .write()
                .map_err(|_| CommandError::new("internal_error", "rule_engine lock poisoned"))?;
            *eng = next_engine;
        }
        if let Ok(mut cat) = self.env_redirect_catalog.write() {
            *cat = next_catalog;
        }
        if let Ok(mut bc) = self.builtin_rule_count.write() {
            *bc = builtin_count;
        }
        if let Ok(mut uc) = self.user_rule_count.write() {
            *uc = user_count;
        }

        // Re-classify any already-scanned volume trees in memory so UI updates immediately.
        // Preserve the last collected software inventory so hot-reloading rules does NOT wipe out
        // previously detected orphan leftovers or positive software attributions, and strictly
        // acquire `cached_scans` BEFORE `rule_engine` (matching all read paths to prevent AB-BA deadlocks).
        let inventory = inventory_opt.unwrap_or_default();
        let software_index = Arc::new(SoftwareAttributionIndex::build(&inventory));
        {
            let mut scans = self
                .cached_scans
                .write()
                .map_err(|_| CommandError::new("internal_error", "cached_scans lock poisoned"))?;
            let engine = self
                .rule_engine
                .read()
                .map_err(|_| CommandError::new("internal_error", "rule_engine lock poisoned"))?;
            for cached in scans.values_mut() {
                let cls = engine.classify_tree_with_inventory(
                    &cached.tree,
                    &inventory,
                    &OrphanConfig::default(),
                );
                let indices = build_classification_indices(&cached.tree, &cls, &engine);
                let attrs = software_index.attribute_tree(
                    &cached.tree,
                    engine.env(),
                    engine.blacklist(),
                    Some(&cls),
                );
                cached.classification = Some(cls);
                cached.class_by_node = indices.class_by_node;
                cached.class_by_norm_path = indices.class_by_norm_path;
                cached.risk_ancestor_mask = indices.risk_ancestor_mask;
                cached.subtree_summaries = indices.subtree_summaries;
                cached.software_index = Arc::clone(&software_index);
                cached.attributions_by_node = attrs;
            }
        }
        if let Ok(mut diff_guard) = self.diff_cache.write() {
            *diff_guard = None;
        }

        Ok((builtin_count, user_count))
    }

    /// Reconciles the in-memory cached scan for `volume` immediately after disk-mutating actions
    /// (batch/single clean, quarantine, migrate, env move, or quarantine purge) so Home Radar,
    /// Explorer, Treemap, Large Files, and Software Aggregation reflect freed space at 0ms even
    /// when Helper is not connected for a full silent MFT rescan.
    ///
    /// Lock discipline: probes live volumes and reads `last_inventory` BEFORE acquiring
    /// `cached_scans` write lock, then acquires `rule_engine` read lock strictly after
    /// `cached_scans` (matching all other paths to eliminate AB-BA deadlocks).
    pub(crate) fn reconcile_cached_scan_after_mutation(
        &self,
        volume: &str,
        mutated_paths: &[String],
        immediate_reclaim_bytes: u64,
    ) {
        let Ok(canonical) = normalize_volume(volume) else {
            return;
        };
        let volumes = list_local_volumes();
        self.reconcile_cached_scan_after_mutation_with_volumes(
            &canonical,
            mutated_paths,
            immediate_reclaim_bytes,
            &volumes,
        );
    }

    pub(crate) fn reconcile_cached_scan_after_mutation_with_volumes(
        &self,
        canonical_vol: &str,
        mutated_paths: &[String],
        immediate_reclaim_bytes: u64,
        volumes: &[VolumeDriveInfo],
    ) {
        const MAX_DISK_PROBES_PER_PATH: usize = 4_096;

        let live_drive = volumes
            .iter()
            .find(|v| v.volume.eq_ignore_ascii_case(canonical_vol))
            .cloned();
        let inventory = self.last_inventory().unwrap_or_default();

        let mut mutated_cache = false;
        {
            let Ok(mut scans) = self.cached_scans.write() else {
                return;
            };
            let Some(cached) = scans.get_mut(canonical_vol) else {
                return;
            };

            let mut tree_touched = false;
            for path in mutated_paths {
                let trimmed = path.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let delta = cached
                    .tree
                    .reconcile_path_from_disk(trimmed, MAX_DISK_PROBES_PER_PATH);
                if delta.touched {
                    tree_touched = true;
                }
            }

            // Refresh real OS volume usage when the live drive matches this scan's capacity
            // (preserving honest accounting for same-drive quarantine vs immediate reclaim).
            // For synthetic unit-test volumes, fall back to subtracting `immediate_reclaim_bytes`.
            let mut summary_changed = false;
            if let Some(drive) =
                live_drive.filter(|d| d.total_capacity == cached.summary.total_capacity)
            {
                if cached.summary.total_used != drive.total_used
                    || cached.summary.free_bytes != drive.free_bytes
                {
                    cached.summary.total_used = drive.total_used;
                    cached.summary.free_bytes = drive.free_bytes;
                    summary_changed = true;
                }
            } else if immediate_reclaim_bytes > 0 {
                cached.summary.total_used = cached
                    .summary
                    .total_used
                    .saturating_sub(immediate_reclaim_bytes);
                cached.summary.free_bytes = cached
                    .summary
                    .total_capacity
                    .saturating_sub(cached.summary.total_used);
                summary_changed = true;
            }

            if tree_touched || summary_changed {
                mutated_cache = true;
                cached.scan_generation = self.next_scan_generation();
                let stats = *cached.tree.stats();
                cached.summary.file_allocated = stats.file_allocated;
                cached.summary.meta_file_bytes = stats.meta_file_bytes.min(stats.file_allocated);
                cached.summary.total_files = stats.total_files;
                cached.summary.total_dirs = stats.total_dirs;
                cached.summary.ghost_bytes = VolumeSummary::compute_ghost_bytes(
                    cached.summary.total_used,
                    cached.summary.file_allocated,
                );
                let vss_opt = cached
                    .summary
                    .ghost_breakdown
                    .vss_available
                    .then_some(cached.summary.ghost_breakdown.vss_bytes);
                cached.summary.ghost_breakdown =
                    GhostBreakdown::from_ghost_and_vss(cached.summary.ghost_bytes, vss_opt);
                cached.summary.scanned_at = current_epoch_ms().max(cached.summary.scanned_at);

                // Keep visible system highlights synced with the reconciled tree.
                let tree_ref = &cached.tree;
                cached.summary.system_highlights.retain_mut(|hl| {
                    if let Some(nid) = tree_ref.find_by_path(&hl.path) {
                        if let Some(node) = tree_ref.get(nid) {
                            hl.allocated_bytes = node.allocated_bytes;
                            hl.logical_bytes = node.logical_bytes;
                            if hl.compactable_hole_bytes.is_some() {
                                hl.compactable_hole_bytes = None;
                            }
                            return node.allocated_bytes > 0;
                        }
                    }
                    false
                });

                if tree_touched {
                    cached.dir_hash_index = build_dir_hash_index(&cached.tree);
                    if let Ok(engine) = self.rule_engine.read() {
                        let cls = engine.classify_tree_with_inventory(
                            &cached.tree,
                            &inventory,
                            &OrphanConfig::default(),
                        );
                        let indices = build_classification_indices(&cached.tree, &cls, &engine);
                        let attrs = cached.software_index.attribute_tree(
                            &cached.tree,
                            engine.env(),
                            engine.blacklist(),
                            Some(&cls),
                        );
                        cached.classification = Some(cls);
                        cached.class_by_node = indices.class_by_node;
                        cached.class_by_norm_path = indices.class_by_norm_path;
                        cached.risk_ancestor_mask = indices.risk_ancestor_mask;
                        cached.subtree_summaries = indices.subtree_summaries;
                        cached.attributions_by_node = attrs;
                    }
                }
            }
        }

        if mutated_cache {
            if let Ok(mut diff_guard) = self.diff_cache.write() {
                *diff_guard = None;
            }
        }
    }
}

fn extract_env_redirect_catalog(
    rules: &[core_rules::LoadedRule],
    env: &EnvContext,
) -> Vec<EnvRedirectCatalogEntry> {
    let mut seen_vars = HashSet::new();
    let mut catalog = Vec::new();
    for loaded in rules {
        let def = &loaded.definition;
        let default_source_path = def.match_spec.paths.iter().find_map(|tpl| {
            match env.expand_path_template(tpl).ok()? {
                PathExpansionOutcome::Expanded(exp) if !exp.has_wildcard => Some(exp.display),
                _ => None,
            }
        });
        for action in &def.actions {
            if let RuleAction::EnvRedirect {
                label,
                env_var,
                default_subdir,
            } = action
            {
                let key = env_var.trim().to_ascii_uppercase();
                if key.is_empty() || !seen_vars.insert(key) {
                    continue;
                }
                catalog.push(EnvRedirectCatalogEntry {
                    rule_id: def.id.clone(),
                    tool_name: def.name.clone(),
                    category: def.category,
                    env_var: env_var.trim().to_string(),
                    label: label.clone(),
                    default_subdir: default_subdir.clone(),
                    default_source_path: default_source_path.clone(),
                    explain_summary: def.explain.summary.clone(),
                });
            }
        }
    }
    catalog
}

/// Builds a directory-only `path_hash -> NodeId` lookup index (~50k–100k entries, ~2 MB) for O(1)
/// lazy tree expansion without indexing millions of leaf files (Spec 03 §5.1).
pub fn build_dir_hash_index(tree: &DirectoryTree) -> HashMap<u64, NodeId> {
    let mut index = HashMap::new();
    if tree.is_empty() {
        return index;
    }

    let root_id = tree.root_id();
    let Some(root_node) = tree.get(root_id) else {
        return index;
    };
    let root_path = root_node.name.clone();
    index.insert(compute_path_hash(&root_path), root_id);

    let mut stack: Vec<(NodeId, String)> = vec![(root_id, root_path)];
    while let Some((dir_id, dir_path)) = stack.pop() {
        for child_id in tree.children(dir_id) {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if !child.is_dir {
                continue;
            }
            let child_path = join_win_path(&dir_path, &child.name);
            index.insert(compute_path_hash(&child_path), child_id);
            stack.push((child_id, child_path));
        }
    }

    index
}

pub(crate) fn join_win_path(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        return name.to_string();
    }
    let mut out = String::with_capacity(parent.len() + 1 + name.len());
    out.push_str(parent);
    if !parent.ends_with('\\') {
        out.push('\\');
    }
    out.push_str(name);
    out
}

fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn count_classifications(classification: &TreeClassification) -> ClassificationCountsDto {
    let mut counts = ClassificationCountsDto {
        yaml_match_count: classification.yaml_match_count,
        fingerprint_match_count: classification.fingerprint_match_count,
        orphan_match_count: classification.orphan_match_count,
        ..ClassificationCountsDto::default()
    };
    for item in &classification.items {
        match item.risk_level {
            RiskLevel::Safe => counts.safe += 1,
            RiskLevel::Command => counts.command += 1,
            RiskLevel::Migrate => counts.migrate += 1,
            RiskLevel::Forbidden => counts.forbidden += 1,
        }
    }
    counts
}

pub(crate) fn select_active_base_snapshot<'a>(
    snapshots: &'a [SnapshotMeta],
    requested_id: Option<&str>,
    live_summary: Option<&VolumeSummary>,
    live_auto_snapshot_id: Option<&str>,
) -> Option<&'a SnapshotMeta> {
    if let Some(req) = requested_id.filter(|s| !s.trim().is_empty()) {
        if let Some(found) = snapshots.iter().find(|s| s.id == req) {
            return Some(found);
        }
    }

    if snapshots.is_empty() {
        return None;
    }

    if let Some(live) = live_summary {
        // When an auto-snapshot was just persisted for this live scan, compare against the
        // previous baseline snapshot if one exists so the user immediately sees meaningful delta.
        let newest_is_self = live_auto_snapshot_id
            .is_some_and(|auto_id| snapshots[0].id == auto_id)
            || (snapshots[0].total_used == live.total_used
                && snapshots[0].file_allocated == live.file_allocated
                && (snapshots[0].created_at - live.scanned_at).abs() <= 5_000);
        if snapshots.len() >= 2 && newest_is_self {
            return Some(&snapshots[1]);
        }
        return Some(&snapshots[0]);
    }

    if snapshots.len() >= 2 {
        Some(&snapshots[1])
    } else {
        Some(&snapshots[0])
    }
}

fn build_trend_points(
    snapshots_newest_first: &[SnapshotMeta],
    live_summary: Option<&VolumeSummary>,
    live_auto_snapshot_id: Option<&str>,
) -> Vec<TrendPointDto> {
    let mut chronological: Vec<&SnapshotMeta> = snapshots_newest_first.iter().collect();
    chronological.reverse();

    let max_stored = if live_summary.is_some() {
        MAX_TREND_POINTS.saturating_sub(1)
    } else {
        MAX_TREND_POINTS
    };
    let start = chronological.len().saturating_sub(max_stored);

    let mut points: Vec<TrendPointDto> = chronological[start..]
        .iter()
        .map(|s| TrendPointDto {
            snapshot_id: Some(s.id.clone()),
            label: s.label.clone(),
            timestamp_ms: s.created_at,
            total_used: s.total_used,
            file_allocated: s.file_allocated,
            ghost_bytes: s.ghost_bytes,
            is_live: false,
        })
        .collect();

    if let Some(live) = live_summary {
        let duplicate_of_last = points.last().is_some_and(|last| {
            live_auto_snapshot_id
                .is_some_and(|auto_id| last.snapshot_id.as_deref() == Some(auto_id))
                || (last.total_used == live.total_used
                    && last.file_allocated == live.file_allocated
                    && (last.timestamp_ms - live.scanned_at).abs() <= 5_000)
        });
        if !duplicate_of_last {
            points.push(TrendPointDto {
                snapshot_id: None,
                label: "当前实时".to_string(),
                timestamp_ms: live.scanned_at,
                total_used: live.total_used,
                file_allocated: live.file_allocated,
                ghost_bytes: live.ghost_bytes,
                is_live: true,
            });
        }
    }

    points
}

fn build_top_growth_items(
    diff_nodes: &[DiffNode],
    classification: Option<&TreeClassification>,
    engine: &CompiledRuleEngine,
    ignored_paths: &[IgnoredPathEntry],
) -> Vec<HomeGrowthItemDto> {
    let class_by_norm: HashMap<String, &NodeClassification> = classification
        .map(|c| {
            c.items
                .iter()
                .map(|item| (normalize_path_for_hash(&item.path), item))
                .collect()
        })
        .unwrap_or_default();

    let positive: Vec<&DiffNode> = diff_nodes
        .iter()
        .filter(|n| {
            if n.delta_bytes <= 0 || n.parent_hash == ROOT_PARENT_HASH {
                return false;
            }
            let path = n.full_path.as_deref().unwrap_or(n.name.as_str());
            !is_path_ignored(path, ignored_paths)
        })
        .collect();

    // Suppress broad container directories when a more specific descendant is already present in
    // the growing candidate list, keeping Top 5 focused on actionable culprits.
    let parent_hashes_with_growing_child: HashSet<u64> =
        positive.iter().map(|n| n.parent_hash).collect();

    let mut selected: Vec<&DiffNode> = positive
        .iter()
        .copied()
        .filter(|n| !n.is_dir || !parent_hashes_with_growing_child.contains(&n.path_hash))
        .collect();

    if selected.is_empty() {
        selected = positive;
    }

    selected
        .into_iter()
        .take(MAX_HOME_TOP_GROWTH)
        .map(|node| {
            let full_path = node.full_path.clone().unwrap_or_else(|| node.name.clone());
            let norm = normalize_path_for_hash(&full_path);

            let (risk_state, identity, explain_summary) = if let Some(hit) =
                class_by_norm.get(&norm)
            {
                (
                    RiskStateDto::from(hit.risk_level),
                    hit.name.clone(),
                    Some(hit.explain.summary.clone()),
                )
            } else if let Some(rule_hit) = engine.match_path_with_size(&full_path, node.after_bytes)
            {
                (
                    RiskStateDto::from(rule_hit.risk_level),
                    rule_hit.name,
                    Some(rule_hit.explain.summary),
                )
            } else if engine
                .blacklist()
                .check_delete_forbidden(&full_path)
                .is_some()
            {
                (
                    RiskStateDto::Forbidden,
                    node.name.clone(),
                    Some("受系统核心黑名单保护目录".to_string()),
                )
            } else {
                (RiskStateDto::Unknown, node.name.clone(), None)
            };

            HomeGrowthItemDto {
                path_hash: encode_path_hash(node.path_hash),
                name: node.name.clone(),
                full_path,
                is_dir: node.is_dir,
                allocated_bytes: node.after_bytes,
                delta_bytes: node.delta_bytes,
                risk_state,
                identity,
                explain_summary,
            }
        })
        .collect()
}

const VSS_ALERT_THRESHOLD_BYTES: u64 = 10 * 1024 * 1024 * 1024; // 10 GiB

fn is_actionable_system_highlight(kind: SystemHighlightKind) -> bool {
    matches!(
        kind,
        SystemHighlightKind::Hiberfil
            | SystemHighlightKind::VirtualDiskVhdx
            | SystemHighlightKind::DriverStore
            | SystemHighlightKind::WindowsSearchIndex
    )
}

fn build_quick_wins_and_reclaimable(
    classification: Option<&TreeClassification>,
    summary: &VolumeSummary,
    ignored_paths: &[IgnoredPathEntry],
) -> (Vec<HomeQuickWinDto>, u64) {
    let mut actionable: Vec<&NodeClassification> = classification
        .map(|cls| {
            cls.items
                .iter()
                .filter(|item| {
                    item.risk_level != RiskLevel::Forbidden
                        && item.allocated_bytes > 0
                        && !is_path_ignored(&item.path, ignored_paths)
                })
                .collect()
        })
        .unwrap_or_default();

    actionable.sort_by(|a, b| {
        b.allocated_bytes
            .cmp(&a.allocated_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });

    // Avoid double-counting nested classified paths when estimating reclaimable bytes.
    let mut kept_norm_paths: Vec<String> = Vec::new();
    let mut reclaimable_total: u64 = 0;

    // Sort shortest path first for ancestor deduplication.
    let mut by_depth = actionable.clone();
    by_depth.sort_by_key(|item| item.path.len());
    for item in by_depth {
        let norm = normalize_path_for_hash(&item.path);
        let covered_by_ancestor = kept_norm_paths
            .iter()
            .any(|anc| is_same_or_descendant(&norm, anc));
        if !covered_by_ancestor {
            reclaimable_total = reclaimable_total.saturating_add(item.allocated_bytes);
            kept_norm_paths.push(norm);
        }
    }

    // Align with HomePage slimming workspace: include actionable system highlights
    // (hiberfil / vhdx / DriverStore / Search index) and oversized VSS (>= 10 GiB)
    // when not already covered by a classified path above and not ignored, preventing double counting.
    for hl in &summary.system_highlights {
        if !is_actionable_system_highlight(hl.kind)
            || hl.allocated_bytes == 0
            || is_path_ignored(&hl.path, ignored_paths)
        {
            continue;
        }
        let norm = normalize_path_for_hash(&hl.path);
        let covered = kept_norm_paths
            .iter()
            .any(|anc| is_same_or_descendant(&norm, anc));
        if !covered {
            reclaimable_total = reclaimable_total.saturating_add(hl.allocated_bytes);
            kept_norm_paths.push(norm);
        }
    }

    if summary.ghost_breakdown.vss_available
        && summary.ghost_breakdown.vss_bytes >= VSS_ALERT_THRESHOLD_BYTES
    {
        let vss_path = format!("{}\\System Volume Information", summary.volume);
        if !is_path_ignored(&vss_path, ignored_paths) {
            let norm = normalize_path_for_hash(&vss_path);
            let covered = kept_norm_paths
                .iter()
                .any(|anc| is_same_or_descendant(&norm, anc));
            if !covered {
                reclaimable_total =
                    reclaimable_total.saturating_add(summary.ghost_breakdown.vss_bytes);
                kept_norm_paths.push(norm);
            }
        }
    }

    let quick_wins = actionable
        .into_iter()
        .take(MAX_HOME_QUICK_WINS)
        .map(|item| HomeQuickWinDto {
            path_hash: encode_path_hash(compute_path_hash(&item.path)),
            name: item.name.clone(),
            full_path: item.path.clone(),
            allocated_bytes: item.allocated_bytes,
            risk_state: RiskStateDto::from(item.risk_level),
            category: item.category,
            explain_summary: item.explain.summary.clone(),
            explain_impact: item.explain.impact.clone(),
            action_labels: item.actions.iter().map(|a| a.label().to_string()).collect(),
            origin_kind: match_origin_kind(&item.origin).to_string(),
        })
        .collect();

    (quick_wins, reclaimable_total)
}

pub(crate) fn collect_unknown_heavyweight_nodes(
    tree: &DirectoryTree,
    classification: Option<&TreeClassification>,
    engine: &CompiledRuleEngine,
    ignored_paths: &[IgnoredPathEntry],
) -> Vec<NodeId> {
    if tree.is_empty() {
        return Vec::new();
    }

    let mut claimed: HashSet<NodeId> = HashSet::new();
    let mut has_claimed_descendant: HashSet<NodeId> = HashSet::new();
    if let Some(cls) = classification {
        for item in &cls.items {
            claimed.insert(item.node_id);
            let mut cur = tree.get(item.node_id).and_then(|n| n.parent);
            while let Some(anc) = cur {
                has_claimed_descendant.insert(anc);
                cur = tree.get(anc).and_then(|n| n.parent);
            }
        }
    }

    let root_id = tree.root_id();
    let Some(root_node) = tree.get(root_id) else {
        return Vec::new();
    };

    let mut found: Vec<(NodeId, u64)> = Vec::new();
    let mut stack: Vec<(NodeId, String, usize)> = vec![(root_id, root_node.name.clone(), 0)];

    while let Some((dir_id, dir_path, depth)) = stack.pop() {
        for child_id in tree.children(dir_id) {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if !child.is_dir || child.is_meta || child.is_name_surrogate_reparse() {
                continue;
            }
            if child.allocated_bytes < UNKNOWN_HEAVYWEIGHT_MIN_BYTES {
                continue;
            }
            if claimed.contains(&child_id) {
                continue;
            }

            let child_path = join_win_path(&dir_path, &child.name);
            if engine.blacklist().is_protected_subtree_pruned(&child_path)
                || is_path_ignored(&child_path, ignored_paths)
            {
                continue;
            }

            let is_container = engine.blacklist().is_fingerprint_excluded(&child_path);
            if !is_container && !has_claimed_descendant.contains(&child_id) && depth >= 1 {
                found.push((child_id, child.allocated_bytes));
                continue;
            }

            if depth < 4 {
                stack.push((child_id, child_path, depth + 1));
            }
        }
    }

    found.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0 .0.cmp(&b.0 .0)));
    found.into_iter().map(|(id, _)| id).collect()
}

fn compute_unknown_heavyweights(
    tree: &DirectoryTree,
    classification: Option<&TreeClassification>,
    engine: &CompiledRuleEngine,
    ignored_paths: &[IgnoredPathEntry],
) -> (usize, u64) {
    let nodes = collect_unknown_heavyweight_nodes(tree, classification, engine, ignored_paths);
    let total_bytes = nodes
        .iter()
        .filter_map(|&id| tree.get(id))
        .fold(0u64, |acc, n| acc.saturating_add(n.allocated_bytes));
    (nodes.len(), total_bytes)
}

fn is_same_or_descendant(candidate_norm: &str, ancestor_norm: &str) -> bool {
    if candidate_norm == ancestor_norm {
        return true;
    }
    candidate_norm
        .strip_prefix(ancestor_norm)
        .is_some_and(|rest| rest.starts_with('\\'))
}

/// Locates the built-in `rules/` directory across bundled release, portable, and dev layouts.
pub fn resolve_builtin_rules_dir(resource_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(res) = resource_dir {
        let bundled = res.join("rules");
        if contains_yaml_file(&bundled) {
            return Some(bundled);
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            let adjacent = exe_dir.join("rules");
            if contains_yaml_file(&adjacent) {
                return Some(adjacent);
            }
        }
    }

    #[cfg(any(debug_assertions, test))]
    {
        let dev_repo_rules = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../rules");
        if contains_yaml_file(&dev_repo_rules) {
            return Some(dev_repo_rules);
        }
    }

    None
}

fn contains_yaml_file(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let path = entry.path();
        path.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml")
                })
    })
}

fn load_snapshot_preview_top_dirs(
    store: &SnapshotStore,
    snapshot_id: &str,
    canonical_volume: &str,
) -> Vec<SnapshotPreviewDirDto> {
    let root_nodes = store
        .load_children(snapshot_id, ROOT_PARENT_HASH)
        .unwrap_or_default();
    let (root_hash, root_prefix) = if let Some(root) = root_nodes.first() {
        (root.path_hash, root.name.clone())
    } else {
        let fallback_root = format!("{canonical_volume}\\");
        (compute_path_hash(&fallback_root), fallback_root)
    };

    let children = store
        .load_children(snapshot_id, root_hash)
        .unwrap_or_default();
    let has_nonzero = children.iter().any(|c| c.allocated_bytes > 0);
    children
        .into_iter()
        .filter(|c| !has_nonzero || c.allocated_bytes > 0)
        .take(MAX_SNAPSHOT_PREVIEW_DIRS)
        .map(|child| SnapshotPreviewDirDto {
            path_hash: encode_path_hash(child.path_hash),
            full_path: join_win_path(&root_prefix, &child.name),
            name: child.name,
            allocated_bytes: child.allocated_bytes,
            file_count: child.file_count,
            is_dir: child.is_dir,
        })
        .collect()
}

fn is_stale_downloads_installer_or_archive(file_name: &str) -> bool {
    let Some(ext) = Path::new(file_name).extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "exe" | "msi" | "msix" | "appx" | "iso" | "zip" | "7z" | "rar"
    )
}

/// Scans the already-loaded in-memory directory tree (zero extra disk IO) for stale installers,
/// disc images, and archives inside `%USERPROFILE%\Downloads` matching all 4 criteria in Spec 06 §6.3:
/// 1. `!is_dir && !is_meta && !is_cloud_placeholder && !is_hardlink_duplicate`;
/// 2. Extension in `.exe/.msi/.msix/.appx/.iso/.zip/.7z/.rar`;
/// 3. `allocated_bytes >= 50 MiB` and `modified_time_ms > 0` with age `>= 30 days`;
/// 4. Not covered by user ignored paths.
///
/// Surfaces a read-only recommendation only when matched total `>= 200 MiB`.
pub(crate) fn compute_stale_downloads_hint(
    tree: &DirectoryTree,
    dir_hash_index: &HashMap<u64, NodeId>,
    user_profile: &str,
    canonical_volume: &str,
    ignored_paths: &[IgnoredPathEntry],
    now_ms: i64,
) -> Option<StaleDownloadsHintDto> {
    let profile_trimmed = user_profile.trim().trim_end_matches(['\\', '/']);
    if profile_trimmed.len() < 2 {
        return None;
    }
    let downloads_path = format!("{profile_trimmed}\\Downloads");
    let downloads_vol = normalize_volume(&downloads_path[..2]).ok()?;
    if !downloads_vol.eq_ignore_ascii_case(canonical_volume) {
        return None;
    }
    if is_path_ignored(&downloads_path, ignored_paths) {
        return None;
    }

    let downloads_hash = compute_path_hash(&downloads_path);
    let downloads_node_id = *dir_hash_index.get(&downloads_hash)?;
    let downloads_node = tree.get(downloads_node_id)?;
    if !downloads_node.is_dir || downloads_node.is_reparse_point {
        return None;
    }

    let min_age_ms = i64::from(STALE_DOWNLOADS_MIN_AGE_DAYS) * MILLIS_PER_DAY;
    let mut stack = vec![downloads_node_id];
    let mut file_count: usize = 0;
    let mut total_bytes: u64 = 0;

    while let Some(dir_id) = stack.pop() {
        for child_id in tree.children(dir_id) {
            let Some(child) = tree.get(child_id) else {
                continue;
            };
            if child.is_reparse_point {
                continue;
            }
            if child.is_dir {
                let dir_path = tree.full_path(child_id);
                if !is_path_ignored(&dir_path, ignored_paths) {
                    stack.push(child_id);
                }
                continue;
            }
            if child.is_meta
                || child.is_cloud_placeholder
                || child.is_hardlink_duplicate
                || child.allocated_bytes < STALE_DOWNLOADS_MIN_FILE_BYTES
                || child.modified_time_ms <= 0
                || now_ms.saturating_sub(child.modified_time_ms) < min_age_ms
                || !is_stale_downloads_installer_or_archive(&child.name)
            {
                continue;
            }
            let file_path = tree.full_path(child_id);
            if is_path_ignored(&file_path, ignored_paths) {
                continue;
            }
            file_count += 1;
            total_bytes = total_bytes.saturating_add(child.allocated_bytes);
        }
    }

    if file_count > 0 && total_bytes >= STALE_DOWNLOADS_MIN_TOTAL_BYTES {
        Some(StaleDownloadsHintDto {
            downloads_path,
            file_count,
            total_bytes,
            min_age_days: STALE_DOWNLOADS_MIN_AGE_DAYS,
        })
    } else {
        None
    }
}

fn select_default_volume(volumes: &[VolumeDriveInfo]) -> String {
    if let Some(sys) = volumes
        .iter()
        .find(|v| v.is_system_drive || v.volume.eq_ignore_ascii_case("C:"))
    {
        return sys.volume.clone();
    }
    if let Some(fixed) = volumes.iter().find(|v| v.drive_type == "fixed") {
        return fixed.volume.clone();
    }
    volumes
        .first()
        .map(|v| v.volume.clone())
        .unwrap_or_else(|| "C:".to_string())
}

static CONFIG_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Loads built-in + user YAML rules and compiles the engine; if any hand-edited or invalid user
/// rule under `<data_dir>/rules/` fails parsing or compilation, degrades gracefully to built-in
/// rules only so startup never silently crashes in release builds.
fn load_and_compile_rules_with_fallback(
    builtin_rules_dir: &Path,
    user_rules_dir: &Path,
    env: EnvContext,
    dynamic_paths: &DynamicPathHints,
) -> Result<
    (
        CompiledRuleEngine,
        Vec<EnvRedirectCatalogEntry>,
        usize,
        usize,
    ),
    String,
> {
    let try_with_user = || -> Result<(CompiledRuleEngine, Vec<EnvRedirectCatalogEntry>, usize, usize), String> {
        let rule_set = load_rules_with_user_overrides(builtin_rules_dir, Some(user_rules_dir))
            .map_err(|err| format!("failed to load YAML rules: {err}"))?;
        let builtin_rule_count = rule_set
            .rules()
            .iter()
            .filter(|r| r.source == RuleSource::Builtin)
            .count();
        let user_rule_count = rule_set
            .rules()
            .iter()
            .filter(|r| r.source == RuleSource::User)
            .count();
        let env_redirect_catalog = extract_env_redirect_catalog(rule_set.rules(), &env);
        let rule_engine = CompiledRuleEngine::compile_with_dynamic_paths(
            rule_set,
            env.clone(),
            FingerprintConfig::default(),
            dynamic_paths,
        )
        .map_err(|err| format!("failed to compile YAML rule engine: {err}"))?;
        Ok((
            rule_engine,
            env_redirect_catalog,
            builtin_rule_count,
            user_rule_count,
        ))
    };

    match try_with_user() {
        Ok(loaded) => Ok(loaded),
        Err(user_err) => {
            eprintln!(
                "[DiskPulse][WARN] failed to load/compile user rules under '{}': {user_err}; falling back to built-in rules only",
                user_rules_dir.display()
            );
            let rule_set = load_rules_with_user_overrides(builtin_rules_dir, None)
                .map_err(|err| format!("failed to load built-in YAML rules: {err}"))?;
            let builtin_rule_count = rule_set
                .rules()
                .iter()
                .filter(|r| r.source == RuleSource::Builtin)
                .count();
            let env_redirect_catalog = extract_env_redirect_catalog(rule_set.rules(), &env);
            let rule_engine = CompiledRuleEngine::compile_with_dynamic_paths(
                rule_set,
                env,
                FingerprintConfig::default(),
                dynamic_paths,
            )
            .map_err(|err| format!("failed to compile built-in YAML rule engine: {err}"))?;
            Ok((rule_engine, env_redirect_catalog, builtin_rule_count, 0))
        }
    }
}

fn backup_corrupt_config(path: &Path) -> Option<PathBuf> {
    let ts = current_epoch_ms().max(0);
    let parent = path.parent()?;
    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config.json");
    for attempt in 0..16u32 {
        let candidate_name = if attempt == 0 {
            format!("{base_name}.corrupt.{ts}")
        } else {
            format!("{base_name}.corrupt.{ts}.{attempt}")
        };
        let dest = parent.join(candidate_name);
        if !dest.exists() && fs::rename(path, &dest).is_ok() {
            return Some(dest);
        }
    }
    None
}

fn load_or_default_config(path: &Path) -> Result<AppConfig, String> {
    if !path.exists() {
        return Ok(AppConfig::default());
    }
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(err) => {
            eprintln!(
                "[DiskPulse][WARN] failed to read config '{}': {err}; falling back to default config",
                path.display()
            );
            return Ok(AppConfig::default());
        }
    };
    let parsed = String::from_utf8(bytes)
        .map_err(|err| format!("invalid UTF-8: {err}"))
        .and_then(|text| serde_json::from_str::<AppConfig>(&text).map_err(|err| err.to_string()));
    match parsed {
        Ok(mut cfg) => {
            cfg.preferences = cfg.preferences.sanitized();
            Ok(cfg)
        }
        Err(err) => {
            let backup = backup_corrupt_config(path);
            eprintln!(
                "[DiskPulse][WARN] corrupt config '{}' ({err}); backed up to {:?} and fell back to default config",
                path.display(),
                backup
            );
            Ok(AppConfig::default())
        }
    }
}

fn save_config(path: &Path, config: &AppConfig) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "failed to create config parent dir '{}': {err}",
                parent.display()
            )
        })?;
    }
    let serialized = serde_json::to_string_pretty(config)
        .map_err(|err| format!("failed to serialize config: {err}"))?;
    let seq = CONFIG_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config.json");
    let tmp_name = format!("{base_name}.tmp.{}.{seq}", std::process::id());
    let tmp_path = path
        .parent()
        .map(|p| p.join(&tmp_name))
        .unwrap_or_else(|| PathBuf::from(&tmp_name));

    let write_res = (|| -> Result<(), String> {
        let mut file = File::create(&tmp_path).map_err(|err| {
            format!(
                "failed to create temp config '{}': {err}",
                tmp_path.display()
            )
        })?;
        file.write_all(serialized.as_bytes()).map_err(|err| {
            format!(
                "failed to write temp config '{}': {err}",
                tmp_path.display()
            )
        })?;
        file.sync_all()
            .map_err(|err| format!("failed to sync temp config '{}': {err}", tmp_path.display()))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to commit config '{}': {err}",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

    use core_mft::{encode_tree_binary, walk_directory_tree, WalkOptions};
    use core_protocol::{
        resolve_data_dir_with, BackendKind, DataDirMode, GhostBreakdown, HelperConnectionState,
        HelperStatus, InstalledSoftwareInventoryPayload, IpcError, IpcErrorCode, PongInfo,
        ScanMode, ScanVolumeIpcOutput, ScanVolumeIpcRequest, ScanVolumeMeta, SurgeContributor,
        SurgeWindowKind, SystemHighlight, SystemHighlightKind, UsnSurgeAlert, UsnTelemetrySnapshot,
        UsnVolumeTelemetry, DEFAULT_HELPER_IDLE_TIMEOUT_SECS, PORTABLE_SUBDIR, SERVICE_NAME,
    };
    use diskpulse_service::ServiceRuntimeStatus;

    use crate::notifier::{DesktopNotificationSeverity, NotificationBackend};

    use super::*;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct SandboxDir {
        path: PathBuf,
    }

    impl SandboxDir {
        fn new(label: &str) -> Self {
            let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "diskpulse_desktop_{label}_{}_{}",
                std::process::id(),
                seq
            ));
            fs::create_dir_all(&path).expect("failed to create test sandbox");
            Self { path }
        }
    }

    impl Drop for SandboxDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    enum StubScanBehavior {
        Unsupported,
        CancelUac,
        Fixture {
            summary: Box<VolumeSummary>,
            tree: DirectoryTree,
        },
    }

    struct StubBackend {
        connected: AtomicBool,
        shutdown_calls: AtomicUsize,
        scan_behavior: Mutex<StubScanBehavior>,
    }

    impl StubBackend {
        fn new() -> Self {
            Self {
                connected: AtomicBool::new(false),
                shutdown_calls: AtomicUsize::new(0),
                scan_behavior: Mutex::new(StubScanBehavior::Unsupported),
            }
        }

        fn with_behavior(behavior: StubScanBehavior) -> Self {
            Self {
                connected: AtomicBool::new(false),
                shutdown_calls: AtomicUsize::new(0),
                scan_behavior: Mutex::new(behavior),
            }
        }
    }

    impl PrivilegedBackend for StubBackend {
        fn backend_kind(&self) -> BackendKind {
            BackendKind::OnDemandHelper
        }

        fn status(&self) -> HelperStatus {
            if self.connected.load(Ordering::SeqCst) {
                HelperStatus {
                    backend_kind: BackendKind::OnDemandHelper,
                    state: HelperConnectionState::Connected,
                    helper_pid: Some(4242),
                    is_elevated: true,
                    pipe_name: Some(
                        r"\\.\pipe\DiskPulse.Helper.1000.0123456789abcdef0123456789abcdef"
                            .to_string(),
                    ),
                    uptime_ms: Some(1200),
                    idle_timeout_ms: DEFAULT_HELPER_IDLE_TIMEOUT_SECS * 1000,
                    remaining_idle_ms: Some(298_800),
                    last_error: None,
                }
            } else {
                HelperStatus::stopped(
                    BackendKind::OnDemandHelper,
                    DEFAULT_HELPER_IDLE_TIMEOUT_SECS * 1000,
                )
            }
        }

        fn ping(&self, _user_ctx: &UserContext) -> Result<PongInfo, IpcError> {
            Err(IpcError::new(
                IpcErrorCode::UnsupportedCommand,
                "stub backend",
            ))
        }

        fn scan_volume(
            &self,
            _user_ctx: &UserContext,
            _req: &ScanVolumeIpcRequest,
        ) -> Result<ScanVolumeIpcOutput, IpcError> {
            let guard = self.scan_behavior.lock().unwrap();
            match &*guard {
                StubScanBehavior::Unsupported => Err(IpcError::new(
                    IpcErrorCode::UnsupportedCommand,
                    "stub backend",
                )),
                StubScanBehavior::CancelUac => Err(IpcError::new(
                    IpcErrorCode::ElevationCancelled,
                    "User cancelled the UAC elevation prompt",
                )),
                StubScanBehavior::Fixture { summary, tree } => {
                    self.connected.store(true, Ordering::SeqCst);
                    let payload = encode_tree_binary(tree).expect("fixture tree should encode");
                    Ok(ScanVolumeIpcOutput {
                        meta: ScanVolumeMeta {
                            summary: (**summary).clone(),
                            fallback_reason: None,
                            mft_record_count: Some(tree.len() as u64),
                            binary_node_count: tree.len() as u32,
                            binary_byte_len: payload.len() as u64,
                        },
                        binary_tree_payload: payload,
                    })
                }
            }
        }

        fn collect_software_inventory(
            &self,
            _user_ctx: &UserContext,
        ) -> Result<InstalledSoftwareInventoryPayload, IpcError> {
            Err(IpcError::new(
                IpcErrorCode::UnsupportedCommand,
                "stub backend",
            ))
        }

        fn shutdown(&self) -> Result<(), IpcError> {
            self.connected.store(false, Ordering::SeqCst);
            self.shutdown_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    fn test_user_ctx() -> UserContext {
        UserContext {
            user_sid: "S-1-5-21-100-200-300-1001".to_string(),
            user_profile: r"C:\Users\TestUser".to_string(),
            local_app_data: r"C:\Users\TestUser\AppData\Local".to_string(),
            username: Some("TestUser".to_string()),
            user_env_overrides: BTreeMap::new(),
        }
    }

    fn test_env() -> EnvContext {
        EnvContext::from_user_context(
            r"C:\Users\TestUser",
            Some(r"C:\Users\TestUser\AppData\Local"),
            &BTreeMap::new(),
        )
    }

    fn build_fixture_scan(
        sandbox: &SandboxDir,
        extra_uv_bytes: usize,
    ) -> (VolumeSummary, DirectoryTree) {
        let root = sandbox.path.join("fake_c");
        let uv_cache = root.join(r"Users\TestUser\AppData\Local\uv\cache");
        let misc = root.join(r"Users\TestUser\Documents");
        fs::create_dir_all(&uv_cache).unwrap();
        fs::create_dir_all(&misc).unwrap();

        // Write a 2 MiB file inside uv cache so Diff passes the 1 MiB noise threshold.
        fs::write(
            uv_cache.join("wheel.bin"),
            vec![0xAB; 2 * 1024 * 1024 + extra_uv_bytes],
        )
        .unwrap();
        fs::write(misc.join("readme.txt"), b"hello diskpulse").unwrap();

        let tree = walk_directory_tree(&root, "C:", &WalkOptions::default()).unwrap();
        let file_allocated = tree.stats().file_allocated;
        let ghost_bytes = 20 * 1024 * 1024_u64;
        let total_used = file_allocated + ghost_bytes;
        let total_capacity = 512 * 1024 * 1024 * 1024_u64;
        let free_bytes = total_capacity - total_used;

        let summary = VolumeSummary {
            volume: "C:".to_string(),
            label: Some("Windows".to_string()),
            filesystem: Some("NTFS".to_string()),
            scan_mode: ScanMode::MftRaw,
            total_capacity,
            free_bytes,
            total_used,
            file_allocated,
            ghost_bytes,
            meta_file_bytes: 0,
            total_files: tree.stats().total_files,
            total_dirs: tree.stats().total_dirs,
            scanned_at: 1_765_100_000_000 + extra_uv_bytes as i64,
            scan_duration_ms: 850,
            ghost_breakdown: GhostBreakdown {
                vss_bytes: 12 * 1024 * 1024,
                vss_available: true,
                unaccounted_meta_bytes: 8 * 1024 * 1024,
            },
            system_highlights: vec![SystemHighlight {
                kind: SystemHighlightKind::Hiberfil,
                name: "hiberfil.sys".to_string(),
                path: r"C:\hiberfil.sys".to_string(),
                allocated_bytes: 16 * 1024 * 1024 * 1024,
                logical_bytes: 16 * 1024 * 1024 * 1024,
                compactable_hole_bytes: None,
                included_in_file_allocated: true,
                note: Some("休眠文件，已计入文件实占".to_string()),
            }],
        };

        (summary, tree)
    }

    #[test]
    fn initializes_portable_mode_loads_builtin_and_user_rules_and_persists_theme() {
        let sandbox = SandboxDir::new("portable_bootstrap");
        let exe_dir = sandbox.path.join("exe");
        let local_app = sandbox.path.join("localappdata");
        fs::create_dir_all(&exe_dir).unwrap();
        fs::create_dir_all(&local_app).unwrap();

        let data_dir = resolve_data_dir_with(&exe_dir, Some(&local_app)).unwrap();
        assert_eq!(data_dir.mode, DataDirMode::Portable);

        // Add one custom user rule to verify overlay loading
        let user_rules_dir = data_dir.user_rules_dir();
        fs::create_dir_all(&user_rules_dir).unwrap();
        fs::write(
            user_rules_dir.join("custom.yaml"),
            r#"
id: user_custom_demo_cache
name: Demo Cache
category: ai_dev
risk_level: safe
match:
  paths:
    - "%LOCALAPPDATA%\\DemoApp\\Cache"
explain:
  summary: "Demo cache"
  impact: "Rebuilt automatically"
actions:
  - type: quarantine
    label: "Move to quarantine"
"#,
        )
        .unwrap();

        let builtin_rules_dir = resolve_builtin_rules_dir(None)
            .expect("repo rules/ directory should be resolvable in dev/test");
        let backend = Arc::new(StubBackend::new());

        let state = DesktopState::initialize_with(
            "1.0.0".to_string(),
            data_dir.clone(),
            &builtin_rules_dir,
            test_env(),
            test_user_ctx(),
            false,
            backend.clone(),
        )
        .expect("DesktopState should initialize cleanly");

        assert!(state.data_dir().db_path().is_file());

        let dto = state
            .build_bootstrap_dto_with_volumes(vec![VolumeDriveInfo {
                volume: "C:".to_string(),
                label: Some("Windows".to_string()),
                filesystem: Some("NTFS".to_string()),
                drive_type: "fixed".to_string(),
                total_capacity: 500_000_000_000,
                free_bytes: 200_000_000_000,
                total_used: 300_000_000_000,
                is_ntfs: true,
                is_system_drive: true,
            }])
            .unwrap();

        assert_eq!(dto.data_dir.mode, DataDirMode::Portable);
        assert!(
            dto.builtin_rule_count >= 76,
            "expected >= 76 built-in rules, got {}",
            dto.builtin_rule_count
        );
        assert_eq!(dto.user_rule_count, 1);
        assert_eq!(dto.theme, ThemeMode::Dark);
        assert_eq!(dto.default_volume, "C:");
        assert!(!dto.is_ui_elevated);

        // Persist theme toggle and confirm disk persistence
        state.set_theme(ThemeMode::Light).unwrap();
        let reloaded = load_or_default_config(&data_dir.config_path()).unwrap();
        assert_eq!(reloaded.theme, ThemeMode::Light);

        state.shutdown_backend();
        assert_eq!(backend.shutdown_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn initializes_local_app_data_fallback_when_portable_dir_is_blocked() {
        let sandbox = SandboxDir::new("fallback_bootstrap");
        let exe_dir = sandbox.path.join("readonly_exe");
        let local_app = sandbox.path.join("localappdata");
        fs::create_dir_all(&exe_dir).unwrap();
        fs::create_dir_all(&local_app).unwrap();

        // Block `<exe_dir>\data` deterministically with a regular file
        fs::write(exe_dir.join(PORTABLE_SUBDIR), b"blocked").unwrap();

        let data_dir = resolve_data_dir_with(&exe_dir, Some(&local_app)).unwrap();
        assert_eq!(data_dir.mode, DataDirMode::LocalAppData);
        assert!(data_dir.fallback_reason.is_some());

        let builtin_rules_dir = resolve_builtin_rules_dir(None).unwrap();
        let backend = Arc::new(StubBackend::new());

        let state = DesktopState::initialize_with(
            "1.0.0".to_string(),
            data_dir,
            &builtin_rules_dir,
            test_env(),
            test_user_ctx(),
            false,
            backend,
        )
        .unwrap();

        let dto = state.build_bootstrap_dto_with_volumes(vec![]).unwrap();
        assert_eq!(dto.data_dir.mode, DataDirMode::LocalAppData);
        assert_eq!(dto.default_volume, "C:");
        assert!(
            dto.builtin_rule_count >= 76,
            "expected >= 76 built-in rules, got {}",
            dto.builtin_rule_count
        );
        assert_eq!(dto.user_rule_count, 0);
    }

    #[test]
    fn scan_volume_populates_home_overview_snapshots_and_survives_helper_release() {
        let sandbox = SandboxDir::new("home_overview_flow");
        let exe_dir = sandbox.path.join("exe");
        let local_app = sandbox.path.join("localappdata");
        fs::create_dir_all(&exe_dir).unwrap();
        fs::create_dir_all(&local_app).unwrap();
        let data_dir = resolve_data_dir_with(&exe_dir, Some(&local_app)).unwrap();
        let builtin_rules_dir = resolve_builtin_rules_dir(None).unwrap();

        let (summary_v1, tree_v1) = build_fixture_scan(&sandbox, 0);
        let backend = Arc::new(StubBackend::with_behavior(StubScanBehavior::Fixture {
            summary: Box::new(summary_v1),
            tree: tree_v1,
        }));

        let state = DesktopState::initialize_with(
            "1.0.0".to_string(),
            data_dir,
            &builtin_rules_dir,
            test_env(),
            test_user_ctx(),
            false,
            backend.clone(),
        )
        .unwrap();

        let empty_inventory = InstalledSoftwareInventory::default();
        let session1 = state
            .scan_volume_with_inventory(
                "C:",
                true,
                true,
                Some("初始基线".to_string()),
                &empty_inventory,
            )
            .unwrap();
        assert_eq!(
            session1.helper_status.state,
            HelperConnectionState::Connected
        );
        let snap1 = session1
            .saved_snapshot
            .expect("auto snapshot should be saved");
        assert_eq!(snap1.meta.label, "初始基线");
        assert!(session1.classification_counts.safe >= 1);

        // Simulate a second scan with +3 MiB growth in uv cache
        let (summary_v2, tree_v2) = build_fixture_scan(&sandbox, 3 * 1024 * 1024);
        *backend.scan_behavior.lock().unwrap() = StubScanBehavior::Fixture {
            summary: Box::new(summary_v2),
            tree: tree_v2,
        };
        let _session2 = state
            .scan_volume_with_inventory("C:", true, false, None, &empty_inventory)
            .unwrap();

        // Release elevated Helper immediately; cached scan & overview MUST remain available!
        let after_release = state.release_helper().unwrap();
        assert_eq!(after_release.state, HelperConnectionState::Stopped);
        assert_eq!(backend.shutdown_calls.load(Ordering::SeqCst), 1);

        let overview = state
            .build_home_overview_with_volumes("C:", Some(&snap1.meta.id), &[])
            .unwrap();
        assert!(overview.summary.is_some());
        assert_eq!(
            overview.active_base_snapshot_id.as_deref(),
            Some(snap1.meta.id.as_str())
        );
        let delta = overview
            .delta_vs_base
            .expect("delta_vs_base should be computed");
        assert!(delta.delta_file_allocated > 0);
        assert!(!overview.top_growth.is_empty());
        assert_eq!(overview.top_growth[0].path_hash.len(), 16);
        assert!(!overview.quick_wins.is_empty());
        assert!(overview.reclaimable_estimate_bytes > 0);

        // Manual snapshot CRUD: create pinned, rename, reject unforced delete, unpin, delete
        let manual = state.create_snapshot("C:", "升级前备份", true).unwrap();
        assert!(manual.meta.is_pinned);
        assert_eq!(manual.meta.label, "升级前备份");

        let renamed = state
            .rename_snapshot(&manual.meta.id, "升级前基线 v2")
            .unwrap();
        assert_eq!(renamed.label, "升级前基线 v2");

        let pinned_err = state.delete_snapshot(&manual.meta.id, false).unwrap_err();
        assert_eq!(pinned_err.code, "snapshot_pinned");

        let unpinned = state.set_snapshot_pinned(&manual.meta.id, false).unwrap();
        assert!(!unpinned.is_pinned);
        assert!(state.delete_snapshot(&manual.meta.id, false).unwrap());
    }

    #[test]
    fn propagates_elevation_cancelled_code_for_frontend_fallback_prompt() {
        let sandbox = SandboxDir::new("uac_cancel");
        let exe_dir = sandbox.path.join("exe");
        let local_app = sandbox.path.join("localappdata");
        fs::create_dir_all(&exe_dir).unwrap();
        fs::create_dir_all(&local_app).unwrap();
        let data_dir = resolve_data_dir_with(&exe_dir, Some(&local_app)).unwrap();
        let builtin_rules_dir = resolve_builtin_rules_dir(None).unwrap();

        let backend = Arc::new(StubBackend::with_behavior(StubScanBehavior::CancelUac));
        let state = DesktopState::initialize_with(
            "1.0.0".to_string(),
            data_dir,
            &builtin_rules_dir,
            test_env(),
            test_user_ctx(),
            false,
            backend,
        )
        .unwrap();

        let err = state
            .scan_volume_with_inventory(
                "C:",
                true,
                false,
                None,
                &InstalledSoftwareInventory::default(),
            )
            .unwrap_err();
        assert_eq!(err.code, "elevation_cancelled");
    }

    #[test]
    fn explorer_stock_diff_treemap_search_and_profile_work_after_helper_release() {
        use crate::dto::{ExplorerMode, ExplorerRiskFilter};
        use crate::explorer::{
            ExplorerChildrenRequest, SearchExplorerNodesRequest, TreemapTilesRequest,
        };

        let sandbox = SandboxDir::new("explorer_full_flow");
        let exe_dir = sandbox.path.join("exe");
        let local_app = sandbox.path.join("localappdata");
        fs::create_dir_all(&exe_dir).unwrap();
        fs::create_dir_all(&local_app).unwrap();
        let data_dir = resolve_data_dir_with(&exe_dir, Some(&local_app)).unwrap();
        let builtin_rules_dir = resolve_builtin_rules_dir(None).unwrap();

        // Populate extra folders so Treemap tail bucketing ("其他 (N 项)") is deterministically tested.
        let fake_c = sandbox.path.join("fake_c");
        for idx in 0..6 {
            let extra_dir = fake_c.join(format!("Bucket_{idx}"));
            fs::create_dir_all(&extra_dir).unwrap();
            fs::write(
                extra_dir.join(format!("blob_{idx}.dat")),
                vec![0x33; (idx + 1) * 16_384],
            )
            .unwrap();
        }

        let (summary_v1, tree_v1) = build_fixture_scan(&sandbox, 0);
        let backend = Arc::new(StubBackend::with_behavior(StubScanBehavior::Fixture {
            summary: Box::new(summary_v1),
            tree: tree_v1,
        }));

        let state = DesktopState::initialize_with(
            "1.0.0".to_string(),
            data_dir,
            &builtin_rules_dir,
            test_env(),
            test_user_ctx(),
            false,
            backend.clone(),
        )
        .unwrap();

        let empty_inventory = InstalledSoftwareInventory::default();
        let session1 = state
            .scan_volume_with_inventory(
                "C:",
                true,
                true,
                Some("基线 v1".to_string()),
                &empty_inventory,
            )
            .unwrap();
        let snap1 = session1.saved_snapshot.expect("v1 snapshot should exist");

        // Second scan grows uv\cache by +3 MiB so Diff has a clear growth chain C: -> Users -> TestUser -> AppData -> Local -> uv -> cache
        let (summary_v2, tree_v2) = build_fixture_scan(&sandbox, 3 * 1024 * 1024);
        *backend.scan_behavior.lock().unwrap() = StubScanBehavior::Fixture {
            summary: Box::new(summary_v2),
            tree: tree_v2,
        };
        let session2 = state
            .scan_volume_with_inventory(
                "C:",
                true,
                true,
                Some("增长后 v2".to_string()),
                &empty_inventory,
            )
            .unwrap();
        let snap2 = session2.saved_snapshot.expect("v2 snapshot should exist");

        // Release elevated Helper; Explorer queries must continue functioning uninterrupted.
        state.release_helper().unwrap();

        // 1. Stock mode root children + lazy expansion + hex path_hash contract
        let root_stock = state
            .get_explorer_children(&ExplorerChildrenRequest {
                volume: "C:".to_string(),
                mode: ExplorerMode::Stock,
                parent_path_hash: None,
                base_snapshot_id: Some(snap1.meta.id.clone()),
                target_snapshot_id: None,
                risk_filter: Some(ExplorerRiskFilter::All),
                query: None,
                noise_threshold_bytes: None,
                offset: Some(0),
                limit: Some(50),
            })
            .unwrap();
        assert_eq!(root_stock.parent_path, r"C:\");
        assert_eq!(root_stock.parent_path_hash.len(), 16);
        assert_eq!(root_stock.breadcrumbs.len(), 1);
        let users_row = root_stock
            .items
            .iter()
            .find(|r| r.name.eq_ignore_ascii_case("Users"))
            .expect("Users directory should exist at root");
        assert_eq!(users_row.path_hash.len(), 16);
        assert!(users_row.is_dir && users_row.has_children);
        assert!(users_row.delta_bytes.unwrap_or(0) > 0);

        // Expand C:\Users lazily via its 16-char hex hash
        let users_children = state
            .get_explorer_children(&ExplorerChildrenRequest {
                volume: "C:".to_string(),
                mode: ExplorerMode::Stock,
                parent_path_hash: Some(users_row.path_hash.clone()),
                base_snapshot_id: None,
                target_snapshot_id: None,
                risk_filter: Some(ExplorerRiskFilter::Safe),
                query: None,
                noise_threshold_bytes: None,
                offset: None,
                limit: None,
            })
            .unwrap();
        assert_eq!(users_children.breadcrumbs.len(), 2);
        assert!(users_children
            .items
            .iter()
            .any(|r| r.name.eq_ignore_ascii_case("TestUser")));

        // 2. Treemap tail aggregation into "其他 (N 项)" when max_tiles < total children
        let tm_stock = state
            .get_treemap_tiles(&TreemapTilesRequest {
                volume: "C:".to_string(),
                mode: ExplorerMode::Stock,
                root_path_hash: None,
                base_snapshot_id: None,
                target_snapshot_id: None,
                max_tiles: Some(4),
                risk_filter: Some(ExplorerRiskFilter::All),
                noise_threshold_bytes: None,
            })
            .unwrap();
        assert_eq!(tm_stock.tiles.len(), 4);
        let last_tile = tm_stock.tiles.last().unwrap();
        assert!(last_tile.is_other_bucket);
        assert!(last_tile.path_hash.is_none());
        assert!(last_tile.name.starts_with("其他 ("));
        let tiles_sum: u64 = tm_stock.tiles.iter().map(|t| t.metric_bytes).sum();
        assert_eq!(tiles_sum, tm_stock.total_metric_bytes);

        // 3. Diff mode preserves ancestor chain (preserve_ancestor_dirs: true) and supports two-snapshot diff
        let diff_root = state
            .get_explorer_children(&ExplorerChildrenRequest {
                volume: "C:".to_string(),
                mode: ExplorerMode::Diff,
                parent_path_hash: None,
                base_snapshot_id: Some(snap1.meta.id.clone()),
                target_snapshot_id: Some(snap2.meta.id.clone()),
                risk_filter: Some(ExplorerRiskFilter::All),
                query: None,
                noise_threshold_bytes: None,
                offset: None,
                limit: None,
            })
            .unwrap();
        assert_eq!(diff_root.mode, ExplorerMode::Diff);
        assert_eq!(
            diff_root.base_snapshot_id.as_deref(),
            Some(snap1.meta.id.as_str())
        );
        assert_eq!(
            diff_root.target_snapshot_id.as_deref(),
            Some(snap2.meta.id.as_str())
        );
        let diff_users = diff_root
            .items
            .iter()
            .find(|r| r.name.eq_ignore_ascii_case("Users"))
            .expect("Diff root should retain Users ancestor");
        assert!(diff_users.delta_bytes.unwrap_or(0) > 0);
        assert!(diff_users.has_children);

        // 4. Search across Stock and Diff modes
        let search_stock = state
            .search_explorer_nodes(&SearchExplorerNodesRequest {
                volume: "C:".to_string(),
                mode: ExplorerMode::Stock,
                query: "uv".to_string(),
                risk_filter: Some(ExplorerRiskFilter::Safe),
                base_snapshot_id: None,
                target_snapshot_id: None,
                offset: None,
                limit: Some(20),
            })
            .unwrap();
        assert!(!search_stock.items.is_empty());
        let uv_cache_row = search_stock
            .items
            .iter()
            .find(|r| r.full_path.to_lowercase().ends_with(r"\uv\cache"))
            .expect("uv\\cache should match safe search");
        assert_eq!(uv_cache_row.risk_state, RiskStateDto::Safe);

        let search_diff = state
            .search_explorer_nodes(&SearchExplorerNodesRequest {
                volume: "C:".to_string(),
                mode: ExplorerMode::Diff,
                query: "cache".to_string(),
                risk_filter: Some(ExplorerRiskFilter::Changed),
                base_snapshot_id: Some(snap1.meta.id),
                target_snapshot_id: None,
                offset: None,
                limit: Some(20),
            })
            .unwrap();
        assert!(!search_diff.items.is_empty());
        assert!(search_diff
            .items
            .iter()
            .all(|r| r.delta_bytes.unwrap_or(0) > 0));

        // 5. Layer 2 DirectoryProfile strictly preserves `file_contents_read == false`
        let profile = state
            .get_node_profile("C:", &uv_cache_row.path_hash, false)
            .unwrap();
        assert!(!profile.file_contents_read);
        assert_eq!(profile.path_hash, uv_cache_row.path_hash);
        assert!(profile
            .extensions_top
            .iter()
            .any(|ext| ext.extension == ".bin"));
    }

    #[test]
    fn rev_r1_046_startup_recovers_from_corrupt_config_and_broken_user_yaml_rules() {
        let sandbox = SandboxDir::new("rev_r1_046_recovery");
        let exe_dir = sandbox.path.join("exe");
        let fallback_dir = sandbox.path.join("local");
        fs::create_dir_all(&exe_dir).unwrap();
        fs::create_dir_all(&fallback_dir).unwrap();

        let data_dir = resolve_data_dir_with(&exe_dir, Some(&fallback_dir)).unwrap();
        fs::create_dir_all(data_dir.user_rules_dir()).unwrap();

        // 1. Corrupt truncated config.json + invalid user YAML syntax -> startup MUST NOT fail.
        fs::write(data_dir.config_path(), b"{ \"theme\": \"dark\", broken").unwrap();
        fs::write(
            data_dir.user_rules_dir().join("broken_syntax.yaml"),
            "rules:\n  - id: [unterminated\n",
        )
        .unwrap();

        let rules_dir = resolve_builtin_rules_dir(None).expect("repo rules dir");
        let backend = Arc::new(StubBackend::new());
        let state = DesktopState::initialize_with(
            "1.0.0".to_string(),
            data_dir.clone(),
            &rules_dir,
            test_env(),
            test_user_ctx(),
            false,
            backend.clone(),
        )
        .expect("corrupt config.json and broken user YAML must degrade cleanly on startup");

        let bootstrap = state.build_bootstrap_dto_with_volumes(vec![]).unwrap();
        assert_eq!(bootstrap.theme, ThemeMode::Dark);
        assert!(bootstrap.builtin_rule_count >= 70);
        assert_eq!(
            bootstrap.user_rule_count, 0,
            "broken user rules must fall back cleanly to built-in rules only"
        );

        // Corrupt config must have been backed up alongside data_dir.
        let backups: Vec<_> = fs::read_dir(&data_dir.root)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("config.json.corrupt.")
            })
            .collect();
        assert_eq!(backups.len(), 1, "expected corrupt config backup file");

        // Saving a fresh config must succeed atomically and be reloadable.
        state.set_theme(ThemeMode::Light).unwrap();
        let reloaded = load_or_default_config(&data_dir.config_path()).unwrap();
        assert_eq!(reloaded.theme, ThemeMode::Light);

        // 2. User YAML that parses cleanly but fails compilation (blacklist violation) must ALSO
        //    fall back to built-in rules only instead of crashing startup.
        fs::remove_file(data_dir.user_rules_dir().join("broken_syntax.yaml")).unwrap();
        fs::write(
            data_dir.user_rules_dir().join("blacklist_conflict.yaml"),
            "rules:\n  - id: bad-user-rule\n    name: Bad\n    category: system\n    risk_level: safe\n    match:\n      paths:\n        - \"C:\\\\Windows\\\\System32\"\n    explain:\n      summary: bad\n      impact: bad\n    actions:\n      - type: quarantine\n        label: delete\n",
        )
        .unwrap();

        let state2 = DesktopState::initialize_with(
            "1.0.0".to_string(),
            data_dir,
            &rules_dir,
            test_env(),
            test_user_ctx(),
            false,
            backend,
        )
        .expect("compile-failing user YAML must degrade cleanly to built-in rules");
        let b2 = state2.build_bootstrap_dto_with_volumes(vec![]).unwrap();
        assert!(b2.builtin_rule_count >= 70);
        assert_eq!(b2.user_rule_count, 0);
    }

    #[test]
    fn rev_r1_050_exact_auto_snapshot_id_avoids_self_diff_even_beyond_5s_gap() {
        let make_test_summary = |total_used: u64, scanned_at: i64| VolumeSummary {
            volume: "C:".to_string(),
            label: Some("Windows".to_string()),
            filesystem: Some("NTFS".to_string()),
            scan_mode: ScanMode::MftRaw,
            total_capacity: 500_000_000_000,
            total_used,
            free_bytes: 500_000_000_000u64.saturating_sub(total_used),
            file_allocated: total_used.saturating_sub(10_000_000_000),
            ghost_bytes: 10_000_000_000,
            meta_file_bytes: 0,
            total_files: 1_000,
            total_dirs: 100,
            scan_duration_ms: 42,
            ghost_breakdown: GhostBreakdown::from_ghost_and_vss(10_000_000_000, Some(0)),
            system_highlights: Vec::new(),
            scanned_at,
        };

        let live_summary = make_test_summary(260_000_000_000, 1_765_500_000_000);
        let prev_summary = make_test_summary(250_000_000_000, 1_765_400_000_000);

        // Simulate a 12-second delay between scanned_at and snapshot timestamp (> 5s heuristic).
        let snap_prev = SnapshotMeta::from_volume_summary(
            "snap_prev".to_string(),
            SnapshotTrigger::Manual,
            "昨日基线".to_string(),
            &prev_summary,
        );
        let mut snap_self = SnapshotMeta::from_volume_summary(
            "snap_self_auto".to_string(),
            SnapshotTrigger::AutoScan,
            "自动扫描 (C:)".to_string(),
            &live_summary,
        );
        snap_self.created_at = live_summary.scanned_at + 12_000;

        let snapshots = vec![snap_self, snap_prev];
        let base = select_active_base_snapshot(
            &snapshots,
            None,
            Some(&live_summary),
            Some("snap_self_auto"),
        )
        .expect("should select previous snapshot");
        assert_eq!(
            base.id, "snap_prev",
            "exact auto_snapshot_id must skip self auto-snapshot even when timestamp delta > 5s"
        );

        let points = build_trend_points(&snapshots, Some(&live_summary), Some("snap_self_auto"));
        assert_eq!(
            points.len(),
            2,
            "trend points must not append a duplicate live point when auto_snapshot_id matches latest"
        );
        assert!(points.iter().all(|p| !p.is_live));
    }

    #[test]
    fn e1_4_ingest_and_reload_rules_cache_and_recompute_software_attributions() {
        use core_rules::{AttributionConfidence, UninstallEntry, UninstallSource};

        let sandbox = SandboxDir::new("e1_4_attribution_cache");
        let exe_dir = sandbox.path.join("exe");
        let fallback_dir = sandbox.path.join("local");
        let root = sandbox.path.join("vol_c");
        fs::create_dir_all(&exe_dir).unwrap();
        fs::create_dir_all(&fallback_dir).unwrap();

        // Build a synthetic C:-rooted directory tree via `walk_directory_tree(&root, "C:", ...)`.
        let obsidian_data = root.join(r"Users\Alice\AppData\Roaming\Obsidian\vault_meta");
        let pf_obsidian = root.join(r"Program Files\Obsidian");
        fs::create_dir_all(&obsidian_data).unwrap();
        fs::create_dir_all(&pf_obsidian).unwrap();
        fs::write(obsidian_data.join("index.bin"), vec![1u8; 4096]).unwrap();
        fs::write(pf_obsidian.join("Obsidian.exe"), vec![2u8; 8192]).unwrap();

        let data_dir = resolve_data_dir_with(&exe_dir, Some(&fallback_dir)).unwrap();
        let rules_dir = resolve_builtin_rules_dir(None).expect("repo rules dir");

        let user_ctx = UserContext {
            user_sid: "S-1-5-21-1000-2000-3000-1001".to_string(),
            user_profile: r"C:\Users\Alice".to_string(),
            local_app_data: r"C:\Users\Alice\AppData\Local".to_string(),
            username: Some("Alice".to_string()),
            user_env_overrides: BTreeMap::new(),
        };
        let env = EnvContext::from_user_context(
            &user_ctx.user_profile,
            Some(&user_ctx.local_app_data),
            &user_ctx.user_env_overrides,
        );

        let tree = walk_directory_tree(&root, "C:", &WalkOptions::default()).unwrap();
        let file_allocated = tree.stats().file_allocated;
        let summary = VolumeSummary {
            volume: "C:".to_string(),
            label: Some("Windows".to_string()),
            filesystem: Some("NTFS".to_string()),
            scan_mode: ScanMode::MftRaw,
            total_capacity: 500_000_000_000,
            total_used: 100_000_000_000,
            free_bytes: 400_000_000_000,
            file_allocated,
            ghost_bytes: 100_000_000_000u64.saturating_sub(file_allocated),
            meta_file_bytes: 0,
            total_files: tree.stats().total_files,
            total_dirs: tree.stats().total_dirs,
            scan_duration_ms: 10,
            ghost_breakdown: GhostBreakdown::from_ghost_and_vss(0, Some(0)),
            system_highlights: Vec::new(),
            scanned_at: 1_765_600_000_000,
        };
        let backend = Arc::new(StubBackend::with_behavior(StubScanBehavior::Fixture {
            summary: Box::new(summary),
            tree,
        }));

        let state = DesktopState::initialize_with(
            "1.2.0-test".to_string(),
            data_dir.clone(),
            &rules_dir,
            env,
            user_ctx,
            false,
            backend,
        )
        .unwrap();

        let inventory = InstalledSoftwareInventory::from_entries(
            vec![UninstallEntry {
                registry_key: "Obsidian".to_string(),
                source: UninstallSource::Hklm64,
                display_name: Some("Obsidian".to_string()),
                publisher: Some("Dynalist Inc.".to_string()),
                install_location: Some(r"C:\Program Files\Obsidian".to_string()),
                uninstall_string: None,
                display_icon: None,
                is_system_component: false,
            }],
            vec![],
        );

        state
            .scan_volume_with_inventory("C:", true, false, None, &inventory)
            .unwrap();

        let pf_node_id;
        let roaming_node_id;
        {
            let scans = state.cached_scans().read().unwrap();
            let cached = scans.get("C:").expect("cached C: scan");
            assert_eq!(cached.software_index.entities().len(), 1);

            pf_node_id = cached
                .tree
                .find_by_path(r"C:\Program Files\Obsidian")
                .expect("Program Files\\Obsidian node");
            roaming_node_id = cached
                .tree
                .find_by_path(r"C:\Users\Alice\AppData\Roaming\Obsidian")
                .expect("AppData\\Roaming\\Obsidian node");

            assert_eq!(
                cached
                    .attributions_by_node
                    .get(&pf_node_id)
                    .map(|a| a.confidence),
                Some(AttributionConfidence::ExactPath)
            );
            assert_eq!(
                cached
                    .attributions_by_node
                    .get(&roaming_node_id)
                    .map(|a| a.confidence),
                Some(AttributionConfidence::StrongName)
            );
        }

        // Now save a personal YAML rule targeting `%APPDATA%\Obsidian` and reload:
        // Level 1 YAML rule must immediately claim `roaming_node_id` and evict it from Level 6 attributions!
        fs::create_dir_all(data_dir.user_rules_dir()).unwrap();
        let user_yaml = r#"
rules:
  - id: user-obsidian-data
    name: Obsidian 用户数据
    category: office
    risk_level: migrate
    match:
      paths:
        - "%APPDATA%\\Obsidian"
    explain:
      summary: "用户规则接管"
      impact: "可迁移"
    actions:
      - type: native_move
        label: "迁移指引"
"#;
        fs::write(data_dir.user_rules_dir().join("obsidian.yaml"), user_yaml).unwrap();

        let (_builtin, user_cnt) = state.reload_rules_and_reclassify().unwrap();
        assert_eq!(user_cnt, 1);

        {
            let scans = state.cached_scans().read().unwrap();
            let cached = scans.get("C:").expect("cached C: scan");
            assert!(
                cached.class_by_node.contains_key(&roaming_node_id),
                "reloaded YAML rule must classify AppData\\Roaming\\Obsidian"
            );
            assert!(
                !cached.attributions_by_node.contains_key(&roaming_node_id),
                "Level 1 YAML rule must supersede Level 6 attribution on reload"
            );
            assert_eq!(
                cached
                    .attributions_by_node
                    .get(&pf_node_id)
                    .map(|a| a.confidence),
                Some(AttributionConfidence::ExactPath),
                "unmatched Program Files\\Obsidian must keep ExactPath attribution across reload"
            );
        }
    }

    fn test_fixed_drive(volume: &str, free_bytes: u64, is_system_drive: bool) -> VolumeDriveInfo {
        VolumeDriveInfo {
            volume: volume.to_string(),
            label: Some(if is_system_drive { "Windows" } else { "Data" }.to_string()),
            filesystem: Some("NTFS".to_string()),
            drive_type: "fixed".to_string(),
            total_capacity: 512 * 1024 * 1024 * 1024,
            free_bytes,
            total_used: (512 * 1024 * 1024 * 1024_u64).saturating_sub(free_bytes),
            is_ntfs: true,
            is_system_drive,
        }
    }

    #[test]
    fn auto_baseline_snapshot_saves_on_first_scan_skips_within_interval_and_rolls_unpinned() {
        let sandbox = SandboxDir::new("e2_1_auto_baseline");
        let exe_dir = sandbox.path.join("portable_exe_dir");
        fs::create_dir_all(&exe_dir).unwrap();
        let data_dir =
            resolve_data_dir_with(&exe_dir, Some(&sandbox.path.join("fallback"))).unwrap();
        let rules_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../rules");

        let state = DesktopState::initialize_with(
            "1.3.0-test".to_string(),
            data_dir,
            &rules_dir,
            test_env(),
            test_user_ctx(),
            false,
            Arc::new(StubBackend::new()),
        )
        .unwrap();

        // Configure tight interval (2h) and small rolling cap (3 unpinned) to verify pruning.
        let prefs = state
            .update_user_preferences_with_volumes(
                &UpdateUserPreferencesRequest {
                    auto_snapshot_enabled: Some(true),
                    auto_snapshot_interval_hours: Some(2),
                    auto_snapshot_max_unpinned_per_volume: Some(3),
                    ..UpdateUserPreferencesRequest::default()
                },
                &[test_fixed_drive("C:", 120 * 1024 * 1024 * 1024, true)],
            )
            .unwrap();
        assert_eq!(prefs.auto_snapshot_interval_hours, 2);
        assert_eq!(prefs.auto_snapshot_max_unpinned_per_volume, 3);

        let empty_inv = InstalledSoftwareInventory::default();
        let base_ts = 1_765_000_000_000_i64;
        let hour_ms = 3_600_000_i64;

        // Legacy compatibility: apply_auto_baseline = false MUST NOT save snapshot.
        let (mut sum0, tree0) = build_fixture_scan(&sandbox, 0);
        sum0.scanned_at = base_ts;
        let legacy_sess = state
            .ingest_scan_result_with_baseline(
                "C:".to_string(),
                sum0,
                tree0,
                None,
                false,
                false,
                None,
                &empty_inv,
            )
            .unwrap();
        assert!(legacy_sess.saved_snapshot.is_none());
        assert_eq!(legacy_sess.pruned_auto_snapshot_count, 0);
        assert!(state.list_snapshots(Some("C:")).unwrap().is_empty());

        // 1) First UI scan with apply_auto_baseline = true -> saves "首次自动基线 (...)", unpinned.
        let (mut sum1, tree1) = build_fixture_scan(&sandbox, 0);
        sum1.scanned_at = base_ts;
        let s1 = state
            .ingest_scan_result_with_baseline(
                "C:".to_string(),
                sum1,
                tree1,
                None,
                false,
                true,
                None,
                &empty_inv,
            )
            .unwrap();
        let snap1 = s1
            .saved_snapshot
            .expect("first scan should save auto baseline");
        assert!(snap1.meta.label.starts_with("首次自动基线 ("));
        assert!(!snap1.meta.is_pinned);
        assert_eq!(snap1.meta.trigger_type, SnapshotTrigger::AutoScan);
        assert_eq!(s1.pruned_auto_snapshot_count, 0);

        // 2) Rescan 1 hour later (< 2h interval) -> skipped.
        let (mut sum2, tree2) = build_fixture_scan(&sandbox, 1024);
        sum2.scanned_at = base_ts + hour_ms;
        let s2 = state
            .ingest_scan_result_with_baseline(
                "C:".to_string(),
                sum2,
                tree2,
                None,
                false,
                true,
                None,
                &empty_inv,
            )
            .unwrap();
        assert!(s2.saved_snapshot.is_none());
        assert_eq!(state.list_snapshots(Some("C:")).unwrap().len(), 1);

        // Pin a manual baseline snapshot at base_ts + 0.5h — must NEVER be pruned.
        let pinned_manual = state.create_snapshot("C:", "手动钉选基线", true).unwrap();
        // Force its created_at back near base_ts + 30m so step 1 (+3h) exceeds the 2h interval.
        {
            let store = state.snapshot_store().lock().unwrap();
            store
                .connection()
                .execute(
                    "UPDATE snapshots SET created_at = ?1 WHERE id = ?2",
                    rusqlite::params![base_ts + 1_800_000, &pinned_manual.meta.id],
                )
                .unwrap();
        }

        // 3) Save 3 more interval-elapsed auto baselines (+3h, +6h, +9h):
        // total unpinned becomes 4 -> oldest unpinned (`snap1`) is pruned, keeping 3 unpinned + 1 pinned!
        let mut last_pruned = 0usize;
        for step in 1..=3_i64 {
            let (mut sum, tree) = build_fixture_scan(&sandbox, (step as usize) * 2048);
            sum.scanned_at = base_ts + (step * 3) * hour_ms;
            let sess = state
                .ingest_scan_result_with_baseline(
                    "C:".to_string(),
                    sum,
                    tree,
                    None,
                    false,
                    true,
                    None,
                    &empty_inv,
                )
                .unwrap();
            let saved = sess
                .saved_snapshot
                .expect("elapsed scan should save interval baseline");
            assert!(saved.meta.label.starts_with("自动基线 ("));
            assert!(!saved.meta.is_pinned);
            last_pruned = sess.pruned_auto_snapshot_count;
        }
        assert_eq!(
            last_pruned, 1,
            "4th unpinned snapshot should prune oldest 1 unpinned"
        );

        let remaining = state.list_snapshots(Some("C:")).unwrap();
        assert_eq!(
            remaining.len(),
            4,
            "3 unpinned + 1 protected pinned snapshot"
        );
        assert!(
            remaining
                .iter()
                .any(|s| s.id == pinned_manual.meta.id && s.is_pinned),
            "pinned snapshot must always survive rolling retention"
        );
        assert!(
            !remaining.iter().any(|s| s.id == snap1.meta.id),
            "oldest unpinned auto baseline should be pruned"
        );

        // 4) Disabling auto_snapshot_enabled skips saving even when elapsed >= interval.
        state
            .update_user_preferences_with_volumes(
                &UpdateUserPreferencesRequest {
                    auto_snapshot_enabled: Some(false),
                    ..UpdateUserPreferencesRequest::default()
                },
                &[test_fixed_drive("C:", 120 * 1024 * 1024 * 1024, true)],
            )
            .unwrap();
        let (mut sum_dis, tree_dis) = build_fixture_scan(&sandbox, 8192);
        sum_dis.scanned_at = base_ts + 48 * hour_ms;
        let disabled_sess = state
            .ingest_scan_result_with_baseline(
                "C:".to_string(),
                sum_dis,
                tree_dis,
                None,
                false,
                true,
                None,
                &empty_inv,
            )
            .unwrap();
        assert!(disabled_sess.saved_snapshot.is_none());
        assert_eq!(state.list_snapshots(Some("C:")).unwrap().len(), 4);
    }

    #[test]
    fn cold_start_home_overview_surfaces_readonly_snapshot_preview_without_fabricating_live_summary(
    ) {
        let sandbox = SandboxDir::new("e2_1_cold_start_preview");
        let exe_dir = sandbox.path.join("portable_exe_dir");
        fs::create_dir_all(&exe_dir).unwrap();
        let data_dir =
            resolve_data_dir_with(&exe_dir, Some(&sandbox.path.join("fallback"))).unwrap();
        let rules_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../rules");
        let volumes = vec![
            test_fixed_drive("C:", 160 * 1024 * 1024 * 1024, true),
            test_fixed_drive("D:", 400 * 1024 * 1024 * 1024, false),
        ];
        let empty_inv = InstalledSoftwareInventory::default();

        // First session: persist 2 snapshots with > 1 MiB growth so dual-snapshot Diff triggers too.
        {
            let first = DesktopState::initialize_with(
                "1.3.0-test".to_string(),
                data_dir.clone(),
                &rules_dir,
                test_env(),
                test_user_ctx(),
                false,
                Arc::new(StubBackend::new()),
            )
            .unwrap();

            // Before any snapshot exists, cold-start is NOT in preview mode.
            let empty_ov = first
                .build_home_overview_with_volumes("C:", None, &volumes)
                .unwrap();
            assert!(!empty_ov.is_snapshot_preview);
            assert!(empty_ov.preview_snapshot.is_none());
            assert!(empty_ov.preview_top_dirs.is_empty());
            assert!(empty_ov.summary.is_none());

            let (mut s1, t1) = build_fixture_scan(&sandbox, 0);
            s1.scanned_at = 1_765_000_000_000;
            first
                .ingest_scan_result_with_baseline(
                    "C:".to_string(),
                    s1,
                    t1,
                    None,
                    true,
                    false,
                    Some("历史基线 1".to_string()),
                    &empty_inv,
                )
                .unwrap();

            let (mut s2, t2) = build_fixture_scan(&sandbox, 3 * 1024 * 1024);
            s2.scanned_at = 1_765_100_000_000;
            first
                .ingest_scan_result_with_baseline(
                    "C:".to_string(),
                    s2,
                    t2,
                    None,
                    true,
                    false,
                    Some("历史基线 2".to_string()),
                    &empty_inv,
                )
                .unwrap();
        }

        // Cold restart: fresh DesktopState has empty `cached_scans` but reads SQLite snapshots.
        let cold = DesktopState::initialize_with(
            "1.3.0-test".to_string(),
            data_dir,
            &rules_dir,
            test_env(),
            test_user_ctx(),
            false,
            Arc::new(StubBackend::new()),
        )
        .unwrap();

        let preview_ov = cold
            .build_home_overview_with_volumes("C:", None, &volumes)
            .unwrap();
        assert!(
            preview_ov.summary.is_none(),
            "read-only snapshot preview must NEVER fabricate a live VolumeSummary"
        );
        assert!(preview_ov.is_snapshot_preview);
        let latest_snap = preview_ov
            .preview_snapshot
            .as_ref()
            .expect("preview_snapshot should point to latest persisted snapshot");
        assert_eq!(latest_snap.label, "历史基线 2");
        assert!(
            !preview_ov.preview_top_dirs.is_empty(),
            "preview_top_dirs should load level-1 snapshot children"
        );
        assert!(preview_ov.preview_top_dirs.len() <= MAX_SNAPSHOT_PREVIEW_DIRS);
        assert!(preview_ov
            .preview_top_dirs
            .iter()
            .all(|d| d.path_hash.len() == 16));
        // Descending sort invariant
        assert!(preview_ov
            .preview_top_dirs
            .windows(2)
            .all(|w| w[0].allocated_bytes >= w[1].allocated_bytes));
        // Dual-snapshot delta & top_growth work offline without live scan
        assert!(preview_ov.delta_vs_base.is_some());
        assert!(!preview_ov.top_growth.is_empty());
        assert_eq!(preview_ov.trend_points.len(), 2);

        // Once a live scan is ingested, preview mode turns off and live summary takes over.
        let (s3, t3) = build_fixture_scan(&sandbox, 3 * 1024 * 1024);
        cold.ingest_scan_result_with_baseline(
            "C:".to_string(),
            s3,
            t3,
            None,
            false,
            false,
            None,
            &empty_inv,
        )
        .unwrap();
        let live_ov = cold
            .build_home_overview_with_volumes("C:", None, &volumes)
            .unwrap();
        assert!(live_ov.summary.is_some());
        assert!(!live_ov.is_snapshot_preview);
        assert!(live_ov.preview_snapshot.is_none());
        assert!(live_ov.preview_top_dirs.is_empty());
    }

    #[test]
    fn user_preferences_smart_default_and_persistence_survive_restart() {
        let sandbox = SandboxDir::new("e2_1_user_prefs");
        let exe_dir = sandbox.path.join("portable_exe_dir");
        fs::create_dir_all(&exe_dir).unwrap();
        let data_dir =
            resolve_data_dir_with(&exe_dir, Some(&sandbox.path.join("fallback"))).unwrap();
        let rules_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../rules");

        let multi_volumes = vec![
            test_fixed_drive("C:", 120 * 1024 * 1024 * 1024, true),
            test_fixed_drive("D:", 500 * 1024 * 1024 * 1024, false),
        ];
        let single_volumes = vec![test_fixed_drive("C:", 120 * 1024 * 1024 * 1024, true)];

        {
            let state = DesktopState::initialize_with(
                "1.3.0-test".to_string(),
                data_dir.clone(),
                &rules_dir,
                test_env(),
                test_user_ctx(),
                false,
                Arc::new(StubBackend::new()),
            )
            .unwrap();

            // Multi-drive smart default -> Quarantine (7-day cross-drive reversible)
            let multi_boot = state
                .build_bootstrap_dto_with_volumes(multi_volumes.clone())
                .unwrap();
            assert_eq!(multi_boot.preferences.default_clean_mode, None);
            assert_eq!(
                multi_boot.preferences.effective_default_clean_mode,
                crate::dto::BatchCleanMode::Quarantine
            );
            assert!(multi_boot.preferences.has_cross_drive_quarantine_target);
            assert_eq!(multi_boot.ignored_path_count, 0);

            // Single-drive smart default -> DirectDelete (avoids same-drive confusion)
            let single_boot = state
                .build_bootstrap_dto_with_volumes(single_volumes.clone())
                .unwrap();
            assert_eq!(
                single_boot.preferences.effective_default_clean_mode,
                crate::dto::BatchCleanMode::DirectDelete
            );
            assert!(!single_boot.preferences.has_cross_drive_quarantine_target);

            // Reject invalid default_migrate_drive
            let bad = state.update_user_preferences_with_volumes(
                &UpdateUserPreferencesRequest {
                    default_migrate_drive: Some(Some("not-a-drive".to_string())),
                    ..UpdateUserPreferencesRequest::default()
                },
                &multi_volumes,
            );
            assert_eq!(bad.unwrap_err().code, "invalid_request");

            // Persist explicit DirectDelete override, migrate drive, and clamped snapshot bounds.
            let updated = state
                .update_user_preferences_with_volumes(
                    &UpdateUserPreferencesRequest {
                        volume: Some("C:".to_string()),
                        default_clean_mode: Some(Some(crate::dto::BatchCleanMode::DirectDelete)),
                        default_quarantine_policy: Some(
                            core_actions::QuarantineModePolicy::ForceCrossDrive,
                        ),
                        default_migrate_drive: Some(Some("d:\\".to_string())),
                        auto_snapshot_enabled: Some(true),
                        auto_snapshot_interval_hours: Some(9999),
                        auto_snapshot_max_unpinned_per_volume: Some(1),
                        ..UpdateUserPreferencesRequest::default()
                    },
                    &multi_volumes,
                )
                .unwrap();
            assert_eq!(
                updated.default_clean_mode,
                Some(crate::dto::BatchCleanMode::DirectDelete)
            );
            assert_eq!(
                updated.effective_default_clean_mode,
                crate::dto::BatchCleanMode::DirectDelete
            );
            assert_eq!(updated.default_migrate_drive.as_deref(), Some("D:"));
            assert_eq!(
                updated.auto_snapshot_interval_hours,
                MAX_AUTO_SNAPSHOT_INTERVAL_HOURS
            );
            assert_eq!(
                updated.auto_snapshot_max_unpinned_per_volume,
                MIN_AUTO_SNAPSHOT_MAX_UNPINNED
            );
        }

        // Reload fresh state from persisted config.json
        let reloaded = DesktopState::initialize_with(
            "1.3.0-test".to_string(),
            data_dir,
            &rules_dir,
            test_env(),
            test_user_ctx(),
            false,
            Arc::new(StubBackend::new()),
        )
        .unwrap();
        let boot = reloaded
            .build_bootstrap_dto_with_volumes(multi_volumes.clone())
            .unwrap();
        assert_eq!(
            boot.preferences.default_clean_mode,
            Some(crate::dto::BatchCleanMode::DirectDelete)
        );
        assert_eq!(
            boot.preferences.effective_default_clean_mode,
            crate::dto::BatchCleanMode::DirectDelete
        );
        assert_eq!(
            boot.preferences.default_quarantine_policy,
            core_actions::QuarantineModePolicy::ForceCrossDrive
        );
        assert_eq!(
            boot.preferences.default_migrate_drive.as_deref(),
            Some("D:")
        );

        // Explicit null resets default_clean_mode back to smart multi-drive Quarantine
        let reset = reloaded
            .update_user_preferences_with_volumes(
                &UpdateUserPreferencesRequest {
                    volume: Some("C:".to_string()),
                    default_clean_mode: Some(None),
                    ..UpdateUserPreferencesRequest::default()
                },
                &multi_volumes,
            )
            .unwrap();
        assert_eq!(reset.default_clean_mode, None);
        assert_eq!(
            reset.effective_default_clean_mode,
            crate::dto::BatchCleanMode::Quarantine
        );
    }

    #[test]
    fn cancel_operation_is_idempotent_and_active_task_guard_cleans_up() {
        let sandbox = SandboxDir::new("e2_2_cancel_registry");
        let exe_dir = sandbox.path.join("portable_exe_dir");
        fs::create_dir_all(&exe_dir).unwrap();
        let data_dir =
            resolve_data_dir_with(&exe_dir, Some(&sandbox.path.join("fallback"))).unwrap();
        let rules_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../rules");
        let state = DesktopState::initialize_with(
            "1.3.0-test".to_string(),
            data_dir,
            &rules_dir,
            test_env(),
            test_user_ctx(),
            false,
            Arc::new(StubBackend::new()),
        )
        .unwrap();

        assert!(!state.cancel_operation("non-existent-task").unwrap());
        assert!(!state.cancel_operation("   ").unwrap());

        {
            let (id, token, _guard) = state
                .register_active_task(Some("task-e22-1"), "test")
                .unwrap();
            assert_eq!(id, "task-e22-1");
            assert!(!token.is_cancelled());
            assert!(state.cancel_operation("task-e22-1").unwrap());
            assert!(token.is_cancelled());
        }

        // Guard dropped -> deregistered and idempotent false
        assert!(!state.cancel_operation("task-e22-1").unwrap());
    }

    #[test]
    fn scan_volume_streams_progress_and_cancel_preserves_prior_cache_and_snapshots() {
        use core_mft::encode_tree_binary;
        use core_protocol::{
            BackendKind, IpcError, IpcErrorCode, IpcProgressEvent, ScanVolumeIpcOutput,
            ScanVolumeMeta,
        };
        use std::sync::atomic::AtomicBool;

        struct StreamingBackend {
            payload: Vec<u8>,
            summary: VolumeSummary,
            node_count: u64,
            cancel_on_second_scan: AtomicBool,
            scan_count: AtomicU64,
        }

        impl PrivilegedBackend for StreamingBackend {
            fn backend_kind(&self) -> BackendKind {
                BackendKind::OnDemandHelper
            }
            fn status(&self) -> HelperStatus {
                HelperStatus::stopped(BackendKind::OnDemandHelper, 300_000)
            }
            fn ping(&self, _user_ctx: &UserContext) -> Result<core_protocol::PongInfo, IpcError> {
                Err(IpcError::new(IpcErrorCode::UnsupportedCommand, "stub"))
            }
            fn scan_volume(
                &self,
                _user_ctx: &UserContext,
                _req: &ScanVolumeIpcRequest,
            ) -> Result<ScanVolumeIpcOutput, IpcError> {
                Ok(ScanVolumeIpcOutput {
                    meta: ScanVolumeMeta {
                        summary: self.summary.clone(),
                        fallback_reason: None,
                        mft_record_count: Some(self.node_count),
                        binary_node_count: self.node_count as u32,
                        binary_byte_len: self.payload.len() as u64,
                    },
                    binary_tree_payload: self.payload.clone(),
                })
            }
            fn scan_volume_with_progress(
                &self,
                _user_ctx: &UserContext,
                req: &ScanVolumeIpcRequest,
                cancel: Option<&CancelToken>,
                on_progress: &mut dyn FnMut(IpcProgressEvent),
            ) -> Result<ScanVolumeIpcOutput, IpcError> {
                assert!(
                    req.stream_progress,
                    "DesktopState must request stream_progress = true"
                );
                let n = self.scan_count.fetch_add(1, Ordering::SeqCst);
                on_progress(IpcProgressEvent {
                    phase: "reading_mft".to_string(),
                    phase_label: "正在读取 C: $MFT".to_string(),
                    files_done: 500,
                    files_total: Some(1000),
                    bytes_done: 500_000,
                    bytes_total: Some(1_000_000),
                    percent: Some(50),
                    cancellable: true,
                    current_item: None,
                });
                if n >= 1 && self.cancel_on_second_scan.load(Ordering::SeqCst) {
                    if let Some(tok) = cancel {
                        tok.cancel();
                    }
                    return Err(IpcError::new(
                        IpcErrorCode::OperationCancelled,
                        "卷扫描已取消",
                    ));
                }
                Ok(ScanVolumeIpcOutput {
                    meta: ScanVolumeMeta {
                        summary: self.summary.clone(),
                        fallback_reason: None,
                        mft_record_count: Some(self.node_count),
                        binary_node_count: self.node_count as u32,
                        binary_byte_len: self.payload.len() as u64,
                    },
                    binary_tree_payload: self.payload.clone(),
                })
            }
            fn collect_software_inventory(
                &self,
                _user_ctx: &UserContext,
            ) -> Result<core_protocol::InstalledSoftwareInventoryPayload, IpcError> {
                Ok(core_protocol::InstalledSoftwareInventoryPayload {
                    json: "{}".to_string(),
                })
            }
            fn execute_command_template(
                &self,
                _user_ctx: &UserContext,
                _template_json: &str,
                _dry_run: bool,
            ) -> Result<String, IpcError> {
                Err(IpcError::new(IpcErrorCode::UnsupportedCommand, "stub"))
            }
            fn shutdown(&self) -> Result<(), IpcError> {
                Ok(())
            }
        }

        let sandbox = SandboxDir::new("e2_2_scan_cancel");
        let exe_dir = sandbox.path.join("portable_exe_dir");
        fs::create_dir_all(&exe_dir).unwrap();
        let data_dir =
            resolve_data_dir_with(&exe_dir, Some(&sandbox.path.join("fallback"))).unwrap();
        let rules_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../rules");

        let (summary, tree) = build_fixture_scan(&sandbox, 2 * 1024 * 1024);
        let node_count = tree.len() as u64;
        let payload = encode_tree_binary(&tree).unwrap();
        let backend = Arc::new(StreamingBackend {
            payload,
            summary: summary.clone(),
            node_count,
            cancel_on_second_scan: AtomicBool::new(true),
            scan_count: AtomicU64::new(0),
        });

        let state = DesktopState::initialize_with(
            "1.3.0-test".to_string(),
            data_dir,
            &rules_dir,
            test_env(),
            test_user_ctx(),
            false,
            backend,
        )
        .unwrap();
        let empty_inv = InstalledSoftwareInventory::default();

        // 1st scan succeeds and streams phases including launching_helper, reading_mft, classifying, done
        let mut first_events = Vec::new();
        let first_session = state
            .scan_volume_with_inventory_baseline_progress_and_cancel(
                "C:",
                true,
                false,
                None,
                false,
                Some("scan-ok-1".to_string()),
                &empty_inv,
                |ev| first_events.push(ev),
            )
            .unwrap();
        assert_eq!(first_session.summary.volume, "C:");
        let phases: Vec<&str> = first_events.iter().map(|e| e.phase.as_str()).collect();
        assert!(phases.contains(&"launching_helper"));
        assert!(phases.contains(&"reading_mft"));
        assert!(phases.contains(&"classifying"));
        assert_eq!(phases.last().copied(), Some("done"));
        assert!(first_events.iter().all(|e| e.task_id == "scan-ok-1"));

        // 2nd scan gets cancelled mid-flight: must return operation_cancelled, emit cancelled,
        // keep 1st cached scan intact, and NOT persist any snapshot.
        let mut second_events = Vec::new();
        let err = state
            .scan_volume_with_inventory_baseline_progress_and_cancel(
                "C:",
                true,
                true,
                Some("should-not-save".to_string()),
                true,
                Some("scan-cancel-2".to_string()),
                &empty_inv,
                |ev| second_events.push(ev),
            )
            .unwrap_err();
        assert_eq!(err.code, "operation_cancelled");
        assert_eq!(
            second_events.last().map(|e| e.phase.as_str()),
            Some("cancelled")
        );
        assert!(
            state.list_snapshots(Some("C:")).unwrap().is_empty(),
            "cancelled scan must never save a snapshot"
        );
        let ov = state
            .build_home_overview_with_volumes(
                "C:",
                None,
                &[test_fixed_drive("C:", 120 * 1024 * 1024 * 1024, true)],
            )
            .unwrap();
        assert_eq!(
            ov.summary.as_ref().map(|s| s.scanned_at),
            Some(summary.scanned_at),
            "cancelled scan must preserve prior cached volume scan"
        );
        assert!(!state.cancel_operation("scan-cancel-2").unwrap());
    }

    #[test]
    fn ignored_paths_persist_deduct_home_overview_and_restore_cleanly() {
        let sandbox = SandboxDir::new("ignored_paths_e24");
        let data_dir = resolve_data_dir_with(&sandbox.path, Some(&sandbox.path)).unwrap();
        let rules_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../rules");

        let state = DesktopState::initialize_with(
            "1.0.0-test".to_string(),
            data_dir.clone(),
            &rules_dir,
            test_env(),
            test_user_ctx(),
            false,
            Arc::new(StubBackend::new()),
        )
        .unwrap();

        // Build a synthetic C: tree with:
        // 1) 2 MiB Safe cache (%LOCALAPPDATA%\uv\cache)
        // 2) 3 MiB Migrate target (%USERPROFILE%\.ollama\models)
        // 3) System highlight (.vhdx) so we also verify system highlight deduction
        let fake_c = sandbox.path.join("fake_c_ignored");
        let uv_cache = fake_c.join(r"Users\TestUser\AppData\Local\uv\cache");
        let ollama_models = fake_c.join(r"Users\TestUser\.ollama\models");
        fs::create_dir_all(&uv_cache).unwrap();
        fs::create_dir_all(&ollama_models).unwrap();
        fs::write(uv_cache.join("wheel.bin"), vec![0xAB; 2 * 1024 * 1024]).unwrap();
        fs::write(
            ollama_models.join("llama.gguf"),
            vec![0xCD; 3 * 1024 * 1024],
        )
        .unwrap();

        let tree = walk_directory_tree(&fake_c, "C:", &WalkOptions::default()).unwrap();
        let file_allocated = tree.stats().file_allocated;
        let gib = 1024 * 1024 * 1024_u64;
        let vhdx_bytes = 4 * gib;
        let vhdx_path = r"C:\Users\TestUser\AppData\Local\Docker\wsl\data\ext4.vhdx".to_string();
        let summary = VolumeSummary {
            volume: "C:".to_string(),
            label: Some("System".to_string()),
            filesystem: Some("NTFS".to_string()),
            scan_mode: ScanMode::WalkFallback,
            total_capacity: 500 * gib,
            free_bytes: 500 * gib - file_allocated,
            total_used: file_allocated,
            file_allocated,
            ghost_bytes: 0,
            meta_file_bytes: 0,
            total_files: tree.stats().total_files,
            total_dirs: tree.stats().total_dirs,
            scanned_at: 1_765_100_000_000,
            scan_duration_ms: 25,
            ghost_breakdown: GhostBreakdown {
                vss_bytes: 0,
                vss_available: false,
                unaccounted_meta_bytes: 0,
            },
            system_highlights: vec![SystemHighlight {
                kind: SystemHighlightKind::VirtualDiskVhdx,
                name: "Docker WSL2 ext4.vhdx".to_string(),
                path: vhdx_path.clone(),
                allocated_bytes: vhdx_bytes,
                logical_bytes: vhdx_bytes,
                compactable_hole_bytes: Some(gib),
                included_in_file_allocated: true,
                note: None,
            }],
        };
        state
            .ingest_scan_result(
                "C:".to_string(),
                summary,
                tree,
                None,
                false,
                None,
                &InstalledSoftwareInventory::default(),
            )
            .unwrap();

        let drives = vec![test_fixed_drive("C:", 300 * gib, true)];
        let before = state
            .build_home_overview_with_volumes("C:", None, &drives)
            .unwrap();
        assert_eq!(before.ignored_count_on_volume, 0);
        let uv_item = before
            .quick_wins
            .iter()
            .find(|q| {
                q.full_path
                    .eq_ignore_ascii_case(r"C:\Users\TestUser\AppData\Local\uv\cache")
            })
            .expect("uv cache should appear in quick_wins before ignoring");
        let uv_bytes = uv_item.allocated_bytes;
        assert!(uv_bytes >= 2 * 1024 * 1024);
        assert!(before.reclaimable_estimate_bytes >= vhdx_bytes + uv_bytes);

        // Guard: pure drive root & relative paths rejected
        assert_eq!(
            state.add_ignored_path(r"C:\", None).unwrap_err().code,
            "invalid_request"
        );
        assert_eq!(
            state
                .add_ignored_path("relative\\dir", None)
                .unwrap_err()
                .code,
            "invalid_request"
        );

        // Ignore uv cache (exact), .ollama (ancestor covering .ollama\models), and ext4.vhdx
        let e1 = state
            .add_ignored_path(
                r"C:\Users\TestUser\AppData\Local\uv\cache",
                Some("保留构建缓存"),
            )
            .unwrap();
        assert_eq!(e1.volume, "C:");
        assert_eq!(e1.note.as_deref(), Some("保留构建缓存"));

        // Re-adding same path is idempotent and updates note without duplicating entry
        let e1_updated = state
            .add_ignored_path(
                r"c:/Users/TestUser/AppData/Local/uv/cache/",
                Some("更新备注"),
            )
            .unwrap();
        assert_eq!(e1_updated.note.as_deref(), Some("更新备注"));
        assert_eq!(state.list_ignored_paths().unwrap().len(), 1);

        state
            .add_ignored_path(r"C:\Users\TestUser\.ollama", None)
            .unwrap();
        state.add_ignored_path(&vhdx_path, None).unwrap();
        state.add_ignored_path(r"D:\OtherDrive\Keep", None).unwrap();

        let after_ignore = state
            .build_home_overview_with_volumes("C:", None, &drives)
            .unwrap();
        assert_eq!(after_ignore.ignored_count_on_volume, 3);
        assert!(
            after_ignore.quick_wins.is_empty(),
            "all quick wins (exact & ancestor-covered) must be deducted"
        );
        assert_eq!(after_ignore.reclaimable_estimate_bytes, 0);

        // Explorer MUST NOT hide ignored nodes (ledger conservation), only mark `is_ignored = true`.
        let explorer_children = state
            .get_explorer_children(&crate::explorer::ExplorerChildrenRequest {
                volume: "C:".to_string(),
                mode: crate::dto::ExplorerMode::Stock,
                parent_path_hash: Some(encode_path_hash(compute_path_hash(r"C:\Users\TestUser"))),
                base_snapshot_id: None,
                target_snapshot_id: None,
                risk_filter: None,
                query: None,
                noise_threshold_bytes: None,
                offset: None,
                limit: None,
            })
            .unwrap();
        let ollama_row = explorer_children
            .items
            .iter()
            .find(|r| r.name == ".ollama")
            .expect(".ollama must remain visible in Explorer tree");
        assert!(ollama_row.is_ignored);

        // Reloading DesktopState from disk must preserve all 4 persisted ignored paths.
        let reloaded = DesktopState::initialize_with(
            "1.0.0-test".to_string(),
            data_dir,
            &rules_dir,
            test_env(),
            test_user_ctx(),
            false,
            Arc::new(StubBackend::new()),
        )
        .unwrap();
        assert_eq!(reloaded.list_ignored_paths().unwrap().len(), 4);
        assert_eq!(
            reloaded
                .build_bootstrap_dto_with_volumes(drives.clone())
                .unwrap()
                .ignored_path_count,
            4
        );

        // Restoring ignored paths immediately restores HomeOverview quick_wins & reclaimable estimate.
        assert!(state
            .remove_ignored_path(r"C:\Users\TestUser\AppData\Local\uv\cache")
            .unwrap());
        assert!(!state
            .remove_ignored_path(r"C:\Users\TestUser\AppData\Local\uv\cache")
            .unwrap());
        let after_restore = state
            .build_home_overview_with_volumes("C:", None, &drives)
            .unwrap();
        assert_eq!(after_restore.ignored_count_on_volume, 2);
        assert_eq!(after_restore.reclaimable_estimate_bytes, uv_bytes);
        assert!(after_restore.quick_wins.iter().any(|q| {
            q.full_path
                .eq_ignore_ascii_case(r"C:\Users\TestUser\AppData\Local\uv\cache")
        }));
    }

    #[test]
    fn add_ignored_path_enforces_max_ignored_paths_limit() {
        let sandbox = SandboxDir::new("ignored_limit_e24");
        let data_dir = resolve_data_dir_with(&sandbox.path, Some(&sandbox.path)).unwrap();
        let rules_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../rules");

        let state = DesktopState::initialize_with(
            "1.0.0-test".to_string(),
            data_dir,
            &rules_dir,
            test_env(),
            test_user_ctx(),
            false,
            Arc::new(StubBackend::new()),
        )
        .unwrap();

        // Seed MAX_IGNORED_PATHS entries directly in config for fast test execution.
        {
            let mut cfg = state.config.write().unwrap();
            for i in 0..MAX_IGNORED_PATHS {
                let display = format!(r"C:\Seed\Dir{i}");
                cfg.ignored_paths.push(IgnoredPathEntry {
                    normalized_path: normalize_path_for_hash(&display),
                    display_path: display,
                    volume: "C:".to_string(),
                    note: None,
                    created_at_ms: i as i64,
                });
            }
        }

        // Updating an existing entry at capacity still succeeds idempotently.
        assert!(state
            .add_ignored_path(r"C:\Seed\Dir0", Some("updated"))
            .is_ok());
        // Adding a brand-new 501st entry must fail with ignored_paths_limit_reached.
        let err = state
            .add_ignored_path(r"C:\Seed\DirOverflow", None)
            .unwrap_err();
        assert_eq!(err.code, "ignored_paths_limit_reached");
    }

    #[test]
    fn e34_general_preferences_and_window_bounds_persist_and_respect_remember_flag() {
        let sandbox = SandboxDir::new("e34_general_prefs");
        let data_dir = resolve_data_dir_with(&sandbox.path, Some(&sandbox.path)).unwrap();
        let rules_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../rules");
        let drives = vec![test_fixed_drive("C:", 120 * 1024 * 1024 * 1024, true)];

        {
            let state = DesktopState::initialize_with(
                "1.4.0-test".to_string(),
                data_dir.clone(),
                &rules_dir,
                test_env(),
                test_user_ctx(),
                false,
                Arc::new(StubBackend::new()),
            )
            .unwrap();

            // Defaults: remember_window_bounds=true, auto_scan_on_startup=false, notifications=true
            let initial = state
                .get_user_preferences_with_volumes(Some("C:"), &drives)
                .unwrap();
            assert_eq!(
                initial.default_scan_mode,
                crate::dto::DefaultScanMode::MftPreferred
            );
            assert!(!initial.auto_scan_on_startup);
            assert!(initial.desktop_notifications_enabled);
            assert!(initial.notify_only_when_background);
            assert!(initial.remember_window_bounds);
            assert_eq!(state.saved_window_bounds(), None);

            // Save window bounds clamps below 1024x700
            state
                .save_window_bounds(WindowBoundsConfig {
                    width: 800,
                    height: 500,
                    x: Some(120),
                    y: Some(80),
                    maximized: false,
                })
                .unwrap();
            assert_eq!(
                state.saved_window_bounds(),
                Some(WindowBoundsConfig {
                    width: crate::dto::MIN_WINDOW_WIDTH,
                    height: crate::dto::MIN_WINDOW_HEIGHT,
                    x: Some(120),
                    y: Some(80),
                    maximized: false,
                })
            );

            // Update general preferences
            let updated = state
                .update_user_preferences_with_volumes(
                    &UpdateUserPreferencesRequest {
                        volume: Some("C:".to_string()),
                        default_scan_mode: Some(crate::dto::DefaultScanMode::WalkFallback),
                        auto_scan_on_startup: Some(true),
                        desktop_notifications_enabled: Some(false),
                        notify_only_when_background: Some(false),
                        remember_window_bounds: Some(false),
                        ..UpdateUserPreferencesRequest::default()
                    },
                    &drives,
                )
                .unwrap();
            assert_eq!(
                updated.default_scan_mode,
                crate::dto::DefaultScanMode::WalkFallback
            );
            assert!(updated.auto_scan_on_startup);
            assert!(!updated.desktop_notifications_enabled);
            assert!(!updated.notify_only_when_background);
            assert!(!updated.remember_window_bounds);

            // When remember_window_bounds=false, saved_window_bounds returns None and save_window_bounds is a no-op.
            assert_eq!(state.saved_window_bounds(), None);
            state
                .save_window_bounds(WindowBoundsConfig {
                    width: 1600,
                    height: 1000,
                    x: Some(50),
                    y: Some(50),
                    maximized: true,
                })
                .unwrap();
        }

        // Reload from config.json and verify persistence
        let reloaded = DesktopState::initialize_with(
            "1.4.0-test".to_string(),
            data_dir,
            &rules_dir,
            test_env(),
            test_user_ctx(),
            false,
            Arc::new(StubBackend::new()),
        )
        .unwrap();
        let boot = reloaded.build_bootstrap_dto_with_volumes(drives).unwrap();
        assert_eq!(
            boot.preferences.default_scan_mode,
            crate::dto::DefaultScanMode::WalkFallback
        );
        assert!(boot.preferences.auto_scan_on_startup);
        assert!(!boot.preferences.desktop_notifications_enabled);
        assert!(!boot.preferences.notify_only_when_background);
        assert!(!boot.preferences.remember_window_bounds);
        // The save_window_bounds(1600x1000) while disabled must NOT have overwritten the earlier 1024x700 bounds.
        assert_eq!(
            boot.preferences.window_bounds.map(|b| (b.width, b.height)),
            Some((crate::dto::MIN_WINDOW_WIDTH, crate::dto::MIN_WINDOW_HEIGHT))
        );
    }

    #[test]
    fn e35_stale_downloads_hint_enforces_all_four_filters_and_200mib_threshold() {
        use core_mft::{
            build_tree_from_mft, FileNameAttr, FileNameNamespace, FileReference, MftRecord,
            FILE_ATTR_DIRECTORY, FILE_ATTR_OFFLINE, FILE_ATTR_RECALL_ON_DATA_ACCESS, FRN_ROOT_DIR,
        };

        const UNIX_TO_FILETIME_MS: i64 = 11_644_473_600_000;
        let to_filetime = |unix_ms: i64| -> u64 {
            if unix_ms <= 0 {
                0
            } else {
                ((unix_ms + UNIX_TO_FILETIME_MS) as u64) * 10_000
            }
        };

        let now_ms: i64 = 1_800_000_000_000;
        let old_ft = to_filetime(now_ms - 45 * MILLIS_PER_DAY);
        let recent_ft = to_filetime(now_ms - 5 * MILLIS_PER_DAY);

        let mut records = Vec::new();
        let mk_dir = |records: &mut Vec<MftRecord>, frn: u64, parent: u64, name: &str| {
            records.push(MftRecord {
                frn,
                sequence_number: 1,
                is_directory: true,
                is_meta: false,
                file_attributes: FILE_ATTR_DIRECTORY,
                created_time: 0,
                modified_time: old_ft,
                hard_link_count: 1,
                reparse_tag: None,
                names: vec![FileNameAttr {
                    parent_ref: FileReference::from_parts(parent, 1),
                    created_time: 0,
                    modified_time: old_ft,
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
            });
        };
        let mk_file = |records: &mut Vec<MftRecord>,
                       frn: u64,
                       parents: &[(u64, &str)],
                       alloc: u64,
                       mtime_ft: u64,
                       attrs: u32| {
            records.push(MftRecord {
                frn,
                sequence_number: 1,
                is_directory: false,
                is_meta: false,
                file_attributes: attrs,
                created_time: 0,
                modified_time: mtime_ft,
                hard_link_count: parents.len() as u16,
                reparse_tag: None,
                names: parents
                    .iter()
                    .map(|(p, n)| FileNameAttr {
                        parent_ref: FileReference::from_parts(*p, 1),
                        created_time: 0,
                        modified_time: mtime_ft,
                        mft_modified_time: 0,
                        accessed_time: 0,
                        allocated_size: alloc,
                        real_size: alloc,
                        flags: attrs,
                        reparse_value: 0,
                        namespace: FileNameNamespace::Win32,
                        name: (*n).to_string(),
                    })
                    .collect(),
                streams: Vec::new(),
                allocated_size: alloc,
                logical_size: alloc,
                is_compressed_or_sparse: false,
                merged_extension_count: 0,
            });
        };

        mk_dir(&mut records, 100, FRN_ROOT_DIR, "Users");
        mk_dir(&mut records, 101, 100, "Dev");
        mk_dir(&mut records, 102, 101, "Downloads");
        mk_dir(&mut records, 103, 102, "Installers");
        mk_dir(&mut records, 104, 101, "Archive");

        // Qualifying stale files (>= 50 MiB, >= 30d, allowed extension): 140 MiB + 90 MiB = 230 MiB
        mk_file(
            &mut records,
            200,
            &[(102, "ubuntu-24.04.iso")],
            140 * 1024 * 1024,
            old_ft,
            0,
        );
        mk_file(
            &mut records,
            201,
            &[(103, "VisualStudioSetup.EXE")],
            90 * 1024 * 1024,
            old_ft,
            0,
        );

        // Disqualified files:
        // 1) Recent (< 30d)
        mk_file(
            &mut records,
            202,
            &[(102, "new-installer.msi")],
            120 * 1024 * 1024,
            recent_ft,
            0,
        );
        // 2) Too small (< 50 MiB)
        mk_file(
            &mut records,
            203,
            &[(102, "small.zip")],
            40 * 1024 * 1024,
            old_ft,
            0,
        );
        // 3) Disallowed extension (.mp4)
        mk_file(
            &mut records,
            204,
            &[(102, "recording.mp4")],
            500 * 1024 * 1024,
            old_ft,
            0,
        );
        // 4) Cloud placeholder
        mk_file(
            &mut records,
            205,
            &[(102, "cloud.7z")],
            200 * 1024 * 1024,
            old_ft,
            FILE_ATTR_OFFLINE | FILE_ATTR_RECALL_ON_DATA_ACCESS,
        );
        // 5) Hardlink duplicate (primary lives in C:\Users\Dev\Archive, secondary link in Downloads)
        mk_file(
            &mut records,
            206,
            &[(104, "original.rar"), (102, "dup.rar")],
            200 * 1024 * 1024,
            old_ft,
            0,
        );
        // 6) Unknown mtime (0)
        mk_file(
            &mut records,
            207,
            &[(102, "unknown-time.msix")],
            200 * 1024 * 1024,
            0,
            0,
        );

        let tree = build_tree_from_mft("C:", &records).expect("build tree");
        let dir_index = build_dir_hash_index(&tree);

        // Qualifying total = 230 MiB >= 200 MiB -> surfaced
        let hint =
            compute_stale_downloads_hint(&tree, &dir_index, r"C:\Users\Dev", "C:", &[], now_ms)
                .expect("should surface stale Downloads hint");
        assert_eq!(hint.downloads_path, r"C:\Users\Dev\Downloads");
        assert_eq!(hint.file_count, 2);
        assert_eq!(hint.total_bytes, (140 + 90) * 1024 * 1024);
        assert_eq!(hint.min_age_days, 30);

        // Wrong volume (D:) -> None
        assert!(compute_stale_downloads_hint(
            &tree,
            &dir_index,
            r"C:\Users\Dev",
            "D:",
            &[],
            now_ms,
        )
        .is_none());

        // Ignoring the 140 MiB ISO drops remaining to 90 MiB (< 200 MiB threshold) -> None
        let ignored = vec![IgnoredPathEntry {
            display_path: r"C:\Users\Dev\Downloads\ubuntu-24.04.iso".to_string(),
            normalized_path: normalize_path_for_hash(r"C:\Users\Dev\Downloads\ubuntu-24.04.iso"),
            volume: "C:".to_string(),
            created_at_ms: now_ms,
            note: None,
        }];
        assert!(compute_stale_downloads_hint(
            &tree,
            &dir_index,
            r"C:\Users\Dev",
            "C:",
            &ignored,
            now_ms,
        )
        .is_none());
    }

    #[test]
    fn e35_home_overview_surfaces_recycle_bin_without_double_counting_and_respects_notifier_prefs()
    {
        use crate::notifier::{
            DesktopNotificationRequest, DesktopNotificationSeverity, NotificationBackend,
        };
        use std::sync::atomic::AtomicUsize;

        struct FixedRecycleBinQuerier(RecycleBinSummaryDto);
        impl RecycleBinQuerier for FixedRecycleBinQuerier {
            fn query(&self, canonical_volume: &str) -> Option<RecycleBinSummaryDto> {
                if self.0.volume.eq_ignore_ascii_case(canonical_volume) {
                    Some(self.0.clone())
                } else {
                    None
                }
            }
        }

        struct CountingNotifyBackend(AtomicUsize);
        impl NotificationBackend for CountingNotifyBackend {
            fn show(
                &self,
                _hwnd: isize,
                _is_modify: bool,
                _title: &str,
                _body: &str,
                _severity: DesktopNotificationSeverity,
            ) -> Result<(), String> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn remove(&self, _hwnd: isize) {}
        }

        let sandbox = SandboxDir::new("e35_rb_notify");
        let rules_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../rules");
        let data_dir = resolve_data_dir_with(&sandbox.path, Some(&sandbox.path)).unwrap();
        let drives = vec![test_fixed_drive("C:", 120 * 1024 * 1024 * 1024, true)];
        let state = DesktopState::initialize_with(
            "1.4.0-test".to_string(),
            data_dir,
            &rules_dir,
            test_env(),
            test_user_ctx(),
            false,
            Arc::new(StubBackend::new()),
        )
        .unwrap();

        state.set_recycle_bin_querier_for_test(Arc::new(FixedRecycleBinQuerier(
            RecycleBinSummaryDto {
                volume: "C:".to_string(),
                size_bytes: 2 * 1024 * 1024 * 1024,
                item_count: 17,
            },
        )));

        let overview = state
            .build_home_overview_with_volumes("C:", None, &drives)
            .unwrap();
        let rb = overview
            .recycle_bin
            .expect("recycle_bin summary should be surfaced");
        assert_eq!(rb.size_bytes, 2 * 1024 * 1024 * 1024);
        assert_eq!(rb.item_count, 17);
        // Unscanned volume must NOT fabricate reclaimable_estimate_bytes from Recycle Bin alone.
        assert_eq!(overview.reclaimable_estimate_bytes, 0);

        let backend = Arc::new(CountingNotifyBackend(AtomicUsize::new(0)));
        state.set_notifier_for_test(Arc::new(DesktopNotifier::with_backend(
            Arc::clone(&backend) as Arc<dyn NotificationBackend>,
            std::time::Duration::from_millis(20),
        )));

        let req = DesktopNotificationRequest {
            title: "全盘扫描完成".to_string(),
            body: "C: 扫描完成，剩余空间 48.5 GB".to_string(),
            severity: DesktopNotificationSeverity::Info,
            duration_ms: Some(6_500),
            force_when_focused: false,
            dedup_key: None,
        };
        // Default notify_only_when_background=true: suppressed while focused, sent when unfocused.
        assert!(!state
            .send_desktop_notification_with_context(Some(0x10), true, &req)
            .unwrap());
        assert_eq!(backend.0.load(Ordering::SeqCst), 0);

        assert!(state
            .send_desktop_notification_with_context(Some(0x10), false, &req)
            .unwrap());
        assert_eq!(backend.0.load(Ordering::SeqCst), 1);

        // Disable desktop notifications globally -> suppressed even when unfocused.
        state
            .update_user_preferences_with_volumes(
                &UpdateUserPreferencesRequest {
                    volume: Some("C:".to_string()),
                    desktop_notifications_enabled: Some(false),
                    ..UpdateUserPreferencesRequest::default()
                },
                &drives,
            )
            .unwrap();
        assert!(!state
            .send_desktop_notification_with_context(Some(0x10), false, &req)
            .unwrap());
        assert_eq!(backend.0.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn p53_sentinel_bootstrap_live_tree_sync_and_scheduled_daily_snapshot() {
        struct SentinelMockBackend {
            summary: VolumeSummary,
            tree: DirectoryTree,
            telemetry: Mutex<UsnTelemetrySnapshot>,
            live_tree_calls: AtomicUsize,
            watch_updates: Mutex<Vec<ConfigureServiceWatchRequest>>,
            ack_calls: Mutex<Vec<Vec<String>>>,
        }

        impl PrivilegedBackend for SentinelMockBackend {
            fn backend_kind(&self) -> BackendKind {
                BackendKind::WindowsService
            }

            fn status(&self) -> HelperStatus {
                HelperStatus {
                    backend_kind: BackendKind::WindowsService,
                    state: HelperConnectionState::Connected,
                    helper_pid: Some(8842),
                    is_elevated: true,
                    pipe_name: Some(r"\\.\pipe\DiskPulse.Service.Mock".to_string()),
                    uptime_ms: Some(42_000),
                    idle_timeout_ms: 0,
                    remaining_idle_ms: None,
                    last_error: None,
                }
            }

            fn ping(&self, _user_ctx: &UserContext) -> Result<PongInfo, IpcError> {
                Ok(PongInfo {
                    helper_version: "1.5.0-test".to_string(),
                    helper_pid: 8842,
                    is_elevated: true,
                    uptime_ms: 42_000,
                    idle_timeout_ms: 0,
                    remaining_idle_ms: 0,
                    capabilities: Vec::new(),
                })
            }

            fn scan_volume(
                &self,
                _user_ctx: &UserContext,
                _req: &ScanVolumeIpcRequest,
            ) -> Result<ScanVolumeIpcOutput, IpcError> {
                self.get_live_tree_snapshot(_user_ctx, &self.summary.volume, false)
            }

            fn collect_software_inventory(
                &self,
                _user_ctx: &UserContext,
            ) -> Result<InstalledSoftwareInventoryPayload, IpcError> {
                Ok(InstalledSoftwareInventoryPayload {
                    json: "{}".to_string(),
                })
            }

            fn query_usn_telemetry(
                &self,
                _user_ctx: &UserContext,
                _volume: Option<&str>,
            ) -> Result<UsnTelemetrySnapshot, IpcError> {
                Ok(self.telemetry.lock().unwrap().clone())
            }

            fn get_live_tree_snapshot(
                &self,
                _user_ctx: &UserContext,
                _volume: &str,
                _force_rescan: bool,
            ) -> Result<ScanVolumeIpcOutput, IpcError> {
                self.live_tree_calls.fetch_add(1, Ordering::SeqCst);
                let payload = encode_tree_binary(&self.tree).expect("tree should encode");
                Ok(ScanVolumeIpcOutput {
                    meta: ScanVolumeMeta {
                        summary: self.summary.clone(),
                        fallback_reason: None,
                        mft_record_count: Some(self.tree.len() as u64),
                        binary_node_count: self.tree.len() as u32,
                        binary_byte_len: payload.len() as u64,
                    },
                    binary_tree_payload: payload,
                })
            }

            fn acknowledge_usn_alerts(
                &self,
                _user_ctx: &UserContext,
                alert_ids: &[String],
            ) -> Result<(), IpcError> {
                self.ack_calls.lock().unwrap().push(alert_ids.to_vec());
                let mut guard = self.telemetry.lock().unwrap();
                for alert in &mut guard.alerts {
                    if alert_ids.is_empty() || alert_ids.contains(&alert.alert_id) {
                        alert.acknowledged = true;
                    }
                }
                Ok(())
            }

            fn configure_service_watch(
                &self,
                _user_ctx: &UserContext,
                req: &ConfigureServiceWatchRequest,
            ) -> Result<(), IpcError> {
                self.watch_updates.lock().unwrap().push(req.clone());
                Ok(())
            }

            fn shutdown(&self) -> Result<(), IpcError> {
                Ok(())
            }
        }

        let sandbox = SandboxDir::new("p53_sentinel_sync_snap");
        let rules_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../rules");
        let data_dir = resolve_data_dir_with(&sandbox.path, Some(&sandbox.path)).unwrap();
        let (summary, tree) = build_fixture_scan(&sandbox, 0);
        let drives = vec![test_fixed_drive("C:", 120 * 1024 * 1024 * 1024, true)];
        let telemetry = UsnTelemetrySnapshot {
            volumes: vec![UsnVolumeTelemetry {
                volume: "C:".to_string(),
                journal_status: UsnJournalState::Tracking,
                journal_id: Some(777),
                next_usn: Some(1024),
                live_summary: Some(summary.clone()),
                window_10m_net_bytes: 2_500 * 1024 * 1024,
                window_10m_gross_bytes: 2_600 * 1024 * 1024,
                window_10m_events: 48,
                window_1h_net_bytes: 5_400 * 1024 * 1024,
                window_1h_gross_bytes: 5_600 * 1024 * 1024,
                window_1h_events: 120,
                top_10m_dirs: vec![SurgeContributor {
                    frn: 12,
                    path: r"C:\Users\Alice\.cache\pip".to_string(),
                    delta_bytes: 2_500 * 1024 * 1024,
                }],
                top_1h_dirs: vec![],
                last_event_at_ms: Some(1_735_000_000_000),
                error_detail: None,
            }],
            alerts: vec![UsnSurgeAlert {
                alert_id: "surge-c-1".to_string(),
                volume: "C:".to_string(),
                window_kind: SurgeWindowKind::TenMinutes,
                detected_at_ms: 1_735_000_000_000,
                net_delta_bytes: 2_500 * 1024 * 1024,
                threshold_bytes: 2_048 * 1024 * 1024,
                volume_free_bytes: 40 * 1024 * 1024 * 1024,
                top_contributors: vec![SurgeContributor {
                    frn: 12,
                    path: r"C:\Users\Alice\.cache\pip".to_string(),
                    delta_bytes: 2_500 * 1024 * 1024,
                }],
                acknowledged: false,
            }],
            service_memory_working_set_bytes: 18 * 1024 * 1024,
            service_uptime_ms: 42_000,
            collected_at_ms: 1_735_000_000_000,
        };

        let mock_backend = Arc::new(SentinelMockBackend {
            summary: summary.clone(),
            tree,
            telemetry: Mutex::new(telemetry),
            live_tree_calls: AtomicUsize::new(0),
            watch_updates: Mutex::new(Vec::new()),
            ack_calls: Mutex::new(Vec::new()),
        });

        let state = DesktopState::initialize_with(
            "1.5.0-test".to_string(),
            data_dir,
            &rules_dir,
            test_env(),
            test_user_ctx(),
            false,
            Arc::clone(&mock_backend) as Arc<dyn PrivilegedBackend>,
        )
        .unwrap();

        let bootstrap = state
            .build_bootstrap_dto_with_volumes(drives.clone())
            .unwrap();
        let sentinel_status = bootstrap
            .sentinel_status
            .expect("bootstrap should carry sentinel_status");
        assert_eq!(sentinel_status.backend_kind, BackendKind::WindowsService);
        assert!(sentinel_status.installed);
        assert!(sentinel_status.running);
        assert!(sentinel_status.pipe_connected);
        assert_eq!(sentinel_status.watched_volumes, vec!["C:".to_string()]);
        assert_eq!(sentinel_status.pid, Some(8842));

        // 0s live tree sync populates overview cleanly via GetLiveTreeSnapshot without UAC scan.
        let empty_inventory = InstalledSoftwareInventory::default();
        let synced = state
            .sync_from_sentinel_live_tree_with_inventory(
                "C:",
                false,
                None,
                false,
                None,
                &empty_inventory,
                &mut |_| {},
            )
            .unwrap();
        assert_eq!(
            synced.helper_status.backend_kind,
            BackendKind::WindowsService
        );
        assert!(mock_backend.live_tree_calls.load(Ordering::SeqCst) >= 1);
        let overview = state
            .build_home_overview_with_volumes("C:", None, &drives)
            .unwrap();
        assert!(overview.summary.is_some());
        assert!(overview.tree_stats.is_some());

        // Set max_unpinned=2 and auto_snapshot_interval_hours=24, pin one manual snapshot, then test daily silent snapshots + pruning.
        state
            .update_user_preferences_with_volumes(
                &UpdateUserPreferencesRequest {
                    auto_snapshot_enabled: Some(true),
                    auto_snapshot_interval_hours: Some(24),
                    auto_snapshot_max_unpinned_per_volume: Some(2),
                    ..UpdateUserPreferencesRequest::default()
                },
                &drives,
            )
            .unwrap();

        let t0 = summary.scanned_at + 10_000;
        let day_ms = 24 * 60 * 60 * 1000_i64;
        let first_run = state.run_scheduled_sentinel_snapshots_if_due(t0).unwrap();
        assert_eq!(first_run.len(), 1);
        assert_eq!(first_run[0].meta.trigger_type, SnapshotTrigger::Scheduled);
        assert!(first_run[0].meta.label.starts_with("每日静默快照 ("));
        assert!(!first_run[0].meta.is_pinned);

        // Within interval -> no duplicate snapshot created.
        let second_run = state
            .run_scheduled_sentinel_snapshots_if_due(t0 + 60_000)
            .unwrap();
        assert!(second_run.is_empty());

        // Pin the first snapshot, then advance across 4 days so unpinned count would exceed MIN_AUTO_SNAPSHOT_MAX_UNPINNED (3).
        state
            .set_snapshot_pinned(&first_run[0].meta.id, true)
            .unwrap();
        for offset in 1..=4 {
            let r = state
                .run_scheduled_sentinel_snapshots_if_due(t0 + offset * day_ms + 1000)
                .unwrap();
            assert_eq!(r.len(), 1);
        }
        let snaps = state.list_snapshots(Some("C:")).unwrap();
        assert!(snaps
            .iter()
            .any(|s| s.id == first_run[0].meta.id && s.is_pinned));
        let unpinned_count = snaps.iter().filter(|s| !s.is_pinned).count();
        assert_eq!(unpinned_count, MIN_AUTO_SNAPSHOT_MAX_UNPINNED);

        // Verify updating watch config normalizes volumes & computes byte thresholds.
        state
            .update_sentinel_watch_config(vec!["c:".to_string(), r"D:\".to_string()], 2_048, 5_120)
            .unwrap();
        let sent_reqs = mock_backend.watch_updates.lock().unwrap();
        assert_eq!(sent_reqs.len(), 1);
        assert_eq!(sent_reqs[0].watched_volumes, vec!["C:", "D:"]);
        assert_eq!(
            sent_reqs[0].surge_rules.surge_10m_threshold_bytes,
            2_048 * 1024 * 1024
        );
        assert_eq!(
            sent_reqs[0].surge_rules.surge_1h_threshold_bytes,
            5_120 * 1024 * 1024
        );
    }

    #[test]
    fn p53_sentinel_surge_alert_toast_dedup_ack_and_install_uninstall_controller() {
        struct CountingNotifyBackend(
            AtomicUsize,
            Mutex<Vec<(String, String, DesktopNotificationSeverity)>>,
        );
        impl NotificationBackend for CountingNotifyBackend {
            fn show(
                &self,
                _hwnd: isize,
                _is_modify: bool,
                title: &str,
                body: &str,
                severity: DesktopNotificationSeverity,
            ) -> Result<(), String> {
                self.0.fetch_add(1, Ordering::SeqCst);
                self.1
                    .lock()
                    .unwrap()
                    .push((title.to_string(), body.to_string(), severity));
                Ok(())
            }
            fn remove(&self, _hwnd: isize) {}
        }

        struct MockSentinelCtrl {
            svc_exe: PathBuf,
            installed: Arc<AtomicBool>,
            last_install_volumes: Mutex<Vec<String>>,
            last_uninstall_purge: Mutex<Option<bool>>,
        }
        impl MockSentinelCtrl {
            fn new(svc_exe: PathBuf, installed: Arc<AtomicBool>) -> Self {
                Self {
                    svc_exe,
                    installed,
                    last_install_volumes: Mutex::new(Vec::new()),
                    last_uninstall_purge: Mutex::new(None),
                }
            }
        }
        impl SentinelController for MockSentinelCtrl {
            fn query_scm_status(&self) -> Result<ServiceRuntimeStatus, CommandError> {
                let installed = self.installed.load(Ordering::SeqCst);
                Ok(ServiceRuntimeStatus {
                    service_name: SERVICE_NAME.to_string(),
                    installed,
                    running: installed,
                    pid: if installed { Some(8842) } else { None },
                    state_label: if installed {
                        "RUNNING".to_string()
                    } else {
                        "NOT_INSTALLED".to_string()
                    },
                    ..ServiceRuntimeStatus::default()
                })
            }
            fn resolve_service_exe(&self) -> Option<PathBuf> {
                Some(self.svc_exe.clone())
            }
            fn install_service(
                &self,
                _svc_exe: &Path,
                _allowed_sid: &str,
                _ui_exe: &Path,
                watched_volumes: &[String],
            ) -> Result<(), CommandError> {
                *self.last_install_volumes.lock().unwrap() = watched_volumes.to_vec();
                self.installed.store(true, Ordering::SeqCst);
                Ok(())
            }
            fn uninstall_service(
                &self,
                _svc_exe: &Path,
                purge_config: bool,
            ) -> Result<(), CommandError> {
                *self.last_uninstall_purge.lock().unwrap() = Some(purge_config);
                self.installed.store(false, Ordering::SeqCst);
                Ok(())
            }
        }

        struct AlertServiceBackend {
            active: Arc<AtomicBool>,
            alerts: Mutex<Vec<UsnSurgeAlert>>,
            acked: Mutex<Vec<String>>,
        }
        impl PrivilegedBackend for AlertServiceBackend {
            fn backend_kind(&self) -> BackendKind {
                if self.active.load(Ordering::SeqCst) {
                    BackendKind::WindowsService
                } else {
                    BackendKind::OnDemandHelper
                }
            }
            fn status(&self) -> HelperStatus {
                HelperStatus::stopped(self.backend_kind(), 0)
            }
            fn ping(&self, _user_ctx: &UserContext) -> Result<PongInfo, IpcError> {
                Err(IpcError::new(IpcErrorCode::UnsupportedCommand, "unused"))
            }
            fn scan_volume(
                &self,
                _: &UserContext,
                _: &ScanVolumeIpcRequest,
            ) -> Result<ScanVolumeIpcOutput, IpcError> {
                Err(IpcError::new(IpcErrorCode::UnsupportedCommand, "unused"))
            }
            fn collect_software_inventory(
                &self,
                _: &UserContext,
            ) -> Result<InstalledSoftwareInventoryPayload, IpcError> {
                Err(IpcError::new(IpcErrorCode::UnsupportedCommand, "unused"))
            }
            fn query_usn_telemetry(
                &self,
                _: &UserContext,
                _: Option<&str>,
            ) -> Result<UsnTelemetrySnapshot, IpcError> {
                Ok(UsnTelemetrySnapshot {
                    volumes: vec![],
                    alerts: self.alerts.lock().unwrap().clone(),
                    service_memory_working_set_bytes: 12 * 1024 * 1024,
                    service_uptime_ms: 5_000,
                    collected_at_ms: 1_735_000_000_000,
                })
            }
            fn acknowledge_usn_alerts(
                &self,
                _: &UserContext,
                ids: &[String],
            ) -> Result<(), IpcError> {
                *self.acked.lock().unwrap() = ids.to_vec();
                Ok(())
            }
            fn shutdown(&self) -> Result<(), IpcError> {
                Ok(())
            }
        }

        let sandbox = SandboxDir::new("p53_surge_toast");
        let rules_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../rules");
        let data_dir = resolve_data_dir_with(&sandbox.path, Some(&sandbox.path)).unwrap();
        let service_active = Arc::new(AtomicBool::new(true));
        let backend = Arc::new(AlertServiceBackend {
            active: Arc::clone(&service_active),
            alerts: Mutex::new(vec![UsnSurgeAlert {
                alert_id: "surge-warn-1".to_string(),
                volume: "C:".to_string(),
                window_kind: SurgeWindowKind::TenMinutes,
                detected_at_ms: 1_735_000_000_000,
                net_delta_bytes: 3_000 * 1024 * 1024,
                threshold_bytes: 2_048 * 1024 * 1024,
                volume_free_bytes: 25 * 1024 * 1024 * 1024,
                top_contributors: vec![SurgeContributor {
                    frn: 99,
                    path: r"C:\Users\Alice\AppData\Local\Temp".to_string(),
                    delta_bytes: 2_900 * 1024 * 1024,
                }],
                acknowledged: false,
            }]),
            acked: Mutex::new(Vec::new()),
        });
        let state = DesktopState::initialize_with(
            "1.5.0-test".to_string(),
            data_dir,
            &rules_dir,
            test_env(),
            test_user_ctx(),
            false,
            Arc::clone(&backend) as Arc<dyn PrivilegedBackend>,
        )
        .unwrap();

        let notify_backend = Arc::new(CountingNotifyBackend(
            AtomicUsize::new(0),
            Mutex::new(Vec::new()),
        ));
        state.set_notifier_for_test(Arc::new(DesktopNotifier::with_backend(
            Arc::clone(&notify_backend) as Arc<dyn NotificationBackend>,
            std::time::Duration::from_millis(20),
        )));

        // Dispatches Warning toast once for surge-warn-1 when unfocused, upgraded with jumpable
        // read-only governance advisory summary (`E6.4b`).
        let count1 = state
            .check_sentinel_surge_and_notify(Some(0x20), false, false)
            .unwrap();
        assert_eq!(count1, 1);
        assert_eq!(notify_backend.0.load(Ordering::SeqCst), 1);
        let shown = notify_backend.1.lock().unwrap();
        assert_eq!(shown[0].2, DesktopNotificationSeverity::Warning);
        assert!(shown[0].0.contains("C:"));
        assert!(shown[0].1.contains("Temp"));
        assert!(shown[0].1.contains("建议："));
        assert!(shown[0].1.contains("仅建议不自动删"));
        drop(shown);

        // Second poll before ack does not re-toast the same alert_id, AND structured tray inspection
        // (P1-08 / E6.4b) must still report AlertsPresent with jumpable read-only advisory summary.
        let outcome2 = state
            .inspect_sentinel_surge_and_notify(Some(0x20), false, false)
            .unwrap();
        match outcome2 {
            SentinelSurgeCheckOutcome::AlertsPresent {
                active_alert_count,
                dispatched_toasts,
                toast_disabled,
                suppressed_by_advisor_count,
                advisory_summaries,
            } => {
                assert_eq!(active_alert_count, 1);
                assert_eq!(dispatched_toasts, 0);
                assert!(!toast_disabled);
                assert_eq!(suppressed_by_advisor_count, 0);
                assert_eq!(advisory_summaries.len(), 1);
                assert_eq!(advisory_summaries[0].alert_id, "surge-warn-1");
                assert!(advisory_summaries[0].read_only_advisory);
            }
            other => panic!("expected AlertsPresent, got {other:?}"),
        }
        let count2 = state
            .check_sentinel_surge_and_notify(Some(0x20), false, false)
            .unwrap();
        assert_eq!(count2, 0);
        assert_eq!(notify_backend.0.load(Ordering::SeqCst), 1);

        // Foreground send_desktop_notification with matching dedup_key shares the same backend
        // dedup set, preventing duplicate toasts across foreground/tray transitions.
        let mut dup_req =
            crate::sentinel::format_surge_alert_notification(&backend.alerts.lock().unwrap()[0]);
        dup_req.force_when_focused = false;
        assert!(!state
            .send_desktop_notification_with_context(Some(0x20), false, &dup_req)
            .unwrap());
        assert_eq!(notify_backend.0.load(Ordering::SeqCst), 1);

        // Conversely, a foreground toast for a new alert_id prevents background tray from re-toasting it.
        let fg_req = DesktopNotificationRequest {
            title: "磁盘空间异常暴涨预警 · C:\\".to_string(),
            body: "10 分钟内净增 +3.00 GB".to_string(),
            severity: DesktopNotificationSeverity::Warning,
            duration_ms: Some(10_000),
            force_when_focused: false,
            dedup_key: Some("surge-warn-fg-2".to_string()),
        };
        assert!(state
            .send_desktop_notification_with_context(Some(0x20), false, &fg_req)
            .unwrap());
        assert_eq!(notify_backend.0.load(Ordering::SeqCst), 2);
        backend.alerts.lock().unwrap().push(UsnSurgeAlert {
            alert_id: "surge-warn-fg-2".to_string(),
            volume: "C:".to_string(),
            window_kind: SurgeWindowKind::TenMinutes,
            detected_at_ms: 1_735_000_005_000,
            net_delta_bytes: 3_000 * 1024 * 1024,
            threshold_bytes: 2_048 * 1024 * 1024,
            volume_free_bytes: 22 * 1024 * 1024 * 1024,
            top_contributors: vec![],
            acknowledged: false,
        });
        let count3 = state
            .check_sentinel_surge_and_notify(Some(0x20), false, false)
            .unwrap();
        assert_eq!(count3, 0);
        assert_eq!(notify_backend.0.load(Ordering::SeqCst), 2);

        // Acknowledge delegates cleanly to backend.
        state
            .acknowledge_usn_alerts(&["surge-warn-1".to_string()])
            .unwrap();
        assert_eq!(backend.acked.lock().unwrap().as_slice(), &["surge-warn-1"]);

        // Install / uninstall controller normalizes volumes and passes purge_config.
        let fake_svc_exe = sandbox.path.join("DiskPulseSvc.exe");
        fs::write(&fake_svc_exe, b"MZ").unwrap();
        let ctrl = Arc::new(MockSentinelCtrl::new(fake_svc_exe, service_active));
        state.set_sentinel_controller_for_test(Arc::clone(&ctrl) as Arc<dyn SentinelController>);
        let after_install = state
            .install_sentinel_service(vec!["c:".to_string(), r"D:\".to_string()])
            .unwrap();
        assert!(after_install.installed);
        assert_eq!(
            ctrl.last_install_volumes.lock().unwrap().as_slice(),
            &["C:", "D:"]
        );
        let after_uninstall = state.uninstall_sentinel_service(true).unwrap();
        assert!(!after_uninstall.installed);
        assert_eq!(*ctrl.last_uninstall_purge.lock().unwrap(), Some(true));
    }
}
