use std::collections::HashMap;
use std::sync::Arc;

use core_actions::{
    DockerWslProbeReport, EnvMigrationMode, JunctionState, QuarantineItemStatus,
    QuarantineLocationMode, QuarantineModePolicy, RecoveryStrategy, UninstallSessionRecord,
};
use core_protocol::{HelperStatus, SnapshotMeta, UsnTelemetrySnapshot, VolumeDriveInfo};
use tauri::{Emitter, State};

use crate::actions::{
    ActionDryRunPlanDto, ActionExecutionResultDto, ActionPlan, BatchSafeCleanPlanDto,
    BatchSafeCleanRequest, BatchSafeCleanResultDto, ExecuteSoftwarePlanRequest,
    GracefulCloseBatchResultDto, GracefulCloseResultDto, GracefulCloseTargetInput, PlanReceipt,
    PreviewSoftwarePlanRequest, RemediationActionRequest, RemediationInspectionDto,
    BATCH_SAFE_CLEAN_PROGRESS_EVENT,
};
use crate::autopilot::{
    AutopilotRunExecutionDto, AutopilotRunListDto, AutopilotScheduleItemDto,
    AutopilotScheduleListDto, DeleteAutopilotScheduleResponseDto, ListAutopilotRunsRequest,
    ListAutopilotSchedulesRequest, RunAutopilotScheduleNowRequest, SaveAutopilotScheduleRequest,
    SyncAutopilotOsTaskRequest, SyncAutopilotOsTaskResponseDto,
};
use crate::config_relocate::{ConfigRelocationProbeReportDto, ProbeConfigRelocationsRequest};
use crate::governance::{
    AuditLogListDto, BatchEnvRedirectItemInput, BatchEnvRedirectResultDto, BatchPurgeReportDto,
    BatchQuarantineRestoreReportDto, EnvRedirectApplyResultDto, EnvRedirectListDto,
    EnvRedirectRevertResultDto, GovernanceOverviewDto, JunctionListDto, JunctionRecoveryResultDto,
    JunctionRestoreReportDto, PurgeItemReportDto, QuarantineBatchPurgeMode, QuarantineListDto,
    QuarantineRestoreReportDto,
};
use crate::im_archive::{
    DiscoverImColdMediaRequest, ImArchiveBatchListDto, ImColdMediaDiscoveryReportDto,
    ListImArchiveBatchesRequest, RestoreImArchiveBatchReportDto, RestoreImArchiveBatchRequest,
};
use core_rules::RuleCategory;

use crate::dormant::{DiscoverDormantProjectsRequest, DormantProjectsReportDto};
use crate::dto::{
    AppBootstrapDto, CommandError, DirectoryProfileDto, ExplorerChildrenResponse, ExplorerMode,
    ExplorerRiskFilter, HomeOverviewDto, IgnoredPathEntry, LargeFileExtensionGroup,
    LargeFileSortBy, LargeFilesResponse, SaveSnapshotReportDto, ScanSessionDto,
    SearchNodesResponse, SentinelServiceStatusDto, ThemeMode, TreemapResponse,
    UpdateUserPreferencesRequest, UserPreferencesDto, OPERATION_PROGRESS_EVENT,
};
use crate::duplicates::{DiscoverDuplicateFilesRequest, DuplicateDiscoveryReportDto};
use crate::explorer::{
    ExplorerChildrenRequest, LargeFilesRequest, SearchExplorerNodesRequest, TreemapTilesRequest,
};
use crate::known_folders::{
    KnownFoldersProbeReportDto, ListRelocationRecordsRequest, ProbeKnownFoldersRequest,
    RelocationRecordsPageDto, RollbackRelocationReportDto, RollbackRelocationRequest,
};
use crate::msix::{MsixRelocationProbeDto, ProbeMsixRelocationRequest};
use crate::notifier::DesktopNotificationRequest;
use crate::onedrive::{DiscoverOneDriveCandidatesRequest, OneDriveCandidatesReportDto};
use crate::playbooks::{
    DeleteUserPlaybookResultDto, PreviewUserPlaybookRequest, SaveUserPlaybookRequest,
    UserPlaybookEntryDto, UserPlaybookListDto,
};
use crate::report_export::{ExportReportRequest, ExportReportResultDto};
use crate::software::{SoftwareAggregationRequest, SoftwareAggregationResponse, SoftwareSortBy};
use crate::state::DesktopState;
use crate::uninstall::{
    BeginUninstallWatchRequest, BeginUninstallWatchResponseDto, DismissUninstallSessionRequest,
    ListUninstallSessionsRequest, ScanUninstallResidueRequest, ScanUninstallResidueResponseDto,
    UninstallSessionListDto,
};
use crate::user_rules::{DataDirOpenTarget, UserRuleListDto, UserRuleMutationResultDto};
use crate::usn_advisor::{
    ListUsnGovernanceAdvisoriesRequest, MuteUsnAdvisoryPathRequest, SnoozeUsnAdvisoryRequest,
    UnmuteUsnAdvisoryPathRequest, UnmuteUsnAdvisoryPathResponseDto, UsnAdvisoryCooldownItemDto,
    UsnGovernanceAdvisoryListDto,
};
use crate::version_family::{
    DiscoverVersionFamiliesRequest, InspectSoftwareAttributedDataRequest,
    SoftwareAttributedDataInspectionDto, VersionFamilyDiscoveryReportDto,
};
use crate::wof::{
    EstimateWofCompressionRequest, ListWofBatchesRequest, UndoWofBatchRequest,
    UndoWofBatchResultDto, WofBatchListDto, WofCompressionEstimateDto,
};

/// Returns startup bootstrap metadata (data directory probe, SQLite paths, loaded rules count,
/// local volumes, Helper status without triggering UAC, and persisted UI theme).
#[tauri::command]
pub async fn get_app_bootstrap(
    state: State<'_, Arc<DesktopState>>,
) -> Result<AppBootstrapDto, String> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.build_bootstrap_dto())
        .await
        .map_err(|err| format!("bootstrap task panicked or was cancelled: {err}"))?
}

/// Persists the selected UI color theme (`"dark"` or `"light"`) to `<data_dir>/config.json`.
#[tauri::command]
pub async fn set_theme(
    state: State<'_, Arc<DesktopState>>,
    theme: ThemeMode,
) -> Result<(), String> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.set_theme(theme))
        .await
        .map_err(|err| format!("set_theme task panicked or was cancelled: {err}"))?
}

/// Returns resolved user cleanup/migration/auto-snapshot preferences for `volume` (Spec 05 §3.2).
#[tauri::command(rename_all = "snake_case")]
pub async fn get_user_preferences(
    state: State<'_, Arc<DesktopState>>,
    volume: Option<String>,
) -> Result<UserPreferencesDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.get_user_preferences(volume.as_deref()))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "get_user_preferences failed",
                err.to_string(),
            )
        })?
}

/// Partially updates and persists user cleanup/migration/auto-snapshot preferences to
/// `<data_dir>/config.json` (Spec 05 §3.2 / §10.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn update_user_preferences(
    app: tauri::AppHandle,
    state: State<'_, Arc<DesktopState>>,
    request: UpdateUserPreferencesRequest,
) -> Result<UserPreferencesDto, CommandError> {
    let state_arc = Arc::clone(state.inner());
    let dto =
        tauri::async_runtime::spawn_blocking(move || state_arc.update_user_preferences(&request))
            .await
            .map_err(|err| {
                CommandError::with_detail(
                    "internal_error",
                    "update_user_preferences failed",
                    err.to_string(),
                )
            })??;
    crate::sync_tray_icon_visibility(&app, state.inner());
    Ok(dto)
}

/// Enumerates all local volumes directly under normal user privilege (never triggers UAC).
#[tauri::command(rename_all = "snake_case")]
pub async fn list_volumes(
    state: State<'_, Arc<DesktopState>>,
) -> Result<Vec<VolumeDriveInfo>, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.list_volumes())
        .await
        .map_err(|err| {
            CommandError::with_detail("internal_error", "list_volumes failed", err.to_string())
        })
}

/// Queries the privileged Helper runtime/countdown status without triggering UAC.
#[tauri::command(rename_all = "snake_case")]
pub async fn get_helper_status(
    state: State<'_, Arc<DesktopState>>,
) -> Result<HelperStatus, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.get_helper_status())
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "get_helper_status failed",
                err.to_string(),
            )
        })
}

/// Immediately sends `Shutdown` to release elevated Helper privileges while keeping in-memory scan
/// caches intact.
#[tauri::command(rename_all = "snake_case")]
pub async fn release_helper(
    state: State<'_, Arc<DesktopState>>,
) -> Result<HelperStatus, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.release_helper())
        .await
        .map_err(|err| {
            CommandError::with_detail("internal_error", "release_helper failed", err.to_string())
        })?
}

/// Scans a single local volume (`$MFT` via on-demand Helper when `prefer_mft == true`, or
/// normal-privilege fallback walk when `prefer_mft == false`), runs Layer 1 classification locally,
/// optionally persists a pruned snapshot (or evaluates the V1.3 auto-baseline policy when
/// `apply_auto_baseline == Some(true)`), and streams throttled progress events over
/// `operation-progress` with cooperative cancellation via `task_id` (Spec 05 §5).
#[allow(clippy::too_many_arguments)]
#[tauri::command(rename_all = "snake_case")]
pub async fn scan_volume(
    app: tauri::AppHandle,
    state: State<'_, Arc<DesktopState>>,
    volume: String,
    prefer_mft: bool,
    auto_save_snapshot: bool,
    snapshot_label: Option<String>,
    apply_auto_baseline: Option<bool>,
    task_id: Option<String>,
    use_sentinel_live_snapshot: Option<bool>,
) -> Result<ScanSessionDto, CommandError> {
    let state = Arc::clone(state.inner());
    let auto_baseline = apply_auto_baseline.unwrap_or(false);
    let use_live = use_sentinel_live_snapshot.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || {
        if use_live {
            state.sync_from_sentinel_live_tree(
                &volume,
                auto_save_snapshot,
                snapshot_label,
                auto_baseline,
                task_id,
                |evt| {
                    let _ = app.emit(OPERATION_PROGRESS_EVENT, evt);
                },
            )
        } else {
            state.scan_volume_with_progress_and_cancel(
                &volume,
                prefer_mft,
                auto_save_snapshot,
                snapshot_label,
                auto_baseline,
                task_id,
                |evt| {
                    let _ = app.emit(OPERATION_PROGRESS_EVENT, evt);
                },
            )
        }
    })
    .await
    .map_err(|err| {
        CommandError::with_detail("internal_error", "scan_volume task failed", err.to_string())
    })?
}

/// Returns the aggregated Home Radar overview for a single volume (ledger accounting, anti-double-
/// count ghost/system breakdowns, snapshot timeline, trend points, top growth, and quick wins).
#[tauri::command(rename_all = "snake_case")]
pub async fn get_home_overview(
    state: State<'_, Arc<DesktopState>>,
    volume: String,
    base_snapshot_id: Option<String>,
) -> Result<HomeOverviewDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        state.get_home_overview(&volume, base_snapshot_id.as_deref())
    })
    .await
    .map_err(|err| {
        CommandError::with_detail(
            "internal_error",
            "get_home_overview task failed",
            err.to_string(),
        )
    })?
}

/// Lists persisted snapshots ordered newest-first, optionally filtered to a single volume.
#[tauri::command(rename_all = "snake_case")]
pub async fn list_snapshots(
    state: State<'_, Arc<DesktopState>>,
    volume: Option<String>,
) -> Result<Vec<SnapshotMeta>, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.list_snapshots(volume.as_deref()))
        .await
        .map_err(|err| {
            CommandError::with_detail("internal_error", "list_snapshots failed", err.to_string())
        })?
}

/// Creates a manual pruned snapshot from the currently cached scan of `volume`.
#[tauri::command(rename_all = "snake_case")]
pub async fn create_snapshot(
    state: State<'_, Arc<DesktopState>>,
    volume: String,
    label: String,
    is_pinned: bool,
) -> Result<SaveSnapshotReportDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.create_snapshot(&volume, &label, is_pinned))
        .await
        .map_err(|err| {
            CommandError::with_detail("internal_error", "create_snapshot failed", err.to_string())
        })?
}

/// Renames a stored snapshot's custom user label.
#[tauri::command(rename_all = "snake_case")]
pub async fn rename_snapshot(
    state: State<'_, Arc<DesktopState>>,
    id: String,
    label: String,
) -> Result<SnapshotMeta, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.rename_snapshot(&id, &label))
        .await
        .map_err(|err| {
            CommandError::with_detail("internal_error", "rename_snapshot failed", err.to_string())
        })?
}

/// Toggles pin protection on a stored snapshot.
#[tauri::command(rename_all = "snake_case")]
pub async fn set_snapshot_pinned(
    state: State<'_, Arc<DesktopState>>,
    id: String,
    is_pinned: bool,
) -> Result<SnapshotMeta, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.set_snapshot_pinned(&id, is_pinned))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "set_snapshot_pinned failed",
                err.to_string(),
            )
        })?
}

/// Deletes a stored snapshot (rejects pinned snapshots unless `force_if_pinned == true`).
#[tauri::command(rename_all = "snake_case")]
pub async fn delete_snapshot(
    state: State<'_, Arc<DesktopState>>,
    id: String,
    force_if_pinned: Option<bool>,
) -> Result<bool, CommandError> {
    let state = Arc::clone(state.inner());
    let force = force_if_pinned.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || state.delete_snapshot(&id, force))
        .await
        .map_err(|err| {
            CommandError::with_detail("internal_error", "delete_snapshot failed", err.to_string())
        })?
}

/// Paginated lazy-load query for direct children under `parent_path_hash` in Stock or Diff mode
/// (Spec 03 §5.2).
#[allow(clippy::too_many_arguments)]
#[tauri::command(rename_all = "snake_case")]
pub async fn get_explorer_children(
    state: State<'_, Arc<DesktopState>>,
    volume: String,
    mode: ExplorerMode,
    parent_path_hash: Option<String>,
    base_snapshot_id: Option<String>,
    target_snapshot_id: Option<String>,
    risk_filter: Option<ExplorerRiskFilter>,
    query: Option<String>,
    noise_threshold_bytes: Option<u64>,
    offset: Option<usize>,
    limit: Option<usize>,
) -> Result<ExplorerChildrenResponse, CommandError> {
    let state = Arc::clone(state.inner());
    let req = ExplorerChildrenRequest {
        volume,
        mode,
        parent_path_hash,
        base_snapshot_id,
        target_snapshot_id,
        risk_filter,
        query,
        noise_threshold_bytes,
        offset,
        limit,
    };
    tauri::async_runtime::spawn_blocking(move || state.get_explorer_children(&req))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "get_explorer_children failed",
                err.to_string(),
            )
        })?
}

/// Returns Top-N Treemap tiles under `root_path_hash` with tail items merged into `其他 (N 项)`
/// (Spec 03 §5.2).
#[allow(clippy::too_many_arguments)]
#[tauri::command(rename_all = "snake_case")]
pub async fn get_treemap_tiles(
    state: State<'_, Arc<DesktopState>>,
    volume: String,
    mode: ExplorerMode,
    root_path_hash: Option<String>,
    base_snapshot_id: Option<String>,
    target_snapshot_id: Option<String>,
    max_tiles: Option<usize>,
    risk_filter: Option<ExplorerRiskFilter>,
    noise_threshold_bytes: Option<u64>,
) -> Result<TreemapResponse, CommandError> {
    let state = Arc::clone(state.inner());
    let req = TreemapTilesRequest {
        volume,
        mode,
        root_path_hash,
        base_snapshot_id,
        target_snapshot_id,
        max_tiles,
        risk_filter,
        noise_threshold_bytes,
    };
    tauri::async_runtime::spawn_blocking(move || state.get_treemap_tiles(&req))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "get_treemap_tiles failed",
                err.to_string(),
            )
        })?
}

/// Searches across the volume in Stock or Diff mode by path/name/identity substring and risk filter
/// with bounded window pagination (`offset` / `limit` / `has_more` / `capped_at`, Spec 03 §5.2 & Spec 06 §3.2).
#[allow(clippy::too_many_arguments)]
#[tauri::command(rename_all = "snake_case")]
pub async fn search_explorer_nodes(
    state: State<'_, Arc<DesktopState>>,
    volume: String,
    mode: ExplorerMode,
    query: String,
    risk_filter: Option<ExplorerRiskFilter>,
    base_snapshot_id: Option<String>,
    target_snapshot_id: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
) -> Result<SearchNodesResponse, CommandError> {
    let state = Arc::clone(state.inner());
    let req = SearchExplorerNodesRequest {
        volume,
        mode,
        query,
        risk_filter,
        base_snapshot_id,
        target_snapshot_id,
        offset,
        limit,
    };
    tauri::async_runtime::spawn_blocking(move || state.search_explorer_nodes(&req))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "search_explorer_nodes failed",
                err.to_string(),
            )
        })?
}

/// Computes a Layer 2 local structural profile (`DirectoryProfileDto`, `file_contents_read: false`)
/// for a directory node identified by 16-char lowercase hex `path_hash` (Spec 03 §5.2).
#[tauri::command(rename_all = "snake_case")]
pub async fn get_node_profile(
    state: State<'_, Arc<DesktopState>>,
    volume: String,
    path_hash: String,
    probe_authenticode: Option<bool>,
) -> Result<DirectoryProfileDto, CommandError> {
    let state = Arc::clone(state.inner());
    let probe = probe_authenticode.unwrap_or(true);
    tauri::async_runtime::spawn_blocking(move || state.get_node_profile(&volume, &path_hash, probe))
        .await
        .map_err(|err| {
            CommandError::with_detail("internal_error", "get_node_profile failed", err.to_string())
        })?
}

/// Scans in-memory leaf files in a single pass via a bounded heap to return the Top N files
/// matching size threshold, extension group / custom extensions, optional query, and sort order
/// (E2.3 Spec 05 §7.1 & E3.2 Spec 06 §3.3; normal privilege, zero UAC).
#[allow(clippy::too_many_arguments)]
#[tauri::command(rename_all = "snake_case")]
pub async fn get_large_files(
    state: State<'_, Arc<DesktopState>>,
    volume: String,
    min_bytes: Option<u64>,
    extension_group: Option<LargeFileExtensionGroup>,
    extensions: Option<Vec<String>>,
    query: Option<String>,
    limit: Option<usize>,
    sort_by: Option<LargeFileSortBy>,
) -> Result<LargeFilesResponse, CommandError> {
    let state = Arc::clone(state.inner());
    let req = LargeFilesRequest {
        volume,
        min_bytes,
        extension_group,
        extensions,
        query,
        limit,
        sort_by,
    };
    tauri::async_runtime::spawn_blocking(move || state.get_large_files(&req))
        .await
        .map_err(|err| {
            CommandError::with_detail("internal_error", "get_large_files failed", err.to_string())
        })?
}

/// Inspects a target directory, file, Quick Win, Top Growth item, or System Highlight for the
/// unified right-side 1–3 step Inspector Drawer (P3.5).
#[tauri::command(rename_all = "snake_case")]
pub async fn inspect_remediation_target(
    state: State<'_, Arc<DesktopState>>,
    volume: String,
    path_hash: Option<String>,
    full_path: Option<String>,
    quarantine_policy: Option<QuarantineModePolicy>,
) -> Result<RemediationInspectionDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        state.inspect_remediation_target(
            &volume,
            path_hash.as_deref(),
            full_path.as_deref(),
            quarantine_policy,
        )
    })
    .await
    .map_err(|err| {
        CommandError::with_detail(
            "internal_error",
            "inspect_remediation_target failed",
            err.to_string(),
        )
    })?
}

/// Computes a strictly non-mutating Step 2 Dry-run preview (guardrails, Restart Manager lock
/// detection, dual-mode quarantine honest space split, Junction plan, CommandTemplate plan, or
/// HKCU Environment redirect plan) (P3.5).
#[tauri::command(rename_all = "snake_case")]
pub async fn preview_remediation_action(
    state: State<'_, Arc<DesktopState>>,
    request: RemediationActionRequest,
) -> Result<ActionDryRunPlanDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.preview_remediation_action(&request))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "preview_remediation_action failed",
                err.to_string(),
            )
        })?
}

/// Executes a Step 3 remediation action through `core-actions` (routing elevated CommandTemplates
/// to Helper while keeping HKCU\Environment and SQLite strictly inside normal-privilege UI) and
/// streams throttled progress events over `operation-progress` with cooperative cancellation
/// via `request.task_id` (P3.5 / E2.2, Spec 05 §5).
#[tauri::command(rename_all = "snake_case")]
pub async fn execute_remediation_action(
    app: tauri::AppHandle,
    state: State<'_, Arc<DesktopState>>,
    request: RemediationActionRequest,
) -> Result<ActionExecutionResultDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        state.execute_remediation_action_with_progress(&request, |evt| {
            let _ = app.emit(OPERATION_PROGRESS_EVENT, evt);
        })
    })
    .await
    .map_err(|err| {
        CommandError::with_detail(
            "internal_error",
            "execute_remediation_action failed",
            err.to_string(),
        )
    })?
}

/// Computes a strictly non-mutating Dry-run plan for Batch 🟢 Safe Clean, enforcing engine-level
/// `Safe`-only gating, path deduplication, Restart Manager checks, and honest cross-drive vs
/// same-drive space accounting (P3.5).
#[tauri::command(rename_all = "snake_case")]
pub async fn preview_batch_safe_clean(
    state: State<'_, Arc<DesktopState>>,
    request: BatchSafeCleanRequest,
) -> Result<BatchSafeCleanPlanDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.preview_batch_safe_clean(&request))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "preview_batch_safe_clean failed",
                err.to_string(),
            )
        })?
}

/// Executes Batch 🟢 Safe Clean (`DirectDelete` by default for verified rebuildable caches, or
/// `Quarantine` when explicitly selected) while streaming live progress events over
/// `batch-safe-clean-progress` (P3.5).
#[tauri::command(rename_all = "snake_case")]
pub async fn execute_batch_safe_clean(
    app: tauri::AppHandle,
    state: State<'_, Arc<DesktopState>>,
    request: BatchSafeCleanRequest,
) -> Result<BatchSafeCleanResultDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        state.execute_batch_safe_clean_with_progress(&request, |evt| {
            let _ = app.emit(BATCH_SAFE_CLEAN_PROGRESS_EVENT, evt);
        })
    })
    .await
    .map_err(|err| {
        CommandError::with_detail(
            "internal_error",
            "execute_batch_safe_clean failed",
            err.to_string(),
        )
    })?
}

/// Discovers dormant project build artifacts over the already-scanned in-memory tree for a
/// single volume, layering ignored paths, USN rolling-window writes, and Restart Manager lock
/// checks (E4.2b, Spec 08 §4.2–§4.3 & §7.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn discover_dormant_projects(
    state: State<'_, Arc<DesktopState>>,
    request: DiscoverDormantProjectsRequest,
) -> Result<DormantProjectsReportDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.discover_dormant_projects(&request))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "discover_dormant_projects failed",
                err.to_string(),
            )
        })?
}

/// Zero-secondary-walk discovery of hydrated local OneDrive files on an already-scanned volume,
/// verified against active Windows Cloud Filter sync roots in the normal-privilege user session
/// (E5.2a, Spec 09 §4.2 & §10.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn discover_onedrive_dehydrate_candidates(
    state: State<'_, Arc<DesktopState>>,
    request: DiscoverOneDriveCandidatesRequest,
) -> Result<OneDriveCandidatesReportDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        state.discover_onedrive_dehydrate_candidates(&request)
    })
    .await
    .map_err(|err| {
        CommandError::with_detail(
            "internal_error",
            "discover_onedrive_dehydrate_candidates failed",
            err.to_string(),
        )
    })?
}

/// Probes the 6 standard user content Windows Known Folders on dedicated COM STA threads inside
/// the normal-privilege UI process, checking OneDrive KFM mutual exclusion and policy capabilities
/// (E5.2b, Spec 09 §5 & §10.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn probe_known_folders(
    state: State<'_, Arc<DesktopState>>,
    request: Option<ProbeKnownFoldersRequest>,
) -> Result<KnownFoldersProbeReportDto, CommandError> {
    let state = Arc::clone(state.inner());
    let req = request.unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || state.probe_known_folders(&req))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "probe_known_folders failed",
                err.to_string(),
            )
        })?
}

/// Probes all 18 V1.7 AI model / toolchain / package manager config-aware relocation adapters
/// inside the normal-privilege interactive user process (zero `PrivilegedBackend` calls; E5.3b,
/// Spec 09 §6 & §10.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn probe_config_relocations(
    state: State<'_, Arc<DesktopState>>,
    request: Option<ProbeConfigRelocationsRequest>,
) -> Result<ConfigRelocationProbeReportDto, CommandError> {
    let state = Arc::clone(state.inner());
    let req = request.unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || state.probe_config_relocations(&req))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "probe_config_relocations failed",
                err.to_string(),
            )
        })?
}

/// Lists persisted V1.7 `relocation_records` with automatic crash recovery for stale `running`
/// entries (E5.2b, Spec 09 §3.2 & §10.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn list_relocation_records(
    state: State<'_, Arc<DesktopState>>,
    request: Option<ListRelocationRecordsRequest>,
) -> Result<RelocationRecordsPageDto, CommandError> {
    let state = Arc::clone(state.inner());
    let req = request.unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || state.list_relocation_records(&req))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "list_relocation_records failed",
                err.to_string(),
            )
        })?
}

/// Rolls back a persisted `relocation_records` entry (supporting `KnownFolder` native rollback
/// and `ConfigRelocate` drift-checked SHA-256 backup + `HKCU\Environment` rollback; E5.2b / E5.3b,
/// Spec 09 §5.2, §6.3 & §10.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn rollback_relocation(
    app: tauri::AppHandle,
    state: State<'_, Arc<DesktopState>>,
    request: RollbackRelocationRequest,
) -> Result<RollbackRelocationReportDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        state.rollback_relocation_with_progress(&request, |evt| {
            let _ = app.emit(OPERATION_PROGRESS_EVENT, evt);
        })
    })
    .await
    .map_err(|err| {
        CommandError::with_detail(
            "internal_error",
            "rollback_relocation failed",
            err.to_string(),
        )
    })?
}

/// Discovers WeChat 3.x / 4.0 and QQ / NTQQ cold media candidates strictly inside whitelisted
/// media subtrees in the normal-privilege interactive user process (reusing
/// `core_rules::probe_local_dynamic_paths` + default `Documents` roots; zero `PrivilegedBackend`
/// calls; E5.4b, Spec 09 §7.1 & §10.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn discover_im_cold_media(
    state: State<'_, Arc<DesktopState>>,
    request: Option<DiscoverImColdMediaRequest>,
) -> Result<ImColdMediaDiscoveryReportDto, CommandError> {
    let state = Arc::clone(state.inner());
    let req = request.unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || state.discover_im_cold_media(&req))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "discover_im_cold_media failed",
                err.to_string(),
            )
        })?
}

/// Lists persisted V1.7 WeChat / QQ cold media archive batches (`im_archive_batches`) with
/// automatic crash recovery for stale `running` batches (E5.4b, Spec 09 §3.2 & §10.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn list_im_archive_batches(
    state: State<'_, Arc<DesktopState>>,
    request: Option<ListImArchiveBatchesRequest>,
) -> Result<ImArchiveBatchListDto, CommandError> {
    let state = Arc::clone(state.inner());
    let req = request.unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || state.list_im_archive_batches(&req))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "list_im_archive_batches failed",
                err.to_string(),
            )
        })?
}

/// Restores a full batch or selected relative paths from a persisted WeChat / QQ cold media
/// archive back to their exact original locations (verifying SHA-256, enforcing `+64 MiB` source
/// space headroom, skipping existing path conflicts without clobbering, and supporting
/// `cancel_operation(task_id)`; E5.4b, Spec 09 §7.2 & §10.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn restore_im_archive_batch(
    app: tauri::AppHandle,
    state: State<'_, Arc<DesktopState>>,
    request: RestoreImArchiveBatchRequest,
) -> Result<RestoreImArchiveBatchReportDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        state.restore_im_archive_batch_with_progress(&request, |evt| {
            let _ = app.emit(OPERATION_PROGRESS_EVENT, evt);
        })
    })
    .await
    .map_err(|err| {
        CommandError::with_detail(
            "internal_error",
            "restore_im_archive_batch failed",
            err.to_string(),
        )
    })?
}

/// Discovers multi-version software families (JetBrains / Electron-Squirrel / IM·Browser /
/// SDK·Runtime) strictly from the already-scanned volume tree in normal-privilege UI memory
/// (zero secondary disk walk, zero UAC; E5.5a, Spec 09 §8.1 & §10.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn discover_version_families(
    state: State<'_, Arc<DesktopState>>,
    request: DiscoverVersionFamiliesRequest,
) -> Result<VersionFamilyDiscoveryReportDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.discover_version_families(&request))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "discover_version_families failed",
                err.to_string(),
            )
        })?
}

/// Read-only drill-down of Top 20 unknown subdirectories under a software group's
/// `AttributedData` roots with local structural profiles (Top 3 extensions, latest mtime, reparse
/// tag label), V1.7 adapter candidate matches, and a `SoftwareAdapterMetadataDto` capability card
/// (E5.5a, Spec 09 §8.2 & §10.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn inspect_software_attributed_data(
    state: State<'_, Arc<DesktopState>>,
    request: InspectSoftwareAttributedDataRequest,
) -> Result<SoftwareAttributedDataInspectionDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.inspect_software_attributed_data(&request))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "inspect_software_attributed_data failed",
                err.to_string(),
            )
        })?
}

/// Probes Windows MSIX `PackageVolume`s, non-system user-movable third-party Store packages, and
/// runtime portable feasibility (`ReadyElevatedSameUser` / `RequiresSameUserElevation` /
/// `BlockedCrossAccountOrService` / `BlockedByUnpackagedIdentity`; E5.5b, Spec 09 §9.1 & §10.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn probe_msix_relocation(
    state: State<'_, Arc<DesktopState>>,
    request: Option<ProbeMsixRelocationRequest>,
) -> Result<MsixRelocationProbeDto, CommandError> {
    let state = Arc::clone(state.inner());
    let req = request.unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || state.probe_msix_relocation(&req))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "probe_msix_relocation failed",
                err.to_string(),
            )
        })?
}

/// Captures a software's pre-uninstall path baseline, launches `ms-settings:appsfeatures` (default)
/// or a strictly whitelisted interactive Win32 uninstaller, and records a `waiting_uninstall`
/// session in `uninstall_sessions` (normal-privilege UI; E6.2b, Spec 10 §4.1 & §9.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn begin_uninstall_watch(
    state: State<'_, Arc<DesktopState>>,
    request: BeginUninstallWatchRequest,
) -> Result<BeginUninstallWatchResponseDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.begin_uninstall_watch(&request))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "begin_uninstall_watch failed",
                err.to_string(),
            )
        })?
}

/// Re-collects live local software inventory to enforce the uninstall confirmation hard gate,
/// reviews leftover residue with cross-software shared vendor protection and `PathGuard` /
/// Restart Manager checks, and updates `uninstall_sessions` (E6.2b, Spec 10 §4.2 & §9.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn scan_uninstall_residue(
    state: State<'_, Arc<DesktopState>>,
    request: ScanUninstallResidueRequest,
) -> Result<ScanUninstallResidueResponseDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.scan_uninstall_residue(&request))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "scan_uninstall_residue failed",
                err.to_string(),
            )
        })?
}

/// Lists official uninstall tracking sessions newest-first (E6.2b, Spec 10 §9.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn list_uninstall_sessions(
    state: State<'_, Arc<DesktopState>>,
    request: Option<ListUninstallSessionsRequest>,
) -> Result<UninstallSessionListDto, CommandError> {
    let state = Arc::clone(state.inner());
    let req = request.unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || state.list_uninstall_sessions(&req))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "list_uninstall_sessions failed",
                err.to_string(),
            )
        })?
}

/// Dismisses/archives an existing official uninstall tracking session (E6.2b, Spec 10 §9.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn dismiss_uninstall_session(
    state: State<'_, Arc<DesktopState>>,
    request: DismissUninstallSessionRequest,
) -> Result<UninstallSessionRecord, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.dismiss_uninstall_session(&request))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "dismiss_uninstall_session failed",
                err.to_string(),
            )
        })?
}

/// Discovers exact duplicate files on an already-scanned volume via the 3-stage pipeline (0 ms
/// size bucketing + FRN hard-link dedup -> 64 KiB `xxh3_64` partial hash -> streaming `SHA-256`),
/// streaming `operation-progress` events and supporting cooperative `cancel_operation(task_id)`
/// (E6.3b, Spec 10 §5.1–§5.2 & §9.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn discover_duplicate_files(
    app: tauri::AppHandle,
    state: State<'_, Arc<DesktopState>>,
    request: DiscoverDuplicateFilesRequest,
) -> Result<DuplicateDiscoveryReportDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        state.discover_duplicate_files_with_progress(&request, |evt| {
            let _ = app.emit(OPERATION_PROGRESS_EVENT, evt);
        })
    })
    .await
    .map_err(|err| {
        CommandError::with_detail(
            "internal_error",
            "discover_duplicate_files failed",
            err.to_string(),
        )
    })?
}

/// Probes the local Docker daemon (freezing `context_name` and `daemon_id`, blocking remote or
/// non-whitelisted endpoints) and WSL distributions / `.vhdx` disks in the normal-privilege real
/// user session — never routed to Helper or Service (E4.3a, Spec 08 §5.2 & §7.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn probe_docker_wsl(
    state: State<'_, Arc<DesktopState>>,
) -> Result<DockerWslProbeReport, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.probe_docker_wsl())
        .await
        .map_err(|err| {
            CommandError::with_detail("internal_error", "probe_docker_wsl failed", err.to_string())
        })?
}

/// Checks target volume NTFS/WOF capability and runs stratified trial compression sampling in an
/// ACL-protected RAII temporary directory (E4.4b, Spec 08 §6.2 & §7.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn estimate_wof_compression(
    state: State<'_, Arc<DesktopState>>,
    request: EstimateWofCompressionRequest,
) -> Result<WofCompressionEstimateDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.estimate_wof_compression(&request))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "estimate_wof_compression failed",
                err.to_string(),
            )
        })?
}

/// Paginated query over persisted WOF compression batches (`wof_compression_batches`), marking
/// any stale `running` batches without an active in-process handle as `interrupted`
/// (E4.4d, Spec 08 §6.4 & §7.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn list_wof_batches(
    state: State<'_, Arc<DesktopState>>,
    request: Option<ListWofBatchesRequest>,
) -> Result<WofBatchListDto, CommandError> {
    let state = Arc::clone(state.inner());
    let req = request.unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || state.list_wof_batches(&req))
        .await
        .map_err(|err| {
            CommandError::with_detail("internal_error", "list_wof_batches failed", err.to_string())
        })?
}

/// Idempotently undoes a single WOF compression batch (space-prechecked, per-file identity and
/// WOF state verified so upgraded/replaced files are skipped as `undo_skipped_changed`), streaming
/// progress over `operation-progress` and supporting `cancel_operation(task_id)`
/// (E4.4d, Spec 08 §6.4 & §7.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn undo_wof_batch(
    app: tauri::AppHandle,
    state: State<'_, Arc<DesktopState>>,
    request: UndoWofBatchRequest,
) -> Result<UndoWofBatchResultDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        state.undo_wof_batch_with_progress(&request, |evt| {
            let _ = app.emit(OPERATION_PROGRESS_EVENT, evt);
        })
    })
    .await
    .map_err(|err| {
        CommandError::with_detail("internal_error", "undo_wof_batch failed", err.to_string())
    })?
}

/// Generates an immutable, backend-cached `ActionPlan` preview (E4.1b, Spec 08 §3 & §7.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn preview_software_plan(
    state: State<'_, Arc<DesktopState>>,
    request: PreviewSoftwarePlanRequest,
) -> Result<ActionPlan, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.preview_software_plan(&request))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "preview_software_plan failed",
                err.to_string(),
            )
        })?
}

/// Atomically claims and executes a cached `ActionPlan` (`previewed -> executing -> terminal`),
/// reusing `cancel_operation(task_id)` for cooperative cancellation and streaming progress over
/// `operation-progress` (E4.1b, Spec 08 §3.2 & §7.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn execute_software_plan(
    app: tauri::AppHandle,
    state: State<'_, Arc<DesktopState>>,
    request: ExecuteSoftwarePlanRequest,
) -> Result<PlanReceipt, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        state.execute_software_plan_with_progress(&request, |evt| {
            let _ = app.emit(OPERATION_PROGRESS_EVENT, evt);
        })
    })
    .await
    .map_err(|err| {
        CommandError::with_detail(
            "internal_error",
            "execute_software_plan failed",
            err.to_string(),
        )
    })?
}

/// Returns lightweight aggregate metrics across Quarantine, Junction Ledger, Env Redirects, and
/// immutable Audit Logs (P3.6).
#[tauri::command(rename_all = "snake_case")]
pub async fn get_governance_overview(
    state: State<'_, Arc<DesktopState>>,
    volume: Option<String>,
) -> Result<GovernanceOverviewDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.get_governance_overview(volume.as_deref()))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "get_governance_overview failed",
                err.to_string(),
            )
        })?
}

/// Lists dual-mode honest quarantine items, aggregate summary, and read-only 7-day expiry reminders
/// (P3.6).
#[tauri::command(rename_all = "snake_case")]
pub async fn list_quarantine_items(
    state: State<'_, Arc<DesktopState>>,
    status: Option<QuarantineItemStatus>,
    location_mode: Option<QuarantineLocationMode>,
    orig_volume: Option<String>,
    expired_only: Option<bool>,
    limit: Option<usize>,
) -> Result<QuarantineListDto, CommandError> {
    let state = Arc::clone(state.inner());
    let exp_only = expired_only.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || {
        state.list_quarantine_items(
            status,
            location_mode,
            orig_volume.as_deref(),
            exp_only,
            limit,
        )
    })
    .await
    .map_err(|err| {
        CommandError::with_detail(
            "internal_error",
            "list_quarantine_items failed",
            err.to_string(),
        )
    })?
}

/// Restores a single active quarantine item back to its original path (with collision & lock guards)
/// (P3.6).
#[tauri::command(rename_all = "snake_case")]
pub async fn restore_quarantine_item(
    state: State<'_, Arc<DesktopState>>,
    id: String,
) -> Result<QuarantineRestoreReportDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.restore_quarantine_item(&id))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "restore_quarantine_item failed",
                err.to_string(),
            )
        })?
}

/// Restores a selected batch of active quarantine items back to their original paths (max 200,
/// E3.3 Spec 06 §4.4).
#[tauri::command(rename_all = "snake_case")]
pub async fn restore_quarantine_batch(
    state: State<'_, Arc<DesktopState>>,
    ids: Vec<String>,
) -> Result<BatchQuarantineRestoreReportDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.restore_quarantine_batch(&ids))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "restore_quarantine_batch failed",
                err.to_string(),
            )
        })?
}

/// Permanently deletes a single active quarantine item ONLY when explicitly confirmed (`confirmed == true`)
/// (P3.6).
#[tauri::command(rename_all = "snake_case")]
pub async fn purge_quarantine_item(
    state: State<'_, Arc<DesktopState>>,
    id: String,
    confirmed: bool,
    confirmed_by: Option<String>,
) -> Result<PurgeItemReportDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        state.purge_quarantine_item(&id, confirmed, confirmed_by.as_deref())
    })
    .await
    .map_err(|err| {
        CommandError::with_detail(
            "internal_error",
            "purge_quarantine_item failed",
            err.to_string(),
        )
    })?
}

/// Manually purges expired or all active quarantine items ONLY after explicit user confirmation
/// (P3.6).
#[tauri::command(rename_all = "snake_case")]
pub async fn purge_quarantine_batch(
    state: State<'_, Arc<DesktopState>>,
    mode: QuarantineBatchPurgeMode,
    confirmed: bool,
    confirmed_by: Option<String>,
) -> Result<BatchPurgeReportDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        state.purge_quarantine_batch(mode, confirmed, confirmed_by.as_deref())
    })
    .await
    .map_err(|err| {
        CommandError::with_detail(
            "internal_error",
            "purge_quarantine_batch failed",
            err.to_string(),
        )
    })?
}

/// Manually purges a user-selected list of active quarantine items ONLY when `confirmed == true`
/// (E3.3 Spec 06 §4.4).
#[tauri::command(rename_all = "snake_case")]
pub async fn purge_quarantine_selected(
    state: State<'_, Arc<DesktopState>>,
    ids: Vec<String>,
    confirmed: bool,
    confirmed_by: Option<String>,
) -> Result<BatchPurgeReportDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        state.purge_quarantine_selected(&ids, confirmed, confirmed_by.as_deref())
    })
    .await
    .map_err(|err| {
        CommandError::with_detail(
            "internal_error",
            "purge_quarantine_selected failed",
            err.to_string(),
        )
    })?
}

/// Lists Junction migration ledger entries, summary, and diagnosed interrupted transactions (P3.6).
#[tauri::command(rename_all = "snake_case")]
pub async fn list_junction_entries(
    state: State<'_, Arc<DesktopState>>,
    state_filter: Option<JunctionState>,
    interrupted_only: Option<bool>,
    source_volume: Option<String>,
    limit: Option<usize>,
) -> Result<JunctionListDto, CommandError> {
    let state = Arc::clone(state.inner());
    let only_int = interrupted_only.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || {
        state.list_junction_entries(state_filter, only_int, source_volume.as_deref(), limit)
    })
    .await
    .map_err(|err| {
        CommandError::with_detail(
            "internal_error",
            "list_junction_entries failed",
            err.to_string(),
        )
    })?
}

/// Recovers an interrupted Junction transaction via `auto` / `resume` / `rollback` (P3.6).
#[tauri::command(rename_all = "snake_case")]
pub async fn recover_interrupted_junction(
    state: State<'_, Arc<DesktopState>>,
    id: String,
    strategy: RecoveryStrategy,
) -> Result<JunctionRecoveryResultDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.recover_interrupted_junction(&id, strategy))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "recover_interrupted_junction failed",
                err.to_string(),
            )
        })?
}

/// One-click migrate-back ("一键迁回") for an active Junction entry with SHA-256 verification (P3.6).
#[tauri::command(rename_all = "snake_case")]
pub async fn restore_junction_entry(
    state: State<'_, Arc<DesktopState>>,
    id: String,
) -> Result<JunctionRestoreReportDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.restore_junction_entry(&id))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "restore_junction_entry failed",
                err.to_string(),
            )
        })?
}

/// Audits rule-defined `HKCU\Environment` source redirection status under normal user privilege
/// (P3.6).
#[tauri::command(rename_all = "snake_case")]
pub async fn list_env_redirects(
    state: State<'_, Arc<DesktopState>>,
    preferred_target_drive: Option<String>,
) -> Result<EnvRedirectListDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        state.list_env_redirects(preferred_target_drive.as_deref())
    })
    .await
    .map_err(|err| {
        CommandError::with_detail(
            "internal_error",
            "list_env_redirects failed",
            err.to_string(),
        )
    })?
}

/// Writes an environment variable into `HKCU\Environment`, broadcasts `WM_SETTINGCHANGE`, and logs
/// to `audit_logs` (P3.6).
#[tauri::command(rename_all = "snake_case")]
pub async fn apply_env_redirect(
    state: State<'_, Arc<DesktopState>>,
    env_var: String,
    target_dir: String,
    source_dir: Option<String>,
    migration_mode: Option<EnvMigrationMode>,
) -> Result<EnvRedirectApplyResultDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        state.apply_env_redirect(&env_var, &target_dir, source_dir.as_deref(), migration_mode)
    })
    .await
    .map_err(|err| {
        CommandError::with_detail(
            "internal_error",
            "apply_env_redirect failed",
            err.to_string(),
        )
    })?
}

/// Serially applies a batch of `HKCU\Environment` redirects with per-item audit logging and a
/// single unified `WM_SETTINGCHANGE` broadcast (E3.3 Spec 06 §4.3).
#[tauri::command(rename_all = "snake_case")]
pub async fn apply_env_redirects_batch(
    state: State<'_, Arc<DesktopState>>,
    items: Vec<BatchEnvRedirectItemInput>,
    migration_mode: EnvMigrationMode,
) -> Result<BatchEnvRedirectResultDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        state.apply_env_redirects_batch(&items, migration_mode)
    })
    .await
    .map_err(|err| {
        CommandError::with_detail(
            "internal_error",
            "apply_env_redirects_batch failed",
            err.to_string(),
        )
    })?
}

/// Removes a custom `HKCU\Environment` redirect override and broadcasts `WM_SETTINGCHANGE` (P3.6).
#[tauri::command(rename_all = "snake_case")]
pub async fn revert_env_redirect(
    state: State<'_, Arc<DesktopState>>,
    env_var: String,
) -> Result<EnvRedirectRevertResultDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.revert_env_redirect(&env_var))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "revert_env_redirect failed",
                err.to_string(),
            )
        })?
}

/// Queries the immutable append-only `audit_logs` SQLite ledger with filters (P3.6).
#[tauri::command(rename_all = "snake_case")]
pub async fn list_audit_logs(
    state: State<'_, Arc<DesktopState>>,
    action_type: Option<String>,
    success: Option<bool>,
    target_contains: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
) -> Result<AuditLogListDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        state.list_audit_logs(
            action_type.as_deref(),
            success,
            target_contains.as_deref(),
            limit,
            offset,
        )
    })
    .await
    .map_err(|err| {
        CommandError::with_detail("internal_error", "list_audit_logs failed", err.to_string())
    })?
}

/// Computes deduplicated per-software disk usage aggregation for a single scanned volume,
/// combining install bodies, matched caches 🟢, command targets 🟡, migrate targets 🟠,
/// protected containers 🔴, and positively attributed directories 🟣 without double-counting
/// (E1.5, Spec 04 §6.3; normal privilege, zero UAC).
#[tauri::command(rename_all = "snake_case")]
pub async fn get_software_aggregation(
    state: State<'_, Arc<DesktopState>>,
    volume: String,
    category: Option<RuleCategory>,
    query: Option<String>,
    sort_by: Option<SoftwareSortBy>,
    include_system: Option<bool>,
    min_total_bytes: Option<u64>,
) -> Result<SoftwareAggregationResponse, CommandError> {
    let state = Arc::clone(state.inner());
    let req = SoftwareAggregationRequest {
        volume,
        category,
        query,
        sort_by,
        include_system,
        min_total_bytes,
    };
    tauri::async_runtime::spawn_blocking(move || state.get_software_aggregation(&req))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "get_software_aggregation failed",
                err.to_string(),
            )
        })?
}

/// Opens a local folder (or selects a local file inside its parent folder) in Windows File
/// Explorer under normal user privilege (zero UAC).
#[tauri::command(rename_all = "snake_case")]
pub async fn open_in_explorer(path: String) -> Result<(), CommandError> {
    tauri::async_runtime::spawn_blocking(move || crate::actions::open_in_explorer(&path))
        .await
        .map_err(|err| {
            CommandError::with_detail("internal_error", "open_in_explorer failed", err.to_string())
        })?
}

/// Opens the native Win32 COM `IFileOpenDialog` folder picker modal to the caller window under
/// normal user privilege (zero new dependencies, rejects UNC shares, returns `None` on cancel;
/// Spec 05 §2.2).
#[tauri::command(rename_all = "snake_case")]
pub async fn pick_folder(
    window: tauri::WebviewWindow,
    title: Option<String>,
    initial_dir: Option<String>,
) -> Result<Option<String>, CommandError> {
    #[cfg(windows)]
    let owner_hwnd = window.hwnd().ok().map(|h| h.0 as isize);
    #[cfg(not(windows))]
    let owner_hwnd: Option<isize> = {
        let _ = &window;
        None
    };

    tauri::async_runtime::spawn_blocking(move || {
        crate::folder_picker::pick_folder_dialog(owner_hwnd, title, initial_dir)
    })
    .await
    .map_err(|err| {
        CommandError::with_detail("internal_error", "pick_folder failed", err.to_string())
    })?
}

/// Cooperatively cancels an active long-running scan or remediation operation identified by
/// `task_id`. Idempotently returns `false` if the task already finished or is unknown (Spec 05 §5.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn cancel_operation(
    state: State<'_, Arc<DesktopState>>,
    task_id: String,
) -> Result<bool, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.cancel_operation(&task_id))
        .await
        .map_err(|err| {
            CommandError::with_detail("internal_error", "cancel_operation failed", err.to_string())
        })?
}

/// Lists all persisted ignored (whitelisted) paths from `<data_dir>/config.json` (E2.4, Spec 05 §3.3).
#[tauri::command(rename_all = "snake_case")]
pub async fn list_ignored_paths(
    state: State<'_, Arc<DesktopState>>,
) -> Result<Vec<IgnoredPathEntry>, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.list_ignored_paths())
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "list_ignored_paths failed",
                err.to_string(),
            )
        })?
}

/// Persists a path into `<data_dir>/config.json`'s `ignored_paths` whitelist (E2.4, Spec 05 §3.3).
#[tauri::command(rename_all = "snake_case")]
pub async fn add_ignored_path(
    state: State<'_, Arc<DesktopState>>,
    path: String,
    note: Option<String>,
) -> Result<IgnoredPathEntry, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.add_ignored_path(&path, note.as_deref()))
        .await
        .map_err(|err| {
            CommandError::with_detail("internal_error", "add_ignored_path failed", err.to_string())
        })?
}

/// Removes a path from `<data_dir>/config.json`'s `ignored_paths` whitelist (E2.4, Spec 05 §3.3).
#[tauri::command(rename_all = "snake_case")]
pub async fn remove_ignored_path(
    state: State<'_, Arc<DesktopState>>,
    path: String,
) -> Result<bool, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.remove_ignored_path(&path))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "remove_ignored_path failed",
                err.to_string(),
            )
        })?
}

/// Lists all personal YAML rules under `<data_dir>/rules/` with non-fatal `parse_warnings`
/// (E2.4, Spec 05 §7.3).
#[tauri::command(rename_all = "snake_case")]
pub async fn list_user_rules(
    state: State<'_, Arc<DesktopState>>,
) -> Result<UserRuleListDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.list_user_rules())
        .await
        .map_err(|err| {
            CommandError::with_detail("internal_error", "list_user_rules failed", err.to_string())
        })?
}

/// Deletes a personal YAML rule strictly within `<data_dir>/rules/` and hot-reloads the rule
/// engine (E2.4, Spec 05 §7.3).
#[tauri::command(rename_all = "snake_case")]
pub async fn delete_user_rule(
    state: State<'_, Arc<DesktopState>>,
    rule_id: String,
) -> Result<UserRuleMutationResultDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.delete_user_rule(&rule_id))
        .await
        .map_err(|err| {
            CommandError::with_detail("internal_error", "delete_user_rule failed", err.to_string())
        })?
}

/// Opens `data/`, `<data_dir>/rules/`, or built-in `rules/` in Windows File Explorer under normal
/// user privilege (E2.4, Spec 05 §7.3).
#[tauri::command(rename_all = "snake_case")]
pub async fn open_data_dir(
    state: State<'_, Arc<DesktopState>>,
    target: DataDirOpenTarget,
) -> Result<(), CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.open_data_dir(target))
        .await
        .map_err(|err| {
            CommandError::with_detail("internal_error", "open_data_dir failed", err.to_string())
        })?
}

/// Sends a guarded normal-privilege `WM_CLOSE` to a non-system user-mode process locking
/// `target_path`, waits briefly, and re-runs Restart Manager lock detection (E2.5, Spec 05 §6.2).
#[tauri::command(rename_all = "snake_case")]
pub async fn graceful_close_locking_process(
    state: State<'_, Arc<DesktopState>>,
    pid: u32,
    process_start_time_100ns: String,
    target_path: String,
    wait_timeout_ms: Option<u64>,
) -> Result<GracefulCloseResultDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        state.graceful_close_locking_process(
            pid,
            &process_start_time_100ns,
            &target_path,
            wait_timeout_ms,
        )
    })
    .await
    .map_err(|err| {
        CommandError::with_detail(
            "internal_error",
            "graceful_close_locking_process failed",
            err.to_string(),
        )
    })?
}

/// Sends a guarded normal-privilege `WM_CLOSE` to multiple non-system user-mode processes locking
/// `target_path`, shares one timeout window, and performs a single Restart Manager re-check
/// (E3.1, Spec 06 §2.5).
#[tauri::command(rename_all = "snake_case")]
pub async fn graceful_close_locking_processes_batch(
    state: State<'_, Arc<DesktopState>>,
    targets: Vec<GracefulCloseTargetInput>,
    target_path: String,
    wait_timeout_ms: Option<u64>,
) -> Result<GracefulCloseBatchResultDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        state.graceful_close_locking_processes_batch(targets, &target_path, wait_timeout_ms)
    })
    .await
    .map_err(|err| {
        CommandError::with_detail(
            "internal_error",
            "graceful_close_locking_processes_batch failed",
            err.to_string(),
        )
    })?
}

/// Dispatches an optional native Windows desktop notification via `Shell_NotifyIconW` (zero
/// registry residue, respects user notification preferences & foreground focus suppression,
/// Spec 06 §6.5).
#[tauri::command(rename_all = "snake_case")]
pub async fn send_desktop_notification(
    window: tauri::WebviewWindow,
    state: State<'_, Arc<DesktopState>>,
    request: DesktopNotificationRequest,
) -> Result<bool, CommandError> {
    let is_focused = window.is_focused().unwrap_or(false);
    #[cfg(windows)]
    let hwnd = window.hwnd().ok().map(|h| h.0 as isize);
    #[cfg(not(windows))]
    let hwnd: Option<isize> = None;

    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        state.send_desktop_notification_with_context(hwnd, is_focused, &request)
    })
    .await
    .map_err(|err| {
        CommandError::with_detail(
            "internal_error",
            "send_desktop_notification failed",
            err.to_string(),
        )
    })?
}

/// Safely launches Windows Settings -> Installed Apps (`ms-settings:appsfeatures`) via a hardcoded
/// URI whitelist under normal user privilege (never executes registry `UninstallString`; E3.6,
/// Spec 06 §7.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn open_windows_apps_settings() -> Result<(), CommandError> {
    tauri::async_runtime::spawn_blocking(crate::software_icons::open_windows_apps_settings)
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "open_windows_apps_settings failed",
                err.to_string(),
            )
        })?
}

/// Lazily extracts `32×32` PNG Data URLs for up to 40 installed software IDs on the scanned
/// volume (strictly resolves paths from `software_index`, rejects UNC, bounded 256-item cache;
/// E3.6, Spec 06 §7.2).
#[tauri::command(rename_all = "snake_case")]
pub async fn get_software_icons(
    state: State<'_, Arc<DesktopState>>,
    volume: String,
    software_ids: Vec<String>,
) -> Result<HashMap<String, String>, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.get_software_icons(&volume, &software_ids))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "get_software_icons failed",
                err.to_string(),
            )
        })?
}

/// Exports Explorer Tree, Snapshot Diff, Large Files Top N, Software Usage, or Audit Logs as
/// CSV (UTF-8 BOM + Formula Guard), Markdown, or JSON via native Win32 `IFileSaveDialog`
/// (default `%USERPROFILE%` path redaction; E3.6, Spec 06 §7.3).
#[tauri::command(rename_all = "snake_case")]
pub async fn export_report(
    window: tauri::WebviewWindow,
    state: State<'_, Arc<DesktopState>>,
    request: ExportReportRequest,
) -> Result<Option<ExportReportResultDto>, CommandError> {
    #[cfg(windows)]
    let owner_hwnd = window.hwnd().ok().map(|h| h.0 as isize);
    #[cfg(not(windows))]
    let owner_hwnd: Option<isize> = {
        let _ = &window;
        None
    };

    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        crate::report_export::export_report_interactive(&state, owner_hwnd, &request)
    })
    .await
    .map_err(|err| {
        CommandError::with_detail("internal_error", "export_report failed", err.to_string())
    })?
}

/// Queries the V1.5 Windows Sentinel Service (`DiskPulseService`) status via SCM + Named Pipe
/// without ever triggering a UAC prompt (Spec 07 §6.2).
#[tauri::command(rename_all = "snake_case")]
pub async fn get_sentinel_status(
    app: tauri::AppHandle,
    state: State<'_, Arc<DesktopState>>,
) -> Result<SentinelServiceStatusDto, CommandError> {
    let state_arc = Arc::clone(state.inner());
    let status = tauri::async_runtime::spawn_blocking(move || state_arc.get_sentinel_status())
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "get_sentinel_status failed",
                err.to_string(),
            )
        })?;
    crate::sync_tray_icon_visibility(&app, state.inner());
    Ok(status)
}

/// Installs and starts `DiskPulseService` via a single UAC prompt (`DiskPulseSvc.exe install`),
/// authorizing the current user's SID and sibling `diskpulse.exe` binary (Spec 07 §6.2).
#[tauri::command(rename_all = "snake_case")]
pub async fn install_sentinel_service(
    app: tauri::AppHandle,
    state: State<'_, Arc<DesktopState>>,
    watched_volumes: Vec<String>,
) -> Result<SentinelServiceStatusDto, CommandError> {
    let state_arc = Arc::clone(state.inner());
    let status = tauri::async_runtime::spawn_blocking(move || {
        state_arc.install_sentinel_service(watched_volumes)
    })
    .await
    .map_err(|err| {
        CommandError::with_detail(
            "internal_error",
            "install_sentinel_service failed",
            err.to_string(),
        )
    })??;
    crate::sync_tray_icon_visibility(&app, state.inner());
    Ok(status)
}

/// Stops and removes `DiskPulseService` via a single UAC prompt (`DiskPulseSvc.exe uninstall`),
/// optionally purging `%ProgramData%\DiskPulse\` (Spec 07 §6.2).
#[tauri::command(rename_all = "snake_case")]
pub async fn uninstall_sentinel_service(
    app: tauri::AppHandle,
    state: State<'_, Arc<DesktopState>>,
    purge_config: bool,
) -> Result<SentinelServiceStatusDto, CommandError> {
    let state_arc = Arc::clone(state.inner());
    let status = tauri::async_runtime::spawn_blocking(move || {
        state_arc.uninstall_sentinel_service(purge_config)
    })
    .await
    .map_err(|err| {
        CommandError::with_detail(
            "internal_error",
            "uninstall_sentinel_service failed",
            err.to_string(),
        )
    })??;
    crate::sync_tray_icon_visibility(&app, state.inner());
    Ok(status)
}

/// Queries live USN Change Journal 10m/1h rolling telemetry and unacknowledged surge alerts
/// from the resident Windows Service without triggering UAC (Spec 07 §6.2).
#[tauri::command(rename_all = "snake_case")]
pub async fn get_usn_telemetry(
    state: State<'_, Arc<DesktopState>>,
    volume: Option<String>,
) -> Result<UsnTelemetrySnapshot, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.get_usn_telemetry(volume.as_deref()))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "get_usn_telemetry failed",
                err.to_string(),
            )
        })?
}

/// Marks one or more USN surge alerts as acknowledged inside the service ring buffer (Spec 07 §6.2).
#[tauri::command(rename_all = "snake_case")]
pub async fn acknowledge_usn_alerts(
    state: State<'_, Arc<DesktopState>>,
    alert_ids: Vec<String>,
) -> Result<(), CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.acknowledge_usn_alerts(&alert_ids))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "acknowledge_usn_alerts failed",
                err.to_string(),
            )
        })?
}

/// Updates monitored volumes and 10m/1h surge alert thresholds on the running Windows Service
/// and persists threshold settings in `<data_dir>/config.json` (Spec 07 §6.2).
#[tauri::command(rename_all = "snake_case")]
pub async fn update_sentinel_watch_config(
    state: State<'_, Arc<DesktopState>>,
    watched_volumes: Vec<String>,
    surge_10m_mb: u64,
    surge_1h_mb: u64,
) -> Result<(), CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        state.update_sentinel_watch_config(watched_volumes, surge_10m_mb, surge_1h_mb)
    })
    .await
    .map_err(|err| {
        CommandError::with_detail(
            "internal_error",
            "update_sentinel_watch_config failed",
            err.to_string(),
        )
    })?
}

/// Evaluates active USN surge alerts into strictly read-only governance advisories (with 24h
/// cooldown, permanent mute, escalation override, and 60s self-suppression) and returns persisted
/// muted/cooldown entries for HomePage and SettingsPage (`E6.4b`, Spec 10 §6 & §9.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn list_usn_governance_advisories(
    state: State<'_, Arc<DesktopState>>,
    request: Option<ListUsnGovernanceAdvisoriesRequest>,
) -> Result<UsnGovernanceAdvisoryListDto, CommandError> {
    let state = Arc::clone(state.inner());
    let req = request.unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || state.list_usn_governance_advisories(&req))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "list_usn_governance_advisories failed",
                err.to_string(),
            )
        })?
}

/// Persists a `6h` / `24h` / `7d` snooze cooldown (or `24h` `applied`/`dismissed` cooldown) for a
/// USN governance advisory (`E6.4b`, Spec 10 §6.2 & §9.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn snooze_usn_advisory(
    state: State<'_, Arc<DesktopState>>,
    request: SnoozeUsnAdvisoryRequest,
) -> Result<UsnAdvisoryCooldownItemDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.snooze_usn_advisory(&request))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "snooze_usn_advisory failed",
                err.to_string(),
            )
        })?
}

/// Permanently mutes USN governance advisories on a path (recipe-scoped or path-wide `"*"`),
/// never overridden by `+5 GiB` or `< 5 GiB` escalation (`E6.4b`, Spec 10 §6.2 & §9.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn mute_usn_advisory_path(
    state: State<'_, Arc<DesktopState>>,
    request: MuteUsnAdvisoryPathRequest,
) -> Result<UsnAdvisoryCooldownItemDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.mute_usn_advisory_path(&request))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "mute_usn_advisory_path failed",
                err.to_string(),
            )
        })?
}

/// Restores a previously muted or cooled-down USN governance advisory path (`E6.4b`, Spec 10 §6.2 & §9.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn unmute_usn_advisory_path(
    state: State<'_, Arc<DesktopState>>,
    request: UnmuteUsnAdvisoryPathRequest,
) -> Result<UnmuteUsnAdvisoryPathResponseDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.unmute_usn_advisory_path(&request))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "unmute_usn_advisory_path failed",
                err.to_string(),
            )
        })?
}

/// Lists all controlled autopilot schedules along with summary counts and CLI availability
/// (`E6.5b`, Spec 10 §7.2 & §9.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn list_autopilot_schedules(
    state: State<'_, Arc<DesktopState>>,
    request: Option<ListAutopilotSchedulesRequest>,
) -> Result<AutopilotScheduleListDto, CommandError> {
    let state = Arc::clone(state.inner());
    let req = request.unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || state.list_autopilot_schedules(&req))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "list_autopilot_schedules failed",
                err.to_string(),
            )
        })?
}

/// Creates or updates a controlled autopilot schedule with SHA-256 `policy_fingerprint`
/// protection (`E6.5b`, Spec 10 §7.2 & §9.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn save_autopilot_schedule(
    state: State<'_, Arc<DesktopState>>,
    request: SaveAutopilotScheduleRequest,
) -> Result<AutopilotScheduleItemDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.save_autopilot_schedule(&request))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "save_autopilot_schedule failed",
                err.to_string(),
            )
        })?
}

/// Deletes an autopilot schedule and removes any registered `\DiskPulse\Schedule-<id>` OS task
/// for zero system residue (`E6.5b`, Spec 10 §7.2 & §9.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn delete_autopilot_schedule(
    state: State<'_, Arc<DesktopState>>,
    schedule_id: String,
) -> Result<DeleteAutopilotScheduleResponseDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.delete_autopilot_schedule(&schedule_id))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "delete_autopilot_schedule failed",
                err.to_string(),
            )
        })?
}

/// Executes a single autopilot schedule immediately (default `dry_run`; `auto_execute` requires
/// matching `confirm_policy_hash` and acquires `<data_dir>/autopilot.lock`, `E6.5b`).
#[tauri::command(rename_all = "snake_case")]
pub async fn run_autopilot_schedule_now(
    state: State<'_, Arc<DesktopState>>,
    request: RunAutopilotScheduleNowRequest,
) -> Result<AutopilotRunExecutionDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.run_autopilot_schedule_now(&request))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "run_autopilot_schedule_now failed",
                err.to_string(),
            )
        })?
}

/// Lists paginated historical autopilot execution runs from `autopilot_runs` (`E6.5b`, Spec 10 §9.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn list_autopilot_runs(
    state: State<'_, Arc<DesktopState>>,
    request: Option<ListAutopilotRunsRequest>,
) -> Result<AutopilotRunListDto, CommandError> {
    let state = Arc::clone(state.inner());
    let req = request.unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || state.list_autopilot_runs(&req))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "list_autopilot_runs failed",
                err.to_string(),
            )
        })?
}

/// Opt-in registers or unregisters the current-user Windows Task Scheduler task
/// `\DiskPulse\Schedule-<id>` (`TASK_RUNLEVEL_LUA`, NEVER highest/SYSTEM, `E6.5b`, Spec 10 §7.2).
#[tauri::command(rename_all = "snake_case")]
pub async fn sync_autopilot_os_task(
    state: State<'_, Arc<DesktopState>>,
    request: SyncAutopilotOsTaskRequest,
) -> Result<SyncAutopilotOsTaskResponseDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.sync_autopilot_os_task(&request))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "sync_autopilot_os_task failed",
                err.to_string(),
            )
        })?
}

/// Lists all valid user custom YAML playbooks in `<data_dir>/playbooks/*.yaml` with redacted
/// portable export YAML and isolated `parse_warnings` (`E6.6b`, Spec 10 §8.2 & §9.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn list_user_playbooks(
    state: State<'_, Arc<DesktopState>>,
) -> Result<UserPlaybookListDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.list_user_playbooks())
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "list_user_playbooks failed",
                err.to_string(),
            )
        })?
}

/// Validates, round-trip checks, and atomically saves a user custom YAML playbook inside
/// canonical `<data_dir>/playbooks/` (zero shell, 8-recipe closed whitelist, `E6.6b`).
#[tauri::command(rename_all = "snake_case")]
pub async fn save_user_playbook(
    state: State<'_, Arc<DesktopState>>,
    request: SaveUserPlaybookRequest,
) -> Result<UserPlaybookEntryDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.save_user_playbook(&request))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "save_user_playbook failed",
                err.to_string(),
            )
        })?
}

/// Safely deletes a user custom YAML playbook strictly inside canonical `<data_dir>/playbooks/`
/// (`E6.6b`, Spec 10 §8.2 & §9.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn delete_user_playbook(
    state: State<'_, Arc<DesktopState>>,
    playbook_id: String,
) -> Result<DeleteUserPlaybookResultDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.delete_user_playbook(&playbook_id))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "delete_user_playbook failed",
                err.to_string(),
            )
        })?
}

/// Compiles a saved user custom YAML playbook into a standard immutable [`ActionPlan`]
/// (`RecipeKind::CustomPlaybook`) with SHA-256 fingerprint, 15-minute TTL, unified confirmation
/// closure, and `AuditActionType::PlaybookExecute` settlement (`E6.6b`, Spec 10 §8.2 & §9.1).
#[tauri::command(rename_all = "snake_case")]
pub async fn preview_user_playbook(
    state: State<'_, Arc<DesktopState>>,
    request: PreviewUserPlaybookRequest,
) -> Result<ActionPlan, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.preview_user_playbook(&request))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "preview_user_playbook failed",
                err.to_string(),
            )
        })?
}

/// Checks GitHub Releases for a newer DiskPulse version (respects 2h cooldown and ETag cache).
#[tauri::command(rename_all = "snake_case")]
pub async fn check_app_updates(
    state: State<'_, Arc<DesktopState>>,
    request: Option<crate::updater::AppUpdateCheckRequest>,
) -> Result<crate::updater::AppUpdateCheckResultDto, CommandError> {
    let state = Arc::clone(state.inner());
    let req = request.unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || state.check_app_updates(&req))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "check_app_updates failed",
                err.to_string(),
            )
        })
}

/// Returns the cached update check status without triggering a network request.
#[tauri::command(rename_all = "snake_case")]
pub async fn get_app_update_status(
    state: State<'_, Arc<DesktopState>>,
) -> Result<Option<crate::updater::AppUpdateCheckResultDto>, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.get_app_update_status())
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "get_app_update_status failed",
                err.to_string(),
            )
        })
}

/// Returns the current update download / SHA-256 verification / install state snapshot.
#[tauri::command(rename_all = "snake_case")]
pub async fn get_app_update_download_state(
    state: State<'_, Arc<DesktopState>>,
) -> Result<crate::updater::AppUpdateDownloadStateDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.get_app_update_download_state())
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "get_app_update_download_state failed",
                err.to_string(),
            )
        })
}

/// Downloads and SHA-256 verifies the latest portable release package while emitting
/// `diskpulse://update-download-progress` events.
#[tauri::command(rename_all = "snake_case")]
pub async fn download_app_update(
    app: tauri::AppHandle,
    state: State<'_, Arc<DesktopState>>,
) -> Result<crate::updater::AppUpdateDownloadStateDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        state.download_app_update(|snapshot| {
            let _ = app.emit(crate::updater::EVENT_UPDATE_DOWNLOAD_PROGRESS, snapshot);
        })
    })
    .await
    .map_err(|err| {
        CommandError::with_detail(
            "internal_error",
            "download_app_update failed",
            err.to_string(),
        )
    })
}

/// Cancels an active update package download and removes partial temporary files.
#[tauri::command(rename_all = "snake_case")]
pub async fn cancel_app_update_download(
    state: State<'_, Arc<DesktopState>>,
) -> Result<crate::updater::AppUpdateDownloadStateDto, CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.cancel_app_update_download())
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "cancel_app_update_download failed",
                err.to_string(),
            )
        })
}

/// Launches the detached portable self-update helper after shutting down any active helper
/// backend, then gracefully exits the current process so binaries can be swapped cleanly.
#[tauri::command(rename_all = "snake_case")]
pub async fn install_app_update(
    app: tauri::AppHandle,
    state: State<'_, Arc<DesktopState>>,
    request: Option<crate::updater::AppUpdateInstallRequest>,
) -> Result<crate::updater::AppUpdateInstallResultDto, CommandError> {
    let state = Arc::clone(state.inner());
    let req = request.unwrap_or_default();
    let result = tauri::async_runtime::spawn_blocking(move || {
        let res = state.prepare_and_launch_app_update(&req);
        if res.started {
            state.shutdown_backend();
        }
        res
    })
    .await
    .map_err(|err| {
        CommandError::with_detail(
            "internal_error",
            "install_app_update failed",
            err.to_string(),
        )
    })?;

    if result.started && result.should_exit {
        let app_for_exit = app.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(180));
            app_for_exit.exit(0);
        });
    }

    Ok(result)
}

/// Opens an allowlisted DiskPulse GitHub URL in the user's default web browser.
#[tauri::command(rename_all = "snake_case")]
pub async fn open_external_url(
    state: State<'_, Arc<DesktopState>>,
    url: String,
) -> Result<(), CommandError> {
    let state = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || state.open_external_url(&url))
        .await
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "open_external_url failed",
                err.to_string(),
            )
        })?
}
