//! Normal-privilege desktop bridge for Windows Known Folder native redirection
//! (`probe_known_folders`, `RecipeKind::KnownFolderRedirect`, `list_relocation_records`,
//! and `rollback_relocation`, `E5.2b`, Spec 09 §5 & §10.1).
//!
//! **Execution context invariant**: Runs strictly inside the normal-privilege interactive user
//! process (`diskpulse.exe`) using dedicated COM STA threads (`COINIT_APARTMENTTHREADED`), with
//! ZERO `PrivilegedBackend` / Helper / Service calls.

use std::collections::BTreeMap;

use core_actions::{
    abort_staged_known_folder_copy_with, commit_known_folder_redirect_with,
    execute_known_folder_redirect_only_with, preflight_known_folder_redirect_with,
    probe_known_folders_with, rollback_config_relocation_with,
    rollback_known_folder_relocation_with, stage_known_folder_copy_with, ConfigRelocateDeps,
    ConfigRelocateEnv, ConfigRollbackOptions, EnvChangeBroadcaster, EnvRegistryStore,
    KnownFolderDeps, KnownFolderId, KnownFolderProbeItem, KnownFolderRedirectMode,
    KnownFolderRedirectRequest, KnownFolderRedirectionCaps, KnownFolderRollbackOptions,
    KnownFolderRuntime, KnownFolderStagedCopy, KnownFolderTargetPolicy, LockInspector, PathGuard,
    ProcessNameProbe, RelocationFilter, RelocationKind, RelocationLedgerStore,
    RelocationLedgerSummary, RelocationRecord, RelocationStatus, VolumeProbe,
    WindowsEnvBroadcaster, WindowsEnvRegistryStore, WindowsKnownFolderRuntime,
    WindowsProcessNameProbe, WindowsRestartManager, WindowsVolumeProbe,
    CONFIRM_KNOWN_FOLDER_APP_COMPAT,
};
use core_protocol::{normalize_volume, CancelToken};
use serde::{Deserialize, Serialize};

use crate::actions::{
    compute_action_plan_fingerprint, current_epoch_ms_desktop, generate_plan_uuid_v4,
    map_action_err, ActionPlan, CachedActionPlan, PlanConfirmation, PlanLifecycleState,
    PlanReversibility, PlanStep, PlanStepKind, PlannedStepPayload, PreviewSoftwarePlanRequest,
    StepReceipt, StepStatus, DEFAULT_ACTION_PLAN_TTL_MS, PLAN_SETTLE_STEP_ID,
};
use crate::dto::{
    CommandError, EstimateConfidence, EstimatedReclaimRange, OperationProgressEventDto, RecipeKind,
};
use crate::state::DesktopState;

pub const STEP_KF_STAGE_COPY: &str = "kf-migrate-data";
pub const STEP_KF_COMMIT_REDIRECT: &str = "kf-redirect-shell";

/// Request payload for `probe_known_folders` (Spec 09 §10.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeKnownFoldersRequest {
    /// Optional scanned volume filter/hint (used to enrich folders with zero-IO in-memory tree sizes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
}

/// Enriched Known Folder probe entry returned by `probe_known_folders`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownFolderProbeItemDto {
    pub folder_id: KnownFolderId,
    pub adapter_id: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_volume: Option<String>,
    pub is_on_system_drive: bool,
    pub exists_on_disk: bool,
    pub capabilities: KnownFolderRedirectionCaps,
    pub managed_by_onedrive: bool,
    pub can_redirect: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_reason: Option<String>,
    pub requires_app_compat_confirmation: bool,
    pub is_top_recommended: bool,
    #[serde(default)]
    pub nested_known_subfolders: Vec<KnownFolderId>,
    /// Physical bytes observed in the already-scanned in-memory `DirectoryTree` (`None` if volume not scanned).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanned_allocated_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanned_file_count: Option<u64>,
}

/// Aggregated response returned by `probe_known_folders`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownFoldersProbeReportDto {
    pub system_drive: String,
    pub folders: Vec<KnownFolderProbeItemDto>,
    pub onedrive_kfm_blocked_count: usize,
    pub policy_denied_count: usize,
    pub redirectable_count: usize,
}

/// Request payload for `list_relocation_records` (Spec 09 §10.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListRelocationRecordsRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relocation_kind: Option<RelocationKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<RelocationStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<usize>,
}

/// Paginated response returned by `list_relocation_records`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelocationRecordsPageDto {
    pub items: Vec<RelocationRecord>,
    pub summary: RelocationLedgerSummary,
    pub has_more: bool,
    pub recovered_interrupted_count: usize,
}

/// Request payload for `rollback_relocation` (Spec 09 §10.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackRelocationRequest {
    pub record_id: String,
    /// For Known Folders: whether to copy files back to `previous_path` (`default: true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub move_data_back: Option<bool>,
    /// For `ConfigRelocate`: when `true`, allows overwriting config files or env vars that were
    /// manually modified after apply (after explicit user confirmation; default `false`).
    #[serde(default)]
    pub force_overwrite_modified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
}

/// Unified response returned by `rollback_relocation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackRelocationReportDto {
    pub record_id: String,
    pub relocation_kind: RelocationKind,
    pub previous_path: String,
    pub restored_from_path: String,
    pub moved_data_back: bool,
    pub restored_files: u64,
    pub restored_bytes: u64,
    pub skipped_conflict_files: Vec<String>,
    pub remaining_at_redirected_files: Vec<String>,
    pub shell_notified: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restored_config_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_created_config_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restored_env_vars: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deleted_env_vars: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broadcast_delivered: Option<bool>,
    pub warnings: Vec<String>,
    pub record: RelocationRecord,
}

/// Backend-authoritative payload for Phase 1 (`PlanStepKind::MigrateDataVerified`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct KnownFolderStageCopyStepPayload {
    pub folder_id: KnownFolderId,
    pub source_path: String,
    pub target_path: String,
    pub source_volume: String,
    pub target_volume: String,
    pub is_cross_volume: bool,
    pub expected_logical_bytes: u64,
    pub expected_physical_bytes: u64,
    pub expected_files: u64,
}

/// Backend-authoritative payload for Phase 2 (`PlanStepKind::RedirectKnownFolder`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct KnownFolderCommitRedirectStepPayload {
    pub folder_id: KnownFolderId,
    pub mode: KnownFolderRedirectMode,
    pub source_path: String,
    pub target_path: String,
    pub source_volume: String,
    pub target_volume: String,
    pub is_cross_volume: bool,
    pub requires_app_compat_confirmation: bool,
}

/// Result of executing either Phase 1 or Phase 2 of a Known Folder `ActionPlan`.
pub(crate) struct KnownFolderStepExecutionOutcome {
    pub receipt: StepReceipt,
    pub staged_copy: Option<KnownFolderStagedCopy>,
    pub mutated_path: Option<String>,
    pub dest_volume: Option<String>,
    pub immediate_reclaim_bytes: u64,
    pub cross_volume_moved_bytes: u64,
    pub delta_unmeasured: bool,
    pub was_cancelled: bool,
}

impl DesktopState {
    /// Probes all 6 standard user content Known Folders strictly in the normal-privilege UI
    /// process on dedicated COM STA threads (zero `PrivilegedBackend` calls).
    pub fn probe_known_folders(
        &self,
        req: &ProbeKnownFoldersRequest,
    ) -> Result<KnownFoldersProbeReportDto, CommandError> {
        let guard = PathGuard::from_user_context(self.user_context());
        let runtime = WindowsKnownFolderRuntime;
        self.probe_known_folders_with(req, &guard, &runtime, &KnownFolderTargetPolicy::default())
    }

    pub(crate) fn probe_known_folders_with<R: KnownFolderRuntime>(
        &self,
        req: &ProbeKnownFoldersRequest,
        guard: &PathGuard,
        runtime: &R,
        policy: &KnownFolderTargetPolicy,
    ) -> Result<KnownFoldersProbeReportDto, CommandError> {
        let volume_filter = req
            .volume
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|v| {
                normalize_volume(v)
                    .map_err(|err| CommandError::new("invalid_request", err.to_string()))
            })
            .transpose()?;

        let raw = probe_known_folders_with(guard, runtime, policy);
        let cache = self
            .cached_scans()
            .read()
            .map_err(|_| CommandError::new("internal_error", "cached_scans lock poisoned"))?;

        let folders = raw
            .folders
            .into_iter()
            .map(|item: KnownFolderProbeItem| {
                let (scanned_allocated_bytes, scanned_file_count) = item
                    .current_path
                    .as_deref()
                    .and_then(|path| {
                        let vol = item.current_volume.as_deref()?;
                        if let Some(ref filter) = volume_filter {
                            if !vol.eq_ignore_ascii_case(filter) {
                                return None;
                            }
                        }
                        let cached = cache.get(vol)?;
                        let node_id = cached.tree.find_by_path(path)?;
                        let node = cached.tree.get(node_id)?;
                        Some((node.allocated_bytes, node.file_count))
                    })
                    .map(|(b, c)| (Some(b), Some(c)))
                    .unwrap_or((None, None));

                KnownFolderProbeItemDto {
                    folder_id: item.folder_id,
                    adapter_id: item.adapter_id,
                    display_name: item.display_name,
                    current_path: item.current_path,
                    current_volume: item.current_volume,
                    is_on_system_drive: item.is_on_system_drive,
                    exists_on_disk: item.exists_on_disk,
                    capabilities: item.capabilities,
                    managed_by_onedrive: item.managed_by_onedrive,
                    can_redirect: item.can_redirect,
                    block_code: item.block_code,
                    block_reason: item.block_reason,
                    requires_app_compat_confirmation: item.requires_app_compat_confirmation,
                    is_top_recommended: item.is_top_recommended,
                    nested_known_subfolders: item.nested_known_subfolders,
                    scanned_allocated_bytes,
                    scanned_file_count,
                }
            })
            .collect();

        Ok(KnownFoldersProbeReportDto {
            system_drive: raw.system_drive,
            folders,
            onedrive_kfm_blocked_count: raw.onedrive_kfm_blocked_count,
            policy_denied_count: raw.policy_denied_count,
            redirectable_count: raw.redirectable_count,
        })
    }

    /// Queries `relocation_records` with automatic crash recovery (`running -> interrupted` for
    /// non-live records, Spec 09 §3.2 & §10.1).
    pub fn list_relocation_records(
        &self,
        req: &ListRelocationRecordsRequest,
    ) -> Result<RelocationRecordsPageDto, CommandError> {
        let mut store =
            RelocationLedgerStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
        // Only sweep stale `running` records when no mutating action currently holds
        // `action_write_lock`, preventing an in-flight relocation from being misclassified.
        let recovered = if let Ok(_no_mutation_guard) = self.action_write_lock().try_lock() {
            let active_ids = self.active_relocation_record_ids_snapshot();
            store
                .mark_stale_running_as_interrupted(&active_ids, None)
                .map_err(map_action_err)?
        } else {
            Vec::new()
        };

        let requested_limit = req.limit.unwrap_or(50).clamp(1, 500);
        let filter = RelocationFilter {
            relocation_kind: req.relocation_kind,
            adapter_id: req.adapter_id.clone(),
            status: req.status,
            limit: Some(requested_limit.saturating_add(1)),
            offset: req.offset,
        };
        let mut items = store.list_records(&filter).map_err(map_action_err)?;
        let has_more = items.len() > requested_limit;
        if has_more {
            items.truncate(requested_limit);
        }
        let summary = store.summary().map_err(map_action_err)?;

        Ok(RelocationRecordsPageDto {
            items,
            summary,
            has_more,
            recovered_interrupted_count: recovered.len(),
        })
    }

    /// One-click rollback for a persisted `relocation_records` row (supporting
    /// `RelocationKind::KnownFolder` and `RelocationKind::ConfigRelocate`; `MsixMove` attaches in E5.5b).
    pub fn rollback_relocation(
        &self,
        req: &RollbackRelocationRequest,
    ) -> Result<RollbackRelocationReportDto, CommandError> {
        self.rollback_relocation_with_progress(req, |_| {})
    }

    pub fn rollback_relocation_with_progress<F>(
        &self,
        req: &RollbackRelocationRequest,
        on_progress: F,
    ) -> Result<RollbackRelocationReportDto, CommandError>
    where
        F: FnMut(OperationProgressEventDto),
    {
        let guard = PathGuard::from_user_context(self.user_context());
        let runtime = WindowsKnownFolderRuntime;
        let rm = WindowsRestartManager;
        let vol_probe = WindowsVolumeProbe;
        let policy = KnownFolderTargetPolicy::default();
        let kf_deps = KnownFolderDeps {
            guard: &guard,
            runtime: &runtime,
            lock_inspector: &rm,
            vol_probe: &vol_probe,
            policy: &policy,
        };
        let cfg_env = ConfigRelocateEnv::from_user_context(self.user_context());
        let reg = WindowsEnvRegistryStore::current_user();
        let broadcaster = WindowsEnvBroadcaster::default();
        let procs = WindowsProcessNameProbe;
        let cfg_deps = ConfigRelocateDeps::new(
            &guard,
            &cfg_env,
            self.data_dir().root.as_path(),
            &reg,
            &broadcaster,
            &rm,
            &vol_probe,
            &procs,
        );
        self.rollback_relocation_with_all_deps(req, &kf_deps, &cfg_deps, on_progress)
    }

    #[cfg(test)]
    pub(crate) fn rollback_relocation_with<R, L, V, F>(
        &self,
        req: &RollbackRelocationRequest,
        deps: &KnownFolderDeps<'_, R, L, V>,
        on_progress: F,
    ) -> Result<RollbackRelocationReportDto, CommandError>
    where
        R: KnownFolderRuntime,
        L: LockInspector,
        V: VolumeProbe,
        F: FnMut(OperationProgressEventDto),
    {
        let cfg_env = ConfigRelocateEnv::from_user_context(self.user_context());
        let reg = WindowsEnvRegistryStore::current_user();
        let broadcaster = WindowsEnvBroadcaster::default();
        let procs = WindowsProcessNameProbe;
        let cfg_deps = ConfigRelocateDeps::new(
            deps.guard,
            &cfg_env,
            self.data_dir().root.as_path(),
            &reg,
            &broadcaster,
            deps.lock_inspector,
            deps.vol_probe,
            &procs,
        );
        self.rollback_relocation_with_all_deps(req, deps, &cfg_deps, on_progress)
    }

    pub(crate) fn rollback_relocation_with_all_deps<R, L, V, CS, CB, CL, CV, CP, F>(
        &self,
        req: &RollbackRelocationRequest,
        kf_deps: &KnownFolderDeps<'_, R, L, V>,
        cfg_deps: &ConfigRelocateDeps<'_, CS, CB, CL, CV, CP>,
        mut on_progress: F,
    ) -> Result<RollbackRelocationReportDto, CommandError>
    where
        R: KnownFolderRuntime,
        L: LockInspector,
        V: VolumeProbe,
        CS: EnvRegistryStore,
        CB: EnvChangeBroadcaster,
        CL: LockInspector,
        CV: VolumeProbe,
        CP: ProcessNameProbe,
        F: FnMut(OperationProgressEventDto),
    {
        let record_id = req.record_id.trim();
        if record_id.is_empty() {
            return Err(CommandError::new(
                "invalid_request",
                "缺少迁移记录标识 record_id",
            ));
        }

        let _write_guard = self
            .action_write_lock()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "action_write_lock poisoned"))?;

        let (resolved_task_id, cancel, _task_guard) =
            self.register_active_task(req.task_id.as_deref(), "reloc-rollback")?;

        let mut store =
            RelocationLedgerStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
        let active_ids = self.active_relocation_record_ids_snapshot();
        let _ = store.mark_stale_running_as_interrupted(&active_ids, None);

        let existing = store
            .get_record(record_id)
            .map_err(map_action_err)?
            .ok_or_else(|| {
                CommandError::new(
                    "relocation_record_not_found",
                    format!("未找到迁移记录 '{record_id}'"),
                )
            })?;

        let _self_suppress = self.begin_self_mutation_suppression(
            crate::usn_advisor::SelfMutationKind::RelocationRollback,
            &[existing.source_path.as_str()],
        );

        match existing.relocation_kind {
            RelocationKind::KnownFolder => {
                let _active_guard = self.register_active_relocation_record(record_id.to_string());
                let move_data_back = req.move_data_back.unwrap_or(existing.moved_bytes > 0);
                let started = std::time::Instant::now();
                let report = rollback_known_folder_relocation_with(
                    kf_deps,
                    &mut store,
                    record_id,
                    &KnownFolderRollbackOptions { move_data_back },
                    &cancel,
                    &mut |p| {
                        on_progress(OperationProgressEventDto {
                            task_id: resolved_task_id.clone(),
                            operation_kind: "relocation_rollback".to_string(),
                            target_label: existing.display_name.clone(),
                            phase: p.phase,
                            phase_label: p.phase_label,
                            files_done: p.files_done,
                            files_total: p.files_total,
                            bytes_done: p.bytes_done,
                            bytes_total: p.bytes_total,
                            percent: p.percent,
                            cancellable: p.cancellable,
                            current_item: p.current_item,
                            elapsed_ms: started.elapsed().as_millis() as u64,
                        });
                    },
                )
                .map_err(map_action_err)?;

                Ok(RollbackRelocationReportDto {
                    record_id: report.record_id,
                    relocation_kind: RelocationKind::KnownFolder,
                    previous_path: report.previous_path,
                    restored_from_path: report.restored_from_path,
                    moved_data_back: report.moved_data_back,
                    restored_files: report.restored_files,
                    restored_bytes: report.restored_bytes,
                    skipped_conflict_files: report.skipped_conflict_files,
                    remaining_at_redirected_files: report.remaining_at_redirected_files,
                    shell_notified: report.shell_notified,
                    restored_config_files: Vec::new(),
                    removed_created_config_files: Vec::new(),
                    restored_env_vars: Vec::new(),
                    deleted_env_vars: Vec::new(),
                    broadcast_delivered: None,
                    warnings: report.warnings,
                    record: report.record,
                })
            }
            RelocationKind::ConfigRelocate => {
                let _active_guard = self.register_active_relocation_record(record_id.to_string());
                let report = rollback_config_relocation_with(
                    record_id,
                    &ConfigRollbackOptions {
                        force_overwrite_modified: req.force_overwrite_modified,
                    },
                    cfg_deps,
                    &mut store,
                )
                .map_err(map_action_err)?;

                let restored_config_files: Vec<String> = report
                    .restored_config_files
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect();
                let removed_created_config_files: Vec<String> = report
                    .removed_created_config_files
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect();
                let broadcast_delivered = report.broadcast.as_ref().map(|b| b.delivered);

                Ok(RollbackRelocationReportDto {
                    record_id: report.record_id,
                    relocation_kind: RelocationKind::ConfigRelocate,
                    previous_path: existing.source_path,
                    restored_from_path: existing.target_path,
                    moved_data_back: false,
                    restored_files: restored_config_files.len() as u64,
                    restored_bytes: 0,
                    skipped_conflict_files: Vec::new(),
                    remaining_at_redirected_files: Vec::new(),
                    shell_notified: broadcast_delivered.unwrap_or(false),
                    restored_config_files,
                    removed_created_config_files,
                    restored_env_vars: report.restored_env_vars,
                    deleted_env_vars: report.deleted_env_vars,
                    broadcast_delivered,
                    warnings: report.warnings,
                    record: report.record,
                })
            }
            RelocationKind::MsixMove => self.rollback_msix_relocation_record(
                &mut store,
                &existing,
                &resolved_task_id,
                &cancel,
                &mut on_progress,
            ),
        }
    }

    /// Generates an immutable, backend-cached `RecipeKind::KnownFolderRedirect` [`ActionPlan`]
    /// strictly in the normal-privilege interactive user process (Spec 09 §5 & §10.1).
    pub fn preview_known_folder_redirect_plan(
        &self,
        req: &PreviewSoftwarePlanRequest,
    ) -> Result<ActionPlan, CommandError> {
        let guard = PathGuard::from_user_context(self.user_context());
        let runtime = WindowsKnownFolderRuntime;
        let rm = WindowsRestartManager;
        let vol_probe = WindowsVolumeProbe;
        let policy = KnownFolderTargetPolicy::default();
        let deps = KnownFolderDeps {
            guard: &guard,
            runtime: &runtime,
            lock_inspector: &rm,
            vol_probe: &vol_probe,
            policy: &policy,
        };
        self.preview_known_folder_redirect_plan_with(req, &deps)
    }

    pub(crate) fn preview_known_folder_redirect_plan_with<R, L, V>(
        &self,
        req: &PreviewSoftwarePlanRequest,
        deps: &KnownFolderDeps<'_, R, L, V>,
    ) -> Result<ActionPlan, CommandError>
    where
        R: KnownFolderRuntime,
        L: LockInspector,
        V: VolumeProbe,
    {
        let folder_id_raw = req
            .options
            .get("folder_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CommandError::new(
                    "invalid_request",
                    "缺少 Known Folder 标识 options.folder_id（支持 downloads/documents/desktop/pictures/videos/music）",
                )
            })?;
        let folder_id: KnownFolderId = folder_id_raw.parse().map_err(map_action_err)?;

        let target_path = req
            .target_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CommandError::new("invalid_request", "缺少目标迁移路径 target_path"))?
            .to_string();

        let mode = match req
            .options
            .get("mode")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => raw
                .parse::<KnownFolderRedirectMode>()
                .map_err(map_action_err)?,
            None => KnownFolderRedirectMode::MoveExistingData,
        };

        // Preflight validates all 4 gates (OneDrive KFM, policy caps, target safety, CHECK_ONLY,
        // Restart Manager locks, >1.1x space). We pass `confirm_app_compat: true` during preview
        // so Documents/Desktop can generate a plan whose `RedirectKnownFolder` step mandates
        // `CONFIRM_KNOWN_FOLDER_APP_COMPAT` before `execute_software_plan` will run.
        let preflight = preflight_known_folder_redirect_with(
            deps.guard,
            deps.runtime,
            deps.lock_inspector,
            deps.vol_probe,
            &KnownFolderRedirectRequest {
                folder_id,
                target_path: target_path.clone(),
                mode,
                confirm_app_compat: true,
            },
            deps.policy,
        )
        .map_err(map_action_err)?;

        let canonical_vol = if req.volume.trim().is_empty() {
            preflight.source_volume.clone()
        } else {
            normalize_volume(&req.volume)
                .map_err(|err| CommandError::new("invalid_request", err.to_string()))?
        };
        let scan_generation = self.current_scan_generation(&canonical_vol).unwrap_or(0);

        let mut steps = Vec::new();
        let mut payloads: BTreeMap<String, PlannedStepPayload> = BTreeMap::new();
        let mut confirmations = Vec::new();

        let confirmation_key = if preflight.requires_app_compat_confirmation {
            confirmations.push(PlanConfirmation {
                key: CONFIRM_KNOWN_FOLDER_APP_COMPAT.to_string(),
                label: format!(
                    "确认迁移 {}：了解部分第三方软件可能硬编码旧路径或存放配置，需要时可一键回滚",
                    folder_id.display_name()
                ),
                required_by_step_ids: vec![STEP_KF_COMMIT_REDIRECT.to_string()],
            });
            Some(CONFIRM_KNOWN_FOLDER_APP_COMPAT.to_string())
        } else {
            None
        };

        if mode == KnownFolderRedirectMode::MoveExistingData {
            let mut copy_params = BTreeMap::new();
            copy_params.insert("folder_id".to_string(), folder_id.as_str().to_string());
            copy_params.insert("source_path".to_string(), preflight.source_path.clone());
            copy_params.insert("target_path".to_string(), preflight.target_path.clone());
            copy_params.insert("file_count".to_string(), preflight.file_count.to_string());
            copy_params.insert(
                "logical_bytes".to_string(),
                preflight.logical_bytes.to_string(),
            );
            copy_params.insert(
                "physical_bytes".to_string(),
                preflight.physical_bytes.to_string(),
            );

            steps.push(PlanStep {
                step_id: STEP_KF_STAGE_COPY.to_string(),
                label: format!(
                    "流式复制 {} 至 {} 并校验 SHA-256（{} 个文件）",
                    folder_id.display_name(),
                    preflight.target_path,
                    preflight.file_count
                ),
                kind: PlanStepKind::MigrateDataVerified,
                required: true,
                default_enabled: true,
                critical: true,
                depends_on: Vec::new(),
                reversible: true,
                requires_elevation: false,
                confirmation_key: None,
                params_preview: copy_params,
            });
            payloads.insert(
                STEP_KF_STAGE_COPY.to_string(),
                PlannedStepPayload::KnownFolderStageCopy(KnownFolderStageCopyStepPayload {
                    folder_id,
                    source_path: preflight.source_path.clone(),
                    target_path: preflight.target_path.clone(),
                    source_volume: preflight.source_volume.clone(),
                    target_volume: preflight.target_volume.clone(),
                    is_cross_volume: preflight.is_cross_volume,
                    expected_logical_bytes: preflight.logical_bytes,
                    expected_physical_bytes: preflight.physical_bytes,
                    expected_files: preflight.file_count,
                }),
            );
        }

        let mut redirect_params = BTreeMap::new();
        redirect_params.insert("folder_id".to_string(), folder_id.as_str().to_string());
        redirect_params.insert("mode".to_string(), mode.as_str().to_string());
        redirect_params.insert("source_path".to_string(), preflight.source_path.clone());
        redirect_params.insert("target_path".to_string(), preflight.target_path.clone());
        redirect_params.insert("source_volume".to_string(), preflight.source_volume.clone());
        redirect_params.insert("target_volume".to_string(), preflight.target_volume.clone());

        let depends_on = if mode == KnownFolderRedirectMode::MoveExistingData {
            vec![STEP_KF_STAGE_COPY.to_string()]
        } else {
            Vec::new()
        };

        steps.push(PlanStep {
            step_id: STEP_KF_COMMIT_REDIRECT.to_string(),
            label: if mode == KnownFolderRedirectMode::MoveExistingData {
                format!(
                    "原子切换 Windows {} 路径、安全清理已校验旧文件并通知资源管理器",
                    folder_id.display_name()
                )
            } else {
                format!(
                    "仅改道：原子切换 Windows {} 路径至 {}（保留旧文件不动）",
                    folder_id.display_name(),
                    preflight.target_path
                )
            },
            kind: PlanStepKind::RedirectKnownFolder,
            required: true,
            default_enabled: true,
            critical: true,
            depends_on,
            reversible: true,
            requires_elevation: false,
            confirmation_key,
            params_preview: redirect_params,
        });
        payloads.insert(
            STEP_KF_COMMIT_REDIRECT.to_string(),
            PlannedStepPayload::KnownFolderCommitRedirect(KnownFolderCommitRedirectStepPayload {
                folder_id,
                mode,
                source_path: preflight.source_path.clone(),
                target_path: preflight.target_path.clone(),
                source_volume: preflight.source_volume.clone(),
                target_volume: preflight.target_volume.clone(),
                is_cross_volume: preflight.is_cross_volume,
                requires_app_compat_confirmation: preflight.requires_app_compat_confirmation,
            }),
        );

        steps.push(PlanStep {
            step_id: PLAN_SETTLE_STEP_ID.to_string(),
            label: "刷新本地空间口径并写入迁移台账与审计日志".to_string(),
            kind: PlanStepKind::SettleAndAudit,
            required: true,
            default_enabled: true,
            critical: false,
            depends_on: Vec::new(),
            reversible: true,
            requires_elevation: false,
            confirmation_key: None,
            params_preview: BTreeMap::new(),
        });
        payloads.insert(
            PLAN_SETTLE_STEP_ID.to_string(),
            PlannedStepPayload::SettleAndAudit,
        );

        let mut warnings = preflight.warnings;
        if preflight.is_cross_volume && mode == KnownFolderRedirectMode::MoveExistingData {
            warnings.push(format!(
                "跨盘迁移将从 {} 转移至 {}：可释放 {} 空间，同时 {} 将增加对应占用（并非全机净释放）。",
                preflight.source_volume,
                preflight.target_volume,
                preflight.source_volume,
                preflight.target_volume
            ));
        }

        let estimated_reclaim =
            if preflight.is_cross_volume && mode == KnownFolderRedirectMode::MoveExistingData {
                Some(EstimatedReclaimRange {
                    min_bytes: preflight.physical_bytes,
                    max_bytes: preflight.physical_bytes,
                    confidence: EstimateConfidence::High,
                    basis: "known_folder_cross_volume_physical_transfer".to_string(),
                })
            } else {
                None
            };

        let created_at_ms = current_epoch_ms_desktop();
        let target_identity = format!(
            "known_folder:{}:{}",
            folder_id.as_str(),
            preflight.target_path
        );

        let mut plan = ActionPlan {
            plan_id: generate_plan_uuid_v4(),
            recipe_kind: RecipeKind::KnownFolderRedirect,
            volume: canonical_vol,
            scan_generation,
            title: format!("已知文件夹原生重定向：{}", folder_id.display_name()),
            created_at_ms,
            expires_at_ms: created_at_ms.saturating_add(DEFAULT_ACTION_PLAN_TTL_MS),
            requires_elevation: false,
            reversibility: PlanReversibility::Reversible,
            interrupted_entities: Vec::new(),
            warnings,
            confirmations,
            estimated_reclaim,
            steps,
            plan_fingerprint: String::new(),
        };
        plan.plan_fingerprint =
            compute_action_plan_fingerprint(&plan, &target_identity, None, None, &payloads);

        let cached = CachedActionPlan {
            plan: plan.clone(),
            state: PlanLifecycleState::Previewed,
            target_identity,
            payloads,
            clean_mode: None,
            quarantine_policy: None,
        };
        self.cache_action_plan(cached, created_at_ms)?;
        Ok(plan)
    }
}

/// Executes Phase 1 (`PlanStepKind::MigrateDataVerified`) of a `KnownFolderRedirect` plan.
pub(crate) fn execute_known_folder_stage_copy_step_with<R, L, V, F>(
    state: &DesktopState,
    step_id: &str,
    payload: &KnownFolderStageCopyStepPayload,
    deps: &KnownFolderDeps<'_, R, L, V>,
    cancel: &CancelToken,
    emit_progress: &F,
) -> KnownFolderStepExecutionOutcome
where
    R: KnownFolderRuntime,
    L: LockInspector,
    V: VolumeProbe,
    F: Fn(&str, &str, bool, Option<String>),
{
    let mut ledger = match RelocationLedgerStore::open_in_data_dir(state.data_dir()) {
        Ok(s) => s,
        Err(err) => {
            return KnownFolderStepExecutionOutcome {
                receipt: StepReceipt {
                    step_id: step_id.to_string(),
                    status: StepStatus::Failed,
                    summary: format!("无法打开迁移台账数据库：{err}"),
                    error_code: Some(err.code().to_string()),
                    detail: Some(err.to_string()),
                },
                staged_copy: None,
                mutated_path: None,
                dest_volume: None,
                immediate_reclaim_bytes: 0,
                cross_volume_moved_bytes: 0,
                delta_unmeasured: false,
                was_cancelled: false,
            };
        }
    };

    let req = KnownFolderRedirectRequest {
        folder_id: payload.folder_id,
        target_path: payload.target_path.clone(),
        mode: KnownFolderRedirectMode::MoveExistingData,
        // Confirmation is already enforced by `resolve_plan_execution_closure` on the redirect step.
        confirm_app_compat: true,
    };

    match stage_known_folder_copy_with(deps, &mut ledger, &req, cancel, &mut |p| {
        emit_progress(&p.phase, &p.phase_label, p.cancellable, p.current_item);
    }) {
        Ok(staged) => KnownFolderStepExecutionOutcome {
            receipt: StepReceipt {
                step_id: step_id.to_string(),
                status: StepStatus::Succeeded,
                summary: format!(
                    "已流式复制 {} 个文件（{} 字节）并完成双端 SHA-256 校验",
                    staged.files.len(),
                    staged.copied_physical_bytes
                ),
                error_code: None,
                detail: Some(format!(
                    "record_id={}, sha256_root={}",
                    staged.record_id, staged.sha256_root
                )),
            },
            staged_copy: Some(staged),
            mutated_path: None,
            dest_volume: Some(payload.target_volume.clone()),
            immediate_reclaim_bytes: 0,
            cross_volume_moved_bytes: 0,
            delta_unmeasured: false,
            was_cancelled: false,
        },
        Err(err) => {
            let was_cancelled = matches!(err, core_actions::ActionError::Cancelled { .. });
            KnownFolderStepExecutionOutcome {
                receipt: StepReceipt {
                    step_id: step_id.to_string(),
                    status: if was_cancelled {
                        StepStatus::Cancelled
                    } else {
                        StepStatus::Failed
                    },
                    summary: if was_cancelled {
                        "已知文件夹流式复制已取消，已自动清理目标临时内容，源目录完好无损"
                            .to_string()
                    } else {
                        format!("已知文件夹流式复制与 SHA-256 校验失败：{err}")
                    },
                    error_code: Some(err.code().to_string()),
                    detail: Some(err.to_string()),
                },
                staged_copy: None,
                mutated_path: None,
                dest_volume: None,
                immediate_reclaim_bytes: 0,
                cross_volume_moved_bytes: 0,
                delta_unmeasured: false,
                was_cancelled,
            }
        }
    }
}

/// Executes Phase 2 (`PlanStepKind::RedirectKnownFolder`) of a `KnownFolderRedirect` plan.
pub(crate) fn execute_known_folder_commit_redirect_step_with<R, L, V>(
    state: &DesktopState,
    step_id: &str,
    payload: &KnownFolderCommitRedirectStepPayload,
    accepted_confirmation_keys: &[String],
    deps: &KnownFolderDeps<'_, R, L, V>,
    staged_copy: Option<&KnownFolderStagedCopy>,
) -> KnownFolderStepExecutionOutcome
where
    R: KnownFolderRuntime,
    L: LockInspector,
    V: VolumeProbe,
{
    if payload.requires_app_compat_confirmation
        && !accepted_confirmation_keys
            .iter()
            .any(|k| k.trim() == CONFIRM_KNOWN_FOLDER_APP_COMPAT)
    {
        return KnownFolderStepExecutionOutcome {
            receipt: StepReceipt {
                step_id: step_id.to_string(),
                status: StepStatus::Failed,
                summary: format!(
                    "重定向 {} 需要显式二次确认（{CONFIRM_KNOWN_FOLDER_APP_COMPAT}）",
                    payload.folder_id.display_name()
                ),
                error_code: Some("known_folder_confirmation_required".to_string()),
                detail: None,
            },
            staged_copy: None,
            mutated_path: None,
            dest_volume: None,
            immediate_reclaim_bytes: 0,
            cross_volume_moved_bytes: 0,
            delta_unmeasured: false,
            was_cancelled: false,
        };
    }

    let mut ledger = match RelocationLedgerStore::open_in_data_dir(state.data_dir()) {
        Ok(s) => s,
        Err(err) => {
            return KnownFolderStepExecutionOutcome {
                receipt: StepReceipt {
                    step_id: step_id.to_string(),
                    status: StepStatus::Failed,
                    summary: format!("无法打开迁移台账数据库：{err}"),
                    error_code: Some(err.code().to_string()),
                    detail: Some(err.to_string()),
                },
                staged_copy: None,
                mutated_path: None,
                dest_volume: None,
                immediate_reclaim_bytes: 0,
                cross_volume_moved_bytes: 0,
                delta_unmeasured: false,
                was_cancelled: false,
            };
        }
    };

    let result = match payload.mode {
        KnownFolderRedirectMode::MoveExistingData => match staged_copy {
            Some(staged) => {
                let _active_guard =
                    state.register_active_relocation_record(staged.record_id.clone());
                commit_known_folder_redirect_with(deps.runtime, &mut ledger, staged)
            }
            None => {
                return KnownFolderStepExecutionOutcome {
                    receipt: StepReceipt {
                        step_id: step_id.to_string(),
                        status: StepStatus::Failed,
                        summary: "缺少已校验的 Phase 1 流式复制状态，拒绝执行原子切换".to_string(),
                        error_code: Some("missing_staged_copy".to_string()),
                        detail: None,
                    },
                    staged_copy: None,
                    mutated_path: None,
                    dest_volume: None,
                    immediate_reclaim_bytes: 0,
                    cross_volume_moved_bytes: 0,
                    delta_unmeasured: false,
                    was_cancelled: false,
                };
            }
        },
        KnownFolderRedirectMode::RedirectOnly => execute_known_folder_redirect_only_with(
            deps.guard,
            deps.runtime,
            deps.lock_inspector,
            deps.vol_probe,
            &mut ledger,
            &KnownFolderRedirectRequest {
                folder_id: payload.folder_id,
                target_path: payload.target_path.clone(),
                mode: KnownFolderRedirectMode::RedirectOnly,
                confirm_app_compat: true,
            },
            deps.policy,
        ),
    };

    match result {
        Ok(report) => {
            let status = if report.status == RelocationStatus::Partial {
                StepStatus::Partial
            } else {
                StepStatus::Succeeded
            };
            let cross_volume_moved_bytes = if report.is_cross_volume
                && report.mode == KnownFolderRedirectMode::MoveExistingData
            {
                report.moved_bytes
            } else {
                0
            };
            let immediate_reclaim_bytes = if report.is_cross_volume
                && report.mode == KnownFolderRedirectMode::MoveExistingData
            {
                report.freed_source_bytes
            } else {
                0
            };
            let summary = match report.mode {
                KnownFolderRedirectMode::MoveExistingData => {
                    if report.remaining_source_files.is_empty() {
                        format!(
                            "已将 {} 原子重定向至 {}，并清理 {} 个原目录已校验文件（已记录台账 {}）",
                            payload.folder_id.display_name(),
                            report.target_path,
                            report.cleaned_source_files,
                            report.record_id
                        )
                    } else {
                        format!(
                            "已将 {} 原子重定向至 {}；清理 {} 个旧文件，另有 {} 个占用/变更文件保留在原位（台账 {}）",
                            payload.folder_id.display_name(),
                            report.target_path,
                            report.cleaned_source_files,
                            report.remaining_source_files.len(),
                            report.record_id
                        )
                    }
                }
                KnownFolderRedirectMode::RedirectOnly => format!(
                    "已将 {} 原子改道至 {}（旧文件保留在原位，台账 {}）",
                    payload.folder_id.display_name(),
                    report.target_path,
                    report.record_id
                ),
            };
            KnownFolderStepExecutionOutcome {
                receipt: StepReceipt {
                    step_id: step_id.to_string(),
                    status,
                    summary,
                    error_code: None,
                    detail: if report.warnings.is_empty() {
                        Some(format!("record_id={}", report.record_id))
                    } else {
                        Some(format!(
                            "record_id={}; {}",
                            report.record_id,
                            report.warnings.join("；")
                        ))
                    },
                },
                staged_copy: None,
                mutated_path: if immediate_reclaim_bytes > 0 {
                    Some(report.source_path)
                } else {
                    None
                },
                dest_volume: if cross_volume_moved_bytes > 0 {
                    Some(report.target_volume)
                } else {
                    None
                },
                immediate_reclaim_bytes,
                cross_volume_moved_bytes,
                delta_unmeasured: false,
                was_cancelled: false,
            }
        }
        Err(err) => KnownFolderStepExecutionOutcome {
            receipt: StepReceipt {
                step_id: step_id.to_string(),
                status: StepStatus::Failed,
                summary: format!("已知文件夹原子重定向失败：{err}"),
                error_code: Some(err.code().to_string()),
                detail: Some(err.to_string()),
            },
            staged_copy: None,
            mutated_path: None,
            dest_volume: None,
            immediate_reclaim_bytes: 0,
            cross_volume_moved_bytes: 0,
            delta_unmeasured: false,
            was_cancelled: false,
        },
    }
}

/// Cleans up an uncommitted [`KnownFolderStagedCopy`] if Phase 2 was skipped due to cancellation.
pub(crate) fn cleanup_uncommitted_known_folder_stage(
    state: &DesktopState,
    staged: &KnownFolderStagedCopy,
    reason: &str,
) {
    if let Ok(mut ledger) = RelocationLedgerStore::open_in_data_dir(state.data_dir()) {
        abort_staged_known_folder_copy_with(&mut ledger, staged, reason);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use core_actions::{
        KnownFolderDeps, KnownFolderId, KnownFolderRedirectionCaps, KnownFolderTargetPolicy,
        MockCloudFilterRuntime, MockKnownFolderRuntime, MockLockInspector, MockVolumeProbe,
        PathGuard, QuarantineConfig, QuarantineManager, RelocationKind, RelocationStatus,
        VolumeCandidate, CONFIRM_KNOWN_FOLDER_APP_COMPAT, KF_CAP_DENY_POLICY,
    };
    use core_mft::{
        build_tree_from_mft, DataStream, FileNameAttr, FileNameNamespace, FileReference, MftRecord,
        FILE_ATTR_DIRECTORY, FRN_ROOT_DIR,
    };
    use core_protocol::{
        BackendKind, DataDirMode, DataDirResolution, GhostBreakdown, HelperStatus,
        InstalledSoftwareInventoryPayload, IpcError, IpcErrorCode, PongInfo, PrivilegedBackend,
        ScanMode, ScanVolumeIpcOutput, ScanVolumeIpcRequest, UserContext, VolumeSummary,
    };
    use core_rules::{
        EnvContext, InstalledSoftwareInventory, OrphanConfig, SoftwareAttributionIndex,
    };

    use super::*;
    use crate::actions::{ExecuteSoftwarePlanRequest, PlanOverallStatus, V17PlanRuntimes};
    use crate::docker_wsl::WindowsDockerWslStepRuntime;
    use crate::explorer::build_classification_indices;
    use crate::state::{build_dir_hash_index, CachedVolumeScan};

    struct PanicOnCallBackend {
        calls: AtomicUsize,
    }

    impl PanicOnCallBackend {
        fn new() -> Self {
            Self {
                calls: AtomicUsize::new(0),
            }
        }
    }

    impl PrivilegedBackend for PanicOnCallBackend {
        fn backend_kind(&self) -> BackendKind {
            BackendKind::OnDemandHelper
        }

        fn status(&self) -> HelperStatus {
            HelperStatus::stopped(BackendKind::OnDemandHelper, 300_000)
        }

        fn ping(&self, _user_ctx: &UserContext) -> Result<PongInfo, IpcError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(IpcError::new(
                IpcErrorCode::InternalError,
                "KnownFolder operations must never call PrivilegedBackend",
            ))
        }

        fn scan_volume(
            &self,
            _user_ctx: &UserContext,
            _req: &ScanVolumeIpcRequest,
        ) -> Result<ScanVolumeIpcOutput, IpcError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(IpcError::new(
                IpcErrorCode::InternalError,
                "KnownFolder operations must never call PrivilegedBackend",
            ))
        }

        fn collect_software_inventory(
            &self,
            _user_ctx: &UserContext,
        ) -> Result<InstalledSoftwareInventoryPayload, IpcError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(IpcError::new(
                IpcErrorCode::InternalError,
                "KnownFolder operations must never call PrivilegedBackend",
            ))
        }

        fn shutdown(&self) -> Result<(), IpcError> {
            Ok(())
        }
    }

    fn unique_sandbox(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("dp_desktop_e52b_{tag}_{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn drive_of(path: &Path) -> String {
        let s = path.display().to_string();
        format!("{}:", s.chars().next().unwrap().to_ascii_uppercase())
    }

    fn build_state(sandbox: &Path, backend: Arc<dyn PrivilegedBackend>) -> DesktopState {
        let data_root = sandbox.join("data");
        std::fs::create_dir_all(&data_root).unwrap();
        let data_dir = DataDirResolution {
            root: data_root.clone(),
            mode: DataDirMode::Portable,
            portable_candidate: data_root,
            fallback_reason: None,
        };
        let repo_rules = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("rules");
        let profile = sandbox.join("Users").join("Alice");
        let local = profile.join("AppData").join("Local");
        std::fs::create_dir_all(&local).unwrap();
        let user_ctx = UserContext {
            user_sid: "S-1-5-21-1000-2000-3000-1001".to_string(),
            user_profile: profile.display().to_string(),
            local_app_data: local.display().to_string(),
            username: Some("Alice".to_string()),
            user_env_overrides: BTreeMap::new(),
        };
        let env = EnvContext::from_user_context(
            &user_ctx.user_profile,
            Some(&user_ctx.local_app_data),
            &user_ctx.user_env_overrides,
        );
        DesktopState::initialize_with(
            "0.1.0-test".to_string(),
            data_dir,
            &repo_rules,
            env,
            user_ctx,
            false,
            backend,
        )
        .unwrap()
    }

    fn mk_dir(frn: u64, parent_frn: u64, name: &str) -> MftRecord {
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
                parent_ref: FileReference::from_parts(parent_frn, 1),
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

    fn mk_file(frn: u64, parent_frn: u64, name: &str, size: u64) -> MftRecord {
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
                parent_ref: FileReference::from_parts(parent_frn, 1),
                created_time: 0,
                modified_time: 0,
                mft_modified_time: 0,
                accessed_time: 0,
                allocated_size: size,
                real_size: size,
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
                allocated_size: size,
                logical_size: size,
            }],
            allocated_size: size,
            logical_size: size,
            is_compressed_or_sparse: false,
            merged_extension_count: 0,
        }
    }

    fn seed_folder_in_tree(state: &DesktopState, dir: &Path, file_name: &str, bytes: u64) {
        let vol = drive_of(dir);
        let mut records = Vec::new();
        let mut frn = 100u64;
        let mut parent = FRN_ROOT_DIR;
        for comp in dir.components() {
            if let std::path::Component::Normal(s) = comp {
                records.push(mk_dir(frn, parent, &s.to_string_lossy()));
                parent = frn;
                frn += 1;
            }
        }
        records.push(mk_file(frn, parent, file_name, bytes));
        let tree = build_tree_from_mft(&vol, &records).unwrap();
        let dir_hash_index = build_dir_hash_index(&tree);
        let engine = state.rule_engine().read().unwrap();
        let cls = engine.classify_tree_with_inventory(
            &tree,
            &InstalledSoftwareInventory::default(),
            &OrphanConfig::default(),
        );
        let indices = build_classification_indices(&tree, &cls, &engine);
        drop(engine);
        let alloc = tree.stats().file_allocated;
        state.cached_scans().write().unwrap().insert(
            vol.clone(),
            CachedVolumeScan {
                summary: VolumeSummary {
                    volume: vol,
                    label: None,
                    filesystem: Some("NTFS".to_string()),
                    scan_mode: ScanMode::MftRaw,
                    total_capacity: 500 * 1024 * 1024 * 1024,
                    total_used: alloc,
                    free_bytes: 500 * 1024 * 1024 * 1024 - alloc,
                    file_allocated: alloc,
                    ghost_bytes: 0,
                    meta_file_bytes: 0,
                    total_files: tree.stats().total_files,
                    total_dirs: tree.stats().total_dirs,
                    scanned_at: 1_750_000_000_000,
                    scan_duration_ms: 5,
                    ghost_breakdown: GhostBreakdown::from_ghost_and_vss(0, None),
                    system_highlights: Vec::new(),
                },
                tree,
                dir_hash_index,
                classification: Some(cls),
                class_by_node: indices.class_by_node,
                class_by_norm_path: indices.class_by_norm_path,
                risk_ancestor_mask: indices.risk_ancestor_mask,
                subtree_summaries: indices.subtree_summaries,
                software_index: Arc::new(SoftwareAttributionIndex::build(
                    &InstalledSoftwareInventory::default(),
                )),
                attributions_by_node: HashMap::new(),
                fallback_reason: None,
                auto_snapshot_id: None,
                scan_generation: 1,
            },
        );
    }

    #[test]
    fn desktop_probe_known_folders_enriches_scanned_sizes_blocks_kfm_and_zero_backend_calls() {
        let sandbox = unique_sandbox("probe_enrich");
        let backend = Arc::new(PanicOnCallBackend::new());
        let state = build_state(&sandbox, backend.clone());
        let guard = PathGuard::from_user_context(state.user_context());

        let profile = PathBuf::from(&state.user_context().user_profile);
        let dl = profile.join("Downloads");
        let od_docs = profile.join("OneDrive").join("Documents");
        let desktop = profile.join("Desktop");
        let pics = profile.join("Pictures");
        let vids = profile.join("Videos");
        let music = profile.join("Music");
        for d in [&dl, &od_docs, &desktop, &pics, &vids, &music] {
            std::fs::create_dir_all(d).unwrap();
        }
        seed_folder_in_tree(&state, &dl, "ubuntu.iso", 2_500_000_000);

        let rt = MockKnownFolderRuntime::new();
        rt.add_hkcu_onedrive_folder(profile.join("OneDrive"));
        rt.set_folder(
            KnownFolderId::Downloads,
            &dl,
            KnownFolderRedirectionCaps::allow_redirect(),
        );
        rt.set_folder(
            KnownFolderId::Documents,
            &od_docs,
            KnownFolderRedirectionCaps::allow_redirect(),
        );
        rt.set_folder(
            KnownFolderId::Desktop,
            &desktop,
            KnownFolderRedirectionCaps::from_raw(KF_CAP_DENY_POLICY),
        );
        rt.set_folder(
            KnownFolderId::Pictures,
            &pics,
            KnownFolderRedirectionCaps::allow_redirect(),
        );
        rt.set_folder(
            KnownFolderId::Videos,
            &vids,
            KnownFolderRedirectionCaps::allow_redirect(),
        );
        rt.set_folder(
            KnownFolderId::Music,
            &music,
            KnownFolderRedirectionCaps::allow_redirect(),
        );

        let report = state
            .probe_known_folders_with(
                &ProbeKnownFoldersRequest::default(),
                &guard,
                &rt,
                &KnownFolderTargetPolicy::default(),
            )
            .unwrap();

        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
        assert_eq!(report.folders.len(), 6);
        assert_eq!(report.onedrive_kfm_blocked_count, 1);
        assert_eq!(report.policy_denied_count, 1);
        assert_eq!(report.redirectable_count, 4);

        let dl_item = report
            .folders
            .iter()
            .find(|f| f.folder_id == KnownFolderId::Downloads)
            .unwrap();
        assert_eq!(dl_item.scanned_allocated_bytes, Some(2_500_000_000));
        assert_eq!(dl_item.scanned_file_count, Some(1));

        let docs_item = report
            .folders
            .iter()
            .find(|f| f.folder_id == KnownFolderId::Documents)
            .unwrap();
        assert!(docs_item.managed_by_onedrive);
        assert_eq!(
            docs_item.block_code.as_deref(),
            Some("known_folder_managed_by_onedrive")
        );

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn desktop_known_folder_action_plan_two_phase_copy_redirect_and_rollback() {
        let sandbox = unique_sandbox("plan_two_phase");
        let backend = Arc::new(PanicOnCallBackend::new());
        let state = build_state(&sandbox, backend.clone());
        let guard = PathGuard::from_user_context(state.user_context());

        let profile = PathBuf::from(&state.user_context().user_profile);
        let docs = profile.join("Documents");
        std::fs::create_dir_all(&docs).unwrap();
        std::fs::write(docs.join("spec.md"), b"hello known folder v1.7").unwrap();

        let target = sandbox.join("Relocated").join("Documents");
        let vol = drive_of(&sandbox);

        let kf_rt = MockKnownFolderRuntime::new();
        kf_rt.set_folder(
            KnownFolderId::Documents,
            &docs,
            KnownFolderRedirectionCaps::allow_redirect(),
        );
        let rm = MockLockInspector::unlocked();
        let vp = MockVolumeProbe::new(vec![VolumeCandidate {
            drive: vol.clone(),
            available_bytes: 50 * 1024 * 1024 * 1024,
            is_fixed: true,
            quarantine_root_override: None,
        }]);
        let policy = KnownFolderTargetPolicy {
            require_non_system_drive: false,
            system_drive_override: Some("C:".to_string()),
        };
        let deps = KnownFolderDeps {
            guard: &guard,
            runtime: &kf_rt,
            lock_inspector: &rm,
            vol_probe: &vp,
            policy: &policy,
        };

        let mut opts = BTreeMap::new();
        opts.insert("folder_id".to_string(), serde_json::json!("documents"));
        opts.insert("mode".to_string(), serde_json::json!("move_existing_data"));

        let plan = state
            .preview_known_folder_redirect_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::KnownFolderRedirect,
                    volume: vol.clone(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: Some(target.display().to_string()),
                    options: opts,
                },
                &deps,
            )
            .unwrap();

        assert!(!plan.requires_elevation);
        assert_eq!(plan.recipe_kind, RecipeKind::KnownFolderRedirect);
        assert_eq!(plan.steps.len(), 3);
        assert_eq!(plan.steps[0].kind, PlanStepKind::MigrateDataVerified);
        assert_eq!(plan.steps[1].kind, PlanStepKind::RedirectKnownFolder);
        assert_eq!(
            plan.steps[1].depends_on,
            vec![STEP_KF_STAGE_COPY.to_string()]
        );
        assert_eq!(
            plan.steps[1].confirmation_key.as_deref(),
            Some(CONFIRM_KNOWN_FOLDER_APP_COMPAT)
        );
        assert_eq!(plan.steps[2].kind, PlanStepKind::SettleAndAudit);

        let q_mgr = QuarantineManager::new(&guard, &rm, &vp, QuarantineConfig::default());
        let docker_rt = WindowsDockerWslStepRuntime;
        let cf_rt = MockCloudFilterRuntime::new();
        let cfg_rt = crate::config_relocate::WindowsConfigRelocateStepRuntime {
            user_ctx: state.user_context(),
            data_dir_root: state.data_dir().root.as_path(),
        };
        let im_rt = crate::im_archive::WindowsImArchiveStepRuntime {
            user_ctx: state.user_context(),
        };
        let v17_rt = V17PlanRuntimes {
            docker_wsl_runtime: &docker_rt,
            cf_runtime: &cf_rt,
            kf_deps: &deps,
            config_relocate_runtime: &cfg_rt,
            im_archive_runtime: &im_rt,
        };

        // Missing `confirm_known_folder_app_compat` -> MUST fail!
        let err = state
            .execute_software_plan_with_v17_runtimes(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan.plan_id.clone(),
                    selected_optional_step_ids: Vec::new(),
                    accepted_confirmation_keys: Vec::new(),
                    task_id: None,
                },
                &q_mgr,
                |_| {},
                &|_| Some(50 * 1024 * 1024 * 1024),
                &|_| {},
                &v17_rt,
            )
            .unwrap_err();
        assert_eq!(err.code, "confirmation_required");

        // Now accept confirmation and execute!
        let receipt = state
            .execute_software_plan_with_v17_runtimes(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan.plan_id.clone(),
                    selected_optional_step_ids: Vec::new(),
                    accepted_confirmation_keys: vec![CONFIRM_KNOWN_FOLDER_APP_COMPAT.to_string()],
                    task_id: None,
                },
                &q_mgr,
                |_| {},
                &|_| Some(50 * 1024 * 1024 * 1024),
                &|_| {},
                &v17_rt,
            )
            .unwrap();

        assert_eq!(receipt.overall_status, PlanOverallStatus::Succeeded);
        assert_eq!(
            kf_rt.get_folder_path(KnownFolderId::Documents).unwrap(),
            target
        );
        assert_eq!(
            std::fs::read(target.join("spec.md")).unwrap(),
            b"hello known folder v1.7"
        );
        assert!(!docs.join("spec.md").exists());

        // Verify persisted `relocation_records` and execute one-click rollback
        let page = state
            .list_relocation_records(&ListRelocationRecordsRequest {
                relocation_kind: Some(RelocationKind::KnownFolder),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page.items.len(), 1);
        let record_id = page.items[0].record_id.clone();
        assert_eq!(page.items[0].status, RelocationStatus::Active);

        let rb = state
            .rollback_relocation_with(
                &RollbackRelocationRequest {
                    record_id: record_id.clone(),
                    move_data_back: Some(true),
                    force_overwrite_modified: false,
                    task_id: None,
                },
                &deps,
                |_| {},
            )
            .unwrap();
        assert_eq!(rb.record.status, RelocationStatus::RolledBack);
        assert_eq!(
            kf_rt.get_folder_path(KnownFolderId::Documents).unwrap(),
            docs
        );
        assert_eq!(
            std::fs::read(docs.join("spec.md")).unwrap(),
            b"hello known folder v1.7"
        );
        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn desktop_known_folder_action_plan_cancel_between_phases_cleans_staged_target() {
        let sandbox = unique_sandbox("plan_cancel_mid");
        let backend = Arc::new(PanicOnCallBackend::new());
        let state = build_state(&sandbox, backend.clone());
        let guard = PathGuard::from_user_context(state.user_context());

        let profile = PathBuf::from(&state.user_context().user_profile);
        let dl = profile.join("Downloads");
        std::fs::create_dir_all(&dl).unwrap();
        std::fs::write(dl.join("installer.msi"), b"binary-installer").unwrap();

        let target = sandbox.join("Relocated").join("Downloads");
        let vol = drive_of(&sandbox);

        let kf_rt = MockKnownFolderRuntime::new();
        kf_rt.set_folder(
            KnownFolderId::Downloads,
            &dl,
            KnownFolderRedirectionCaps::allow_redirect(),
        );
        let rm = MockLockInspector::unlocked();
        let vp = MockVolumeProbe::new(vec![VolumeCandidate {
            drive: vol.clone(),
            available_bytes: 50 * 1024 * 1024 * 1024,
            is_fixed: true,
            quarantine_root_override: None,
        }]);
        let policy = KnownFolderTargetPolicy {
            require_non_system_drive: false,
            system_drive_override: Some("C:".to_string()),
        };
        let deps = KnownFolderDeps {
            guard: &guard,
            runtime: &kf_rt,
            lock_inspector: &rm,
            vol_probe: &vp,
            policy: &policy,
        };

        let mut opts = BTreeMap::new();
        opts.insert("folder_id".to_string(), serde_json::json!("downloads"));

        let plan = state
            .preview_known_folder_redirect_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::KnownFolderRedirect,
                    volume: vol,
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: Some(target.display().to_string()),
                    options: opts,
                },
                &deps,
            )
            .unwrap();

        let q_mgr = QuarantineManager::new(&guard, &rm, &vp, QuarantineConfig::default());
        let docker_rt = WindowsDockerWslStepRuntime;
        let cf_rt = MockCloudFilterRuntime::new();
        let cfg_rt = crate::config_relocate::WindowsConfigRelocateStepRuntime {
            user_ctx: state.user_context(),
            data_dir_root: state.data_dir().root.as_path(),
        };
        let im_rt = crate::im_archive::WindowsImArchiveStepRuntime {
            user_ctx: state.user_context(),
        };
        let v17_rt = V17PlanRuntimes {
            docker_wsl_runtime: &docker_rt,
            cf_runtime: &cf_rt,
            kf_deps: &deps,
            config_relocate_runtime: &cfg_rt,
            im_archive_runtime: &im_rt,
        };

        let task_id = "cancel-kf-mid-task".to_string();
        let receipt = state
            .execute_software_plan_with_v17_runtimes(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan.plan_id,
                    selected_optional_step_ids: Vec::new(),
                    accepted_confirmation_keys: Vec::new(),
                    task_id: Some(task_id.clone()),
                },
                &q_mgr,
                |_| {},
                &|_| Some(50 * 1024 * 1024 * 1024),
                &|step_id| {
                    if step_id == STEP_KF_COMMIT_REDIRECT {
                        let _ = state.cancel_operation(&task_id);
                    }
                },
                &v17_rt,
            )
            .unwrap();

        assert_eq!(receipt.overall_status, PlanOverallStatus::Cancelled);
        assert!(kf_rt.redirect_calls().is_empty());
        assert!(
            !target.exists(),
            "staged target must be cleaned up on mid-plan cancel"
        );
        assert_eq!(
            std::fs::read(dl.join("installer.msi")).unwrap(),
            b"binary-installer"
        );
        // No stale `running` relocation record left behind
        let page = state
            .list_relocation_records(&ListRelocationRecordsRequest::default())
            .unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].status, RelocationStatus::Failed);
        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn desktop_known_folder_action_plan_blocks_onedrive_kfm_at_preview() {
        let sandbox = unique_sandbox("plan_kfm_block");
        let backend = Arc::new(PanicOnCallBackend::new());
        let state = build_state(&sandbox, backend.clone());
        let guard = PathGuard::from_user_context(state.user_context());

        let profile = PathBuf::from(&state.user_context().user_profile);
        let od_desktop = profile.join("OneDrive").join("Desktop");
        std::fs::create_dir_all(&od_desktop).unwrap();

        let kf_rt = MockKnownFolderRuntime::new();
        kf_rt.add_hkcu_onedrive_folder(profile.join("OneDrive"));
        kf_rt.set_folder(
            KnownFolderId::Desktop,
            &od_desktop,
            KnownFolderRedirectionCaps::allow_redirect(),
        );
        let rm = MockLockInspector::unlocked();
        let vp = MockVolumeProbe::new(vec![VolumeCandidate {
            drive: drive_of(&sandbox),
            available_bytes: 50 * 1024 * 1024 * 1024,
            is_fixed: true,
            quarantine_root_override: None,
        }]);
        let policy = KnownFolderTargetPolicy {
            require_non_system_drive: false,
            system_drive_override: Some("C:".to_string()),
        };
        let deps = KnownFolderDeps {
            guard: &guard,
            runtime: &kf_rt,
            lock_inspector: &rm,
            vol_probe: &vp,
            policy: &policy,
        };

        let mut opts = BTreeMap::new();
        opts.insert("folder_id".to_string(), serde_json::json!("desktop"));
        let err = state
            .preview_known_folder_redirect_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::KnownFolderRedirect,
                    volume: drive_of(&sandbox),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: Some(sandbox.join("TargetDesktop").display().to_string()),
                    options: opts,
                },
                &deps,
            )
            .unwrap_err();
        assert_eq!(err.code, "known_folder_managed_by_onedrive");
        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);

        let _ = std::fs::remove_dir_all(&sandbox);
    }
}
