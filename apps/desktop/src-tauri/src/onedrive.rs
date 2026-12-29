//! Normal-privilege desktop bridge for OneDrive official dehydration candidate discovery
//! (`E5.2a`, Spec 09 §4 & §10.1).
//!
//! **Execution context invariant**: Runs strictly inside the normal-privilege interactive user
//! process (`diskpulse.exe`) with ZERO `PrivilegedBackend` / Helper / Service calls and ZERO
//! secondary disk traversal — reading hydrated local OneDrive files directly from the already
//! scanned in-memory [`DirectoryTree`].

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

use core_actions::{
    canonicalize_action_path, discover_onedrive_sync_roots, evaluate_onedrive_tree_candidates,
    execute_onedrive_dehydrate_with, AuditLogStore, CloudFilterRuntime,
    OneDriveCandidateFolderGroup, OneDriveDehydrateRequest, OneDriveDiscoveryOptions,
    OneDriveFileOutcomeStatus, OneDriveSyncRootInfo, OneDriveTreeFileInput, PathGuard,
    DEFAULT_ONEDRIVE_MIN_AGE_DAYS, DEFAULT_ONEDRIVE_MIN_FILE_BYTES, ONEDRIVE_PENDING_ASYNC_NOTICE,
};
use core_mft::{is_name_surrogate_reparse_tag, DirectoryTree, NodeId};
use core_protocol::{normalize_volume, CancelToken};
use serde::{Deserialize, Serialize};

use crate::actions::{
    compute_action_plan_fingerprint, current_epoch_ms_desktop, generate_plan_uuid_v4, ActionPlan,
    CachedActionPlan, PlanConfirmation, PlanLifecycleState, PlanReversibility, PlanStep,
    PlanStepKind, PlannedStepPayload, PreviewSoftwarePlanRequest, StepReceipt, StepStatus,
    DEFAULT_ACTION_PLAN_TTL_MS, PLAN_SETTLE_STEP_ID,
};
use crate::dto::{
    is_path_ignored, CommandError, EstimateConfidence, EstimatedReclaimRange, IgnoredPathEntry,
    RecipeKind,
};
use crate::state::DesktopState;

/// Mandatory secondary confirmation key whenever `include_pinned == true` and pinned files are
/// included in an `OneDriveDehydrate` `ActionPlan` (Spec 09 §4.2 item 2).
pub const CONFIRM_UNPIN_ONEDRIVE_FILES: &str = "confirm_unpin_onedrive_files";

/// Backend-authoritative step payload bound to a `PlanStepKind::DehydrateCloudFiles` step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct OneDriveDehydrateStepPayload {
    pub folder_path: String,
    pub sync_root_path: String,
    pub file_paths: Vec<String>,
    pub include_pinned: bool,
    pub has_pinned_files: bool,
    pub expected_bytes: u64,
}

/// Execution result of a single `DehydrateCloudFiles` step fed back into `execute_software_plan`.
pub(crate) struct OneDriveStepExecutionOutcome {
    pub receipt: StepReceipt,
    pub mutated_paths: Vec<String>,
    pub immediate_reclaim_bytes: u64,
    pub pending_async_bytes: u64,
    pub delta_unmeasured: bool,
    pub was_cancelled: bool,
}

/// Request payload for `discover_onedrive_dehydrate_candidates` (Spec 09 §10.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoverOneDriveCandidatesRequest {
    /// Target scanned volume (e.g. `"C:"` or `"D:"`).
    pub volume: String,
    /// Minimum physical on-disk bytes (`default = 1 MiB`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_file_bytes: Option<u64>,
    /// Minimum inactivity age in days for default selection (`default = 14`; presets `0/7/14/30/90`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_age_days: Option<u32>,
    /// Whether to include pinned ("Always keep on this device") files (`default = false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_pinned: Option<bool>,
}

/// Aggregated response returned by `discover_onedrive_dehydrate_candidates` (Spec 09 §4.2 & §10.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneDriveCandidatesReportDto {
    pub volume: String,
    pub scan_generation: u64,
    pub now_unix_ms: i64,
    pub min_file_bytes: u64,
    pub min_age_days: u32,
    pub include_pinned: bool,
    pub sync_roots: Vec<OneDriveSyncRootInfo>,
    pub active_roots_on_volume: usize,
    pub folder_groups: Vec<OneDriveCandidateFolderGroup>,
    pub total_candidate_files: usize,
    pub total_candidate_bytes: u64,
    pub default_selected_files: usize,
    pub default_selected_bytes: u64,
    pub pinned_files: usize,
    pub pinned_bytes: u64,
    pub skipped_ignored_files: usize,
    pub skipped_below_min_bytes: usize,
    pub skipped_cloud_placeholder: usize,
    pub skipped_risky_extension: usize,
    pub skipped_encrypted_or_system: usize,
    pub skipped_reparse_surrogate: usize,
    pub skipped_not_in_active_sync_root: usize,
    pub skipped_hardlink_duplicate: usize,
    pub warnings: Vec<String>,
}

impl DesktopState {
    /// Zero-secondary-walk discovery of hydrated local OneDrive files on an already-scanned volume,
    /// verified against active Windows Cloud Filter sync roots (`CfGetSyncRootInfoByPath`) in the
    /// normal-privilege user session (Spec 09 §4.2 & §10.1).
    pub fn discover_onedrive_dehydrate_candidates(
        &self,
        req: &DiscoverOneDriveCandidatesRequest,
    ) -> Result<OneDriveCandidatesReportDto, CommandError> {
        let sync_roots = discover_onedrive_sync_roots();
        self.discover_onedrive_dehydrate_candidates_with(req, &sync_roots, None)
    }

    /// Testable entry point accepting injected [`OneDriveSyncRootInfo`] records and an optional
    /// deterministic wall clock `now_unix_ms`.
    pub(crate) fn discover_onedrive_dehydrate_candidates_with(
        &self,
        req: &DiscoverOneDriveCandidatesRequest,
        sync_roots: &[OneDriveSyncRootInfo],
        now_unix_ms: Option<i64>,
    ) -> Result<OneDriveCandidatesReportDto, CommandError> {
        let canonical_vol = normalize_volume(&req.volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;
        let options = OneDriveDiscoveryOptions {
            min_file_bytes: req
                .min_file_bytes
                .unwrap_or(DEFAULT_ONEDRIVE_MIN_FILE_BYTES),
            min_age_days: req.min_age_days.unwrap_or(DEFAULT_ONEDRIVE_MIN_AGE_DAYS),
            include_pinned: req.include_pinned.unwrap_or(false),
            now_unix_ms,
        };

        let ignored_paths = self.ignored_paths_snapshot();

        let (
            scan_generation,
            active_roots_on_volume,
            collected_files,
            skipped_ignored_files,
            skipped_surrogate_dirs,
        ) = {
            let cache = self
                .cached_scans()
                .read()
                .map_err(|_| CommandError::new("internal_error", "cached_scans lock poisoned"))?;
            let Some(cached) = cache.get(&canonical_vol) else {
                return Err(CommandError::new(
                    "not_scanned",
                    format!(
                        "卷 {canonical_vol} 尚未在当前会话扫描，请先执行扫描后再检索 OneDrive 本地水合文件"
                    ),
                ));
            };
            let (roots_found, files, ignored_cnt, surrogate_dir_cnt) =
                collect_tree_files_under_active_sync_roots(
                    &cached.tree,
                    sync_roots,
                    &ignored_paths,
                );
            (
                cached.scan_generation,
                roots_found,
                files,
                ignored_cnt,
                surrogate_dir_cnt,
            )
        };

        let summary = evaluate_onedrive_tree_candidates(sync_roots, &collected_files, &options);

        let mut warnings = Vec::new();
        let total_active_roots = sync_roots
            .iter()
            .filter(|r| r.is_active_cloud_sync_root)
            .count();
        let inactive_roots = sync_roots.len().saturating_sub(total_active_roots);
        if total_active_roots == 0 {
            if sync_roots.is_empty() {
                warnings.push("当前交互用户会话未检测到已配置的 OneDrive 同步根".to_string());
            } else {
                warnings.push(
                    "已检测到 OneDrive 目录，但 Windows Cloud Filter 未确认其为活跃同步根（CfGetSyncRootInfoByPath 校验未通过），已自动跳过以防误操作".to_string(),
                );
            }
        } else if active_roots_on_volume == 0 {
            warnings.push(format!(
                "卷 {canonical_vol} 上未命中活跃 OneDrive 同步根（其余卷检测到 {total_active_roots} 个活跃同步根）"
            ));
        }
        if inactive_roots > 0 && total_active_roots > 0 {
            warnings.push(format!(
                "另有 {inactive_roots} 个 OneDrive 路径未处于活跃 Cloud Filter 同步状态，已忽略"
            ));
        }
        if summary.pinned_files > 0 && !options.include_pinned {
            warnings.push(format!(
                "已默认保护 {} 个“始终保留在此设备上”的固定文件（如需取消固定并释放，请在专家选项显式二次确认）",
                summary.pinned_files
            ));
        }

        Ok(OneDriveCandidatesReportDto {
            volume: canonical_vol,
            scan_generation,
            now_unix_ms: summary.now_unix_ms,
            min_file_bytes: summary.min_file_bytes,
            min_age_days: summary.min_age_days,
            include_pinned: summary.include_pinned,
            sync_roots: summary.sync_roots,
            active_roots_on_volume,
            folder_groups: summary.folder_groups,
            total_candidate_files: summary.total_candidate_files,
            total_candidate_bytes: summary.total_candidate_bytes,
            default_selected_files: summary.default_selected_files,
            default_selected_bytes: summary.default_selected_bytes,
            pinned_files: summary.pinned_files,
            pinned_bytes: summary.pinned_bytes,
            skipped_ignored_files,
            skipped_below_min_bytes: summary.skipped_below_min_bytes,
            skipped_cloud_placeholder: summary.skipped_cloud_placeholder,
            skipped_risky_extension: summary.skipped_risky_extension,
            skipped_encrypted_or_system: summary.skipped_encrypted_or_system,
            skipped_reparse_surrogate: summary
                .skipped_reparse_surrogate
                .saturating_add(skipped_surrogate_dirs),
            skipped_not_in_active_sync_root: summary.skipped_not_in_active_sync_root,
            skipped_hardlink_duplicate: summary.skipped_hardlink_duplicate,
            warnings,
        })
    }

    /// Generates an immutable, backend-cached `RecipeKind::OneDriveDehydrate` [`ActionPlan`]
    /// strictly in the normal-privilege interactive user process (Spec 09 §4 & §10.1).
    pub fn preview_onedrive_dehydrate_plan(
        &self,
        req: &PreviewSoftwarePlanRequest,
    ) -> Result<ActionPlan, CommandError> {
        let sync_roots = discover_onedrive_sync_roots();
        self.preview_onedrive_dehydrate_plan_with(req, &sync_roots, None)
    }

    pub(crate) fn preview_onedrive_dehydrate_plan_with(
        &self,
        req: &PreviewSoftwarePlanRequest,
        sync_roots: &[OneDriveSyncRootInfo],
        now_unix_ms: Option<i64>,
    ) -> Result<ActionPlan, CommandError> {
        let min_file_bytes = req.options.get("min_file_bytes").and_then(|v| v.as_u64());
        let min_age_days = req
            .options
            .get("min_age_days")
            .and_then(|v| v.as_u64())
            .and_then(|v| u32::try_from(v).ok());
        let include_pinned = req
            .options
            .get("include_pinned")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let report = self.discover_onedrive_dehydrate_candidates_with(
            &DiscoverOneDriveCandidatesRequest {
                volume: req.volume.clone(),
                min_file_bytes,
                min_age_days,
                include_pinned: Some(include_pinned),
            },
            sync_roots,
            now_unix_ms,
        )?;

        let filter_prefix = req
            .target_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|raw| {
                canonicalize_action_path(raw)
                    .map_err(|err| CommandError::new("invalid_request", err.to_string()))
            })
            .transpose()?;

        let mut matched_groups: Vec<OneDriveCandidateFolderGroup> = Vec::new();
        for group in report.folder_groups {
            if let Some(ref prefix) = filter_prefix {
                let group_canon = canonicalize_action_path(&group.folder_path).unwrap_or_default();
                let matches = group_canon == *prefix
                    || group_canon
                        .strip_prefix(prefix.as_str())
                        .is_some_and(|rest| rest.starts_with('\\'));
                if !matches {
                    continue;
                }
            }
            if !group.files.is_empty() {
                matched_groups.push(group);
            }
        }

        if matched_groups.is_empty() {
            return Err(CommandError::new(
                "no_dehydratable_candidates",
                if let Some(target) = req.target_path.as_deref().filter(|s| !s.trim().is_empty()) {
                    format!("路径「{target}」下没有符合条件的 OneDrive 本地水合文件可释放")
                } else {
                    format!(
                        "卷 {} 上没有符合条件的 OneDrive 本地水合文件可释放",
                        report.volume
                    )
                },
            ));
        }

        let single_group = matched_groups.len() == 1;
        let mut steps = Vec::with_capacity(matched_groups.len() + 1);
        let mut payloads: BTreeMap<String, PlannedStepPayload> = BTreeMap::new();
        let mut confirm_unpin_step_ids: Vec<String> = Vec::new();
        let mut total_candidate_bytes = 0u64;

        for (idx, group) in matched_groups.into_iter().enumerate() {
            let step_id = format!("onedrive-dehydrate-{}", idx + 1);
            let has_pinned_files = group.pinned_file_count > 0;
            let file_paths: Vec<String> = group.files.iter().map(|f| f.path.clone()).collect();
            let expected_bytes = group.allocated_bytes;
            total_candidate_bytes = total_candidate_bytes.saturating_add(expected_bytes);

            let confirmation_key = if include_pinned && has_pinned_files {
                confirm_unpin_step_ids.push(step_id.clone());
                Some(CONFIRM_UNPIN_ONEDRIVE_FILES.to_string())
            } else {
                None
            };

            let mut params_preview = BTreeMap::new();
            params_preview.insert("folder_path".to_string(), group.folder_path.clone());
            params_preview.insert("sync_root".to_string(), group.sync_root_path.clone());
            params_preview.insert("candidate_files".to_string(), file_paths.len().to_string());
            params_preview.insert("candidate_bytes".to_string(), expected_bytes.to_string());
            params_preview.insert(
                "default_selected_files".to_string(),
                group.default_selected_file_count.to_string(),
            );
            params_preview.insert(
                "pinned_files".to_string(),
                group.pinned_file_count.to_string(),
            );
            params_preview.insert("min_age_days".to_string(), report.min_age_days.to_string());

            steps.push(PlanStep {
                step_id: step_id.clone(),
                label: format!(
                    "官方脱水 OneDrive 目录：{}（{} 个文件）",
                    group.folder_path,
                    file_paths.len()
                ),
                kind: PlanStepKind::DehydrateCloudFiles,
                required: single_group,
                default_enabled: single_group
                    || group.default_selected_file_count > 0
                    || (include_pinned && has_pinned_files),
                critical: false,
                depends_on: Vec::new(),
                reversible: true,
                requires_elevation: false,
                confirmation_key,
                params_preview,
            });

            payloads.insert(
                step_id,
                PlannedStepPayload::OneDriveDehydrate(OneDriveDehydrateStepPayload {
                    folder_path: group.folder_path,
                    sync_root_path: group.sync_root_path,
                    file_paths,
                    include_pinned,
                    has_pinned_files,
                    expected_bytes,
                }),
            );
        }

        steps.push(PlanStep {
            step_id: PLAN_SETTLE_STEP_ID.to_string(),
            label: "刷新本地空间口径并写入不可变审计日志".to_string(),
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

        let mut confirmations = Vec::new();
        if !confirm_unpin_step_ids.is_empty() {
            confirmations.push(PlanConfirmation {
                key: CONFIRM_UNPIN_ONEDRIVE_FILES.to_string(),
                label: "确认取消“始终保留在此设备上”固定标记并仅联机保留这些已同步的 OneDrive 文件"
                    .to_string(),
                required_by_step_ids: confirm_unpin_step_ids,
            });
        }

        let mut warnings = report.warnings;
        warnings.push(
            "OneDrive 官方脱水仅释放本地缓存副本，云端文件与目录元数据完好保留，双击时将自动按需下载；未同步或占用中文件会自动跳过。"
                .to_string(),
        );

        let created_at_ms = current_epoch_ms_desktop();
        let target_identity = req
            .target_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("onedrive:{s}"))
            .unwrap_or_else(|| format!("onedrive:{}", report.volume));

        let mut plan = ActionPlan {
            plan_id: generate_plan_uuid_v4(),
            recipe_kind: RecipeKind::OneDriveDehydrate,
            volume: report.volume,
            scan_generation: report.scan_generation,
            title: "OneDrive 官方释放本地空间（仅联机保留）".to_string(),
            created_at_ms,
            expires_at_ms: created_at_ms.saturating_add(DEFAULT_ACTION_PLAN_TTL_MS),
            requires_elevation: false,
            reversibility: PlanReversibility::Reversible,
            interrupted_entities: Vec::new(),
            warnings,
            confirmations,
            estimated_reclaim: Some(EstimatedReclaimRange {
                min_bytes: 0,
                max_bytes: total_candidate_bytes,
                confidence: EstimateConfidence::Medium,
                basis: "onedrive_hydrated_physical_candidates".to_string(),
            }),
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

/// Testable executor for a `PlanStepKind::DehydrateCloudFiles` step accepting an injected
/// [`CloudFilterRuntime`].
pub(crate) fn execute_onedrive_dehydrate_plan_step_with<C, F>(
    state: &DesktopState,
    step_id: &str,
    payload: &OneDriveDehydrateStepPayload,
    accepted_confirmation_keys: &[String],
    cf_runtime: &C,
    cancel: &CancelToken,
    emit_progress: &F,
) -> OneDriveStepExecutionOutcome
where
    C: CloudFilterRuntime,
    F: Fn(&str, &str, bool, Option<String>),
{
    let confirm_unpin = payload.include_pinned
        && payload.has_pinned_files
        && accepted_confirmation_keys
            .iter()
            .any(|k| k.trim() == CONFIRM_UNPIN_ONEDRIVE_FILES);

    // Belt-and-suspenders guard: never silently unpin pinned OneDrive files.
    if payload.include_pinned && payload.has_pinned_files && !confirm_unpin {
        return OneDriveStepExecutionOutcome {
            receipt: StepReceipt {
                step_id: step_id.to_string(),
                status: StepStatus::Failed,
                summary: "取消固定并脱水 OneDrive 固定文件需要显式二次确认".to_string(),
                error_code: Some("confirmation_required".to_string()),
                detail: Some(format!(
                    "missing required confirmation key '{CONFIRM_UNPIN_ONEDRIVE_FILES}'"
                )),
            },
            mutated_paths: Vec::new(),
            immediate_reclaim_bytes: 0,
            pending_async_bytes: 0,
            delta_unmeasured: false,
            was_cancelled: false,
        };
    }

    let guard = PathGuard::from_user_context(state.user_context())
        .with_onedrive_root(&payload.sync_root_path);
    let mut audit_store = AuditLogStore::open_in_data_dir(state.data_dir()).ok();

    let req = OneDriveDehydrateRequest {
        file_paths: payload.file_paths.iter().map(PathBuf::from).collect(),
        include_pinned: payload.include_pinned,
        confirm_unpin_onedrive_files: confirm_unpin,
    };

    let res = execute_onedrive_dehydrate_with(
        &guard,
        cf_runtime,
        &req,
        audit_store.as_mut(),
        Some(cancel),
        &mut |p| {
            emit_progress(&p.phase, &p.phase_label, p.cancellable, p.current_item);
        },
    );

    match res {
        Ok(report) => {
            let mutated_paths: Vec<String> = report
                .outcomes
                .iter()
                .filter(|o| {
                    matches!(
                        o.status,
                        OneDriveFileOutcomeStatus::Dehydrated
                            | OneDriveFileOutcomeStatus::PendingAsync
                    ) && o.reclaimed_bytes > 0
                })
                .map(|o| o.path.clone())
                .collect();

            let skipped_total = report.skipped_not_in_sync
                + report.skipped_pinned_protected
                + report.skipped_risky_extension
                + report.skipped_encrypted_or_system
                + report.skipped_in_use
                + report.skipped_already_dehydrated
                + report.skipped_guard_blocked
                + report.skipped_unsupported;

            let status = if report.cancelled {
                StepStatus::Cancelled
            } else if (report.failed_files > 0 || report.skipped_guard_blocked > 0)
                && report.dehydrated_files == 0
                && report.pending_async_files == 0
            {
                StepStatus::Failed
            } else if report.failed_files > 0
                || report.skipped_guard_blocked > 0
                || (skipped_total > 0 && report.dehydrated_files + report.pending_async_files > 0)
            {
                StepStatus::Partial
            } else {
                StepStatus::Succeeded
            };

            let mut summary = format!(
                "OneDrive 脱水完成：已实释 {} 个文件（{} 字节）",
                report.dehydrated_files, report.reclaimed_bytes
            );
            if report.pending_async_bytes > 0 {
                summary.push_str(&format!(
                    "；待后台异步释放 {} 个文件（{} 字节）",
                    report.pending_async_files, report.pending_async_bytes
                ));
            }
            if skipped_total > 0 {
                summary.push_str(&format!("；安全跳过 {skipped_total} 个文件"));
            }
            if report.failed_files > 0 {
                summary.push_str(&format!("；失败 {} 个文件", report.failed_files));
            }

            let detail = if report.pending_async_bytes > 0 {
                Some(ONEDRIVE_PENDING_ASYNC_NOTICE.to_string())
            } else {
                report.user_notice
            };

            OneDriveStepExecutionOutcome {
                receipt: StepReceipt {
                    step_id: step_id.to_string(),
                    status,
                    summary,
                    error_code: if status == StepStatus::Failed {
                        Some("onedrive_dehydrate_failed".to_string())
                    } else if report.cancelled {
                        Some("operation_cancelled".to_string())
                    } else {
                        None
                    },
                    detail,
                },
                mutated_paths,
                immediate_reclaim_bytes: report.reclaimed_bytes,
                pending_async_bytes: report.pending_async_bytes,
                delta_unmeasured: false,
                was_cancelled: report.cancelled,
            }
        }
        Err(err) => {
            let was_cancelled = matches!(err, core_actions::ActionError::Cancelled { .. });
            OneDriveStepExecutionOutcome {
                receipt: StepReceipt {
                    step_id: step_id.to_string(),
                    status: if was_cancelled {
                        StepStatus::Cancelled
                    } else {
                        StepStatus::Failed
                    },
                    summary: format!("OneDrive 脱水失败：{}", err),
                    error_code: Some(err.code().to_string()),
                    detail: Some(err.to_string()),
                },
                mutated_paths: Vec::new(),
                immediate_reclaim_bytes: 0,
                pending_async_bytes: 0,
                delta_unmeasured: false,
                was_cancelled,
            }
        }
    }
}

/// Pure in-memory traversal locating each active OneDrive sync root inside `tree` via
/// [`DirectoryTree::find_by_path`] and extracting file snapshots beneath it without touching disk.
///
/// Enforces:
/// - Deduplication by `NodeId` when multiple sync roots overlap.
/// - Refusal to descend into name-surrogate reparse directories (Junction / Symlink) to prevent
///   sync-root escape.
/// - Filtering of user-ignored files and directories (`is_path_ignored`).
pub(crate) fn collect_tree_files_under_active_sync_roots(
    tree: &DirectoryTree,
    sync_roots: &[OneDriveSyncRootInfo],
    ignored_paths: &[IgnoredPathEntry],
) -> (usize, Vec<OneDriveTreeFileInput>, usize, usize) {
    let mut visited_nodes: HashSet<NodeId> = HashSet::new();
    let mut files: Vec<OneDriveTreeFileInput> = Vec::new();
    let mut active_roots_on_volume = 0usize;
    let mut skipped_ignored_files = 0usize;
    let mut skipped_surrogate_dirs = 0usize;

    for root in sync_roots.iter().filter(|r| r.is_active_cloud_sync_root) {
        let Some(root_node_id) = tree.find_by_path(&root.path) else {
            continue;
        };
        if has_name_surrogate_ancestor_or_self(tree, root_node_id) {
            skipped_surrogate_dirs = skipped_surrogate_dirs.saturating_add(1);
            continue;
        }
        active_roots_on_volume = active_roots_on_volume.saturating_add(1);

        let root_full_path = tree.full_path(root_node_id);
        let mut stack: Vec<(NodeId, String)> = vec![(root_node_id, root_full_path)];

        while let Some((dir_id, dir_path)) = stack.pop() {
            if !visited_nodes.insert(dir_id) {
                continue;
            }
            if is_path_ignored(&dir_path, ignored_paths) {
                continue;
            }

            for child_id in tree.children(dir_id) {
                let Some(child) = tree.get(child_id) else {
                    continue;
                };
                if child.is_meta {
                    continue;
                }
                let child_path = join_windows_child(&dir_path, &child.name);

                if child.is_dir {
                    if child.is_reparse_point
                        && child.reparse_tag.is_some_and(is_name_surrogate_reparse_tag)
                    {
                        skipped_surrogate_dirs = skipped_surrogate_dirs.saturating_add(1);
                        continue;
                    }
                    if is_path_ignored(&child_path, ignored_paths) {
                        continue;
                    }
                    stack.push((child_id, child_path));
                } else {
                    if !visited_nodes.insert(child_id) {
                        continue;
                    }
                    if is_path_ignored(&child_path, ignored_paths) {
                        skipped_ignored_files = skipped_ignored_files.saturating_add(1);
                        continue;
                    }
                    files.push(OneDriveTreeFileInput {
                        path: child_path,
                        parent_dir: dir_path.clone(),
                        own_allocated_bytes: child.own_allocated_bytes,
                        logical_bytes: child.logical_bytes,
                        modified_time_ms: child.modified_time_ms,
                        file_attributes: child.file_attributes,
                        is_cloud_placeholder: child.is_cloud_placeholder,
                        is_reparse_point: child.is_reparse_point,
                        reparse_tag: child.reparse_tag,
                        is_hardlink_duplicate: child.is_hardlink_duplicate,
                    });
                }
            }
        }
    }

    (
        active_roots_on_volume,
        files,
        skipped_ignored_files,
        skipped_surrogate_dirs,
    )
}

fn has_name_surrogate_ancestor_or_self(tree: &DirectoryTree, start: NodeId) -> bool {
    let mut cursor = Some(start);
    let mut steps = 0usize;
    let limit = tree.len();
    while let Some(id) = cursor {
        if steps >= limit {
            break;
        }
        steps += 1;
        let Some(node) = tree.get(id) else {
            break;
        };
        if node.is_reparse_point && node.reparse_tag.is_some_and(is_name_surrogate_reparse_tag) {
            return true;
        }
        cursor = node.parent;
    }
    false
}

fn join_windows_child(parent: &str, name: &str) -> String {
    if parent.ends_with('\\') {
        format!("{parent}{name}")
    } else {
        format!("{parent}\\{name}")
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
        OneDriveAccountKind, ONEDRIVE_WIN_ATTR_PINNED, ONEDRIVE_WIN_ATTR_REPARSE_POINT,
    };
    use core_mft::{
        build_tree_from_mft, DataStream, DirectoryTree, FileNameAttr, FileNameNamespace,
        FileReference, MftRecord, FILE_ATTR_DIRECTORY, FILE_ATTR_RECALL_ON_DATA_ACCESS,
        FRN_ROOT_DIR, IO_REPARSE_TAG_CLOUD, IO_REPARSE_TAG_MOUNT_POINT,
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
    use crate::explorer::build_classification_indices;
    use crate::state::{build_dir_hash_index, CachedVolumeScan};

    const FILETIME_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;

    fn unix_ms_to_filetime(ms: i64) -> u64 {
        FILETIME_UNIX_EPOCH_TICKS + (ms.max(0) as u64) * 10_000
    }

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
                "OneDrive discovery must never invoke PrivilegedBackend",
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
                "OneDrive discovery must never invoke PrivilegedBackend",
            ))
        }

        fn collect_software_inventory(
            &self,
            _user_ctx: &UserContext,
        ) -> Result<InstalledSoftwareInventoryPayload, IpcError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(IpcError::new(
                IpcErrorCode::InternalError,
                "OneDrive discovery must never invoke PrivilegedBackend",
            ))
        }

        fn shutdown(&self) -> Result<(), IpcError> {
            Ok(())
        }
    }

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("dp_desktop_e52a_{tag}_{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::canonicalize(&dir)
            .ok()
            .and_then(|p| {
                p.to_str()
                    .map(|s| PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(s)))
            })
            .unwrap_or(dir)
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

    fn mk_dir_record(frn: u64, parent_frn: u64, name: &str, reparse_tag: Option<u32>) -> MftRecord {
        let attrs = if reparse_tag.is_some() {
            FILE_ATTR_DIRECTORY | ONEDRIVE_WIN_ATTR_REPARSE_POINT
        } else {
            FILE_ATTR_DIRECTORY
        };
        MftRecord {
            frn,
            sequence_number: 1,
            is_directory: true,
            is_meta: false,
            file_attributes: attrs,
            created_time: 0,
            modified_time: 0,
            hard_link_count: 1,
            reparse_tag,
            names: vec![FileNameAttr {
                parent_ref: FileReference::from_parts(parent_frn, 1),
                created_time: 0,
                modified_time: 0,
                mft_modified_time: 0,
                accessed_time: 0,
                allocated_size: 0,
                real_size: 0,
                flags: attrs,
                reparse_value: reparse_tag.unwrap_or(0),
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

    fn mk_file_record(
        frn: u64,
        parent_frn: u64,
        name: &str,
        alloc: u64,
        mtime_ms: i64,
        attrs: u32,
        reparse_tag: Option<u32>,
    ) -> MftRecord {
        let ft = unix_ms_to_filetime(mtime_ms);
        MftRecord {
            frn,
            sequence_number: 1,
            is_directory: false,
            is_meta: false,
            file_attributes: attrs,
            created_time: ft,
            modified_time: ft,
            hard_link_count: 1,
            reparse_tag,
            names: vec![FileNameAttr {
                parent_ref: FileReference::from_parts(parent_frn, 1),
                created_time: ft,
                modified_time: ft,
                mft_modified_time: ft,
                accessed_time: ft,
                allocated_size: alloc,
                real_size: alloc,
                flags: attrs,
                reparse_value: reparse_tag.unwrap_or(0),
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

    fn seed_tree(state: &DesktopState, tree: DirectoryTree, generation: u64) {
        let dir_hash_index = build_dir_hash_index(&tree);
        let engine = state.rule_engine().read().unwrap();
        let cls = engine.classify_tree_with_inventory(
            &tree,
            &InstalledSoftwareInventory::default(),
            &OrphanConfig::default(),
        );
        let indices = build_classification_indices(&tree, &cls, &engine);
        drop(engine);

        let initial_alloc = tree.stats().file_allocated;
        state.cached_scans().write().unwrap().insert(
            "C:".to_string(),
            CachedVolumeScan {
                summary: VolumeSummary {
                    volume: "C:".to_string(),
                    label: Some("System".to_string()),
                    filesystem: Some("NTFS".to_string()),
                    scan_mode: ScanMode::MftRaw,
                    total_capacity: 500 * 1024 * 1024 * 1024,
                    total_used: initial_alloc + 100_000,
                    free_bytes: 500 * 1024 * 1024 * 1024 - (initial_alloc + 100_000),
                    file_allocated: initial_alloc,
                    ghost_bytes: 100_000,
                    meta_file_bytes: 0,
                    total_files: tree.stats().total_files,
                    total_dirs: tree.stats().total_dirs,
                    scanned_at: 1_750_000_000_000,
                    scan_duration_ms: 12,
                    ghost_breakdown: GhostBreakdown::from_ghost_and_vss(100_000, None),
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
                scan_generation: generation,
            },
        );
    }

    #[test]
    fn desktop_discover_onedrive_uses_memory_tree_only_respects_ignores_and_never_calls_backend() {
        let sandbox = unique_temp_dir("discover_ok");
        let backend = Arc::new(PanicOnCallBackend::new());
        let state = build_state(&sandbox, backend.clone());

        let now_ms = 1_750_000_000_000i64;
        let old_ms = now_ms - 30 * 86_400_000;
        let recent_ms = now_ms - 3 * 86_400_000;

        let records = vec![
            mk_dir_record(100, FRN_ROOT_DIR, "Users", None),
            mk_dir_record(101, 100, "Alice", None),
            mk_dir_record(102, 101, "OneDrive", Some(IO_REPARSE_TAG_CLOUD)),
            mk_dir_record(103, 102, "Videos", None),
            mk_dir_record(104, 102, "Docs", None),
            // Hydrated cold video -> default selected
            mk_file_record(
                201,
                103,
                "trip.mp4",
                120 * 1024 * 1024,
                old_ms,
                ONEDRIVE_WIN_ATTR_REPARSE_POINT,
                Some(IO_REPARSE_TAG_CLOUD),
            ),
            // Hydrated recent file -> candidate, default_selected = false
            mk_file_record(
                202,
                103,
                "draft.mp4",
                20 * 1024 * 1024,
                recent_ms,
                ONEDRIVE_WIN_ATTR_REPARSE_POINT,
                Some(IO_REPARSE_TAG_CLOUD),
            ),
            // Pinned file -> protected by default
            mk_file_record(
                203,
                104,
                "pinned.pdf",
                45 * 1024 * 1024,
                old_ms,
                ONEDRIVE_WIN_ATTR_REPARSE_POINT | ONEDRIVE_WIN_ATTR_PINNED,
                Some(IO_REPARSE_TAG_CLOUD),
            ),
            // Cloud placeholder (already online-only) -> skipped
            mk_file_record(
                204,
                104,
                "cloud_only.mkv",
                90 * 1024 * 1024,
                old_ms,
                ONEDRIVE_WIN_ATTR_REPARSE_POINT | FILE_ATTR_RECALL_ON_DATA_ACCESS,
                Some(IO_REPARSE_TAG_CLOUD),
            ),
            // Ignored file -> skipped by desktop ignore list
            mk_file_record(
                205,
                104,
                "keep_local.zip",
                80 * 1024 * 1024,
                old_ms,
                ONEDRIVE_WIN_ATTR_REPARSE_POINT,
                Some(IO_REPARSE_TAG_CLOUD),
            ),
            // Name-surrogate junction directory inside OneDrive -> must NOT descend!
            mk_dir_record(
                105,
                102,
                "ExternalJunction",
                Some(IO_REPARSE_TAG_MOUNT_POINT),
            ),
            mk_file_record(
                206,
                105,
                "escaped.iso",
                500 * 1024 * 1024,
                old_ms,
                0x20,
                None,
            ),
        ];

        let tree = build_tree_from_mft("C:", &records).unwrap();
        seed_tree(&state, tree, 9);

        state
            .add_ignored_path(r"C:\Users\Alice\OneDrive\Docs\keep_local.zip", Some("user"))
            .unwrap();

        let sync_roots = vec![OneDriveSyncRootInfo {
            path: r"C:\Users\Alice\OneDrive".to_string(),
            canonical_path: r"c:\users\alice\onedrive".to_string(),
            account_kind: OneDriveAccountKind::Personal,
            label: "OneDrive".to_string(),
            source: "registry_hkcu".to_string(),
            is_active_cloud_sync_root: true,
            sync_root_file_id: Some(777),
            provider_name: Some("OneDrive".to_string()),
        }];

        let report = state
            .discover_onedrive_dehydrate_candidates_with(
                &DiscoverOneDriveCandidatesRequest {
                    volume: "C:".to_string(),
                    min_file_bytes: None,
                    min_age_days: None,
                    include_pinned: Some(false),
                },
                &sync_roots,
                Some(now_ms),
            )
            .unwrap();

        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
        assert_eq!(report.volume, "C:");
        assert_eq!(report.scan_generation, 9);
        assert_eq!(report.active_roots_on_volume, 1);
        assert_eq!(report.total_candidate_files, 2);
        assert_eq!(report.total_candidate_bytes, 140 * 1024 * 1024);
        assert_eq!(report.default_selected_files, 1);
        assert_eq!(report.default_selected_bytes, 120 * 1024 * 1024);
        assert_eq!(report.pinned_files, 1);
        assert_eq!(report.pinned_bytes, 45 * 1024 * 1024);
        assert_eq!(report.skipped_ignored_files, 1);
        assert_eq!(report.skipped_cloud_placeholder, 1);
        assert_eq!(report.skipped_reparse_surrogate, 1);
        assert!(!report.warnings.is_empty());

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn desktop_discover_onedrive_returns_not_scanned_for_unscanned_volume() {
        let sandbox = unique_temp_dir("not_scanned");
        let backend = Arc::new(PanicOnCallBackend::new());
        let state = build_state(&sandbox, backend.clone());

        let err = state
            .discover_onedrive_dehydrate_candidates_with(
                &DiscoverOneDriveCandidatesRequest {
                    volume: "C:".to_string(),
                    ..Default::default()
                },
                &[],
                None,
            )
            .unwrap_err();
        assert_eq!(err.code, "not_scanned");
        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn onedrive_dehydrate_action_plan_reclaims_sync_separates_pending_async_and_enforces_unpin_confirm(
    ) {
        use core_actions::{
            CfPinState, CfRuntimeError, KnownFolderDeps, KnownFolderTargetPolicy,
            MockCfFileBehavior, MockCloudFilterRuntime, MockKnownFolderRuntime, MockLockInspector,
            MockVolumeProbe, QuarantineConfig, QuarantineManager, VolumeCandidate,
        };

        use crate::actions::{ExecuteSoftwarePlanRequest, PlanOverallStatus, V17PlanRuntimes};
        use crate::docker_wsl::WindowsDockerWslStepRuntime;

        let sandbox = unique_temp_dir("plan_e2e");
        let backend = Arc::new(PanicOnCallBackend::new());
        // Anchor UserContext to `sandbox` itself so `sandbox\OneDrive\...` resides strictly inside
        // the current user's profile and satisfies `PathGuard` ActionKind::Dehydrate cross-user checks.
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
        let local_app_data = sandbox.join("AppData").join("Local");
        std::fs::create_dir_all(&local_app_data).unwrap();
        let user_ctx = UserContext {
            user_sid: "S-1-5-21-1000-2000-3000-1001".to_string(),
            user_profile: sandbox.display().to_string(),
            local_app_data: local_app_data.display().to_string(),
            username: Some("Alice".to_string()),
            user_env_overrides: BTreeMap::new(),
        };
        let env = EnvContext::from_user_context(
            &user_ctx.user_profile,
            Some(&user_ctx.local_app_data),
            &user_ctx.user_env_overrides,
        );
        let state = DesktopState::initialize_with(
            "0.1.0-test".to_string(),
            data_dir,
            &repo_rules,
            env,
            user_ctx,
            false,
            backend.clone(),
        )
        .unwrap();

        let now_ms = 1_750_000_000_000i64;
        let old_ms = now_ms - 30 * 86_400_000;

        let sync_root = sandbox.join("OneDrive");
        let videos_dir = sync_root.join("Videos");
        std::fs::create_dir_all(&videos_dir).unwrap();
        let sync_file = videos_dir.join("holiday.mp4");
        let async_file = videos_dir.join("archive.mp4");
        let pinned_file = videos_dir.join("pinned.pdf");
        std::fs::write(&sync_file, vec![b'S'; 4096]).unwrap();
        std::fs::write(&async_file, vec![b'A'; 4096]).unwrap();
        std::fs::write(&pinned_file, vec![b'P'; 4096]).unwrap();

        let drive_letter = sandbox
            .display()
            .to_string()
            .chars()
            .next()
            .unwrap()
            .to_ascii_uppercase();
        let vol = format!("{drive_letter}:");

        // Build in-memory tree matching the real sandbox paths so `reconcile_cached_scan_after_mutation`
        // and `discover_onedrive_dehydrate_candidates` operate over consistent paths.
        let mut records = Vec::new();
        let mut next_frn = 100u64;
        let mut parent_frn = FRN_ROOT_DIR;
        let rel_components: Vec<String> = videos_dir
            .components()
            .filter_map(|c| match c {
                std::path::Component::Normal(s) => Some(s.to_string_lossy().to_string()),
                _ => None,
            })
            .collect();
        for comp in &rel_components {
            let tag = if comp == "OneDrive" {
                Some(IO_REPARSE_TAG_CLOUD)
            } else {
                None
            };
            records.push(mk_dir_record(next_frn, parent_frn, comp, tag));
            parent_frn = next_frn;
            next_frn += 1;
        }
        let videos_frn = parent_frn;
        records.push(mk_file_record(
            next_frn,
            videos_frn,
            "holiday.mp4",
            120 * 1024 * 1024,
            old_ms,
            ONEDRIVE_WIN_ATTR_REPARSE_POINT,
            Some(IO_REPARSE_TAG_CLOUD),
        ));
        records.push(mk_file_record(
            next_frn + 1,
            videos_frn,
            "archive.mp4",
            50 * 1024 * 1024,
            old_ms,
            ONEDRIVE_WIN_ATTR_REPARSE_POINT,
            Some(IO_REPARSE_TAG_CLOUD),
        ));
        records.push(mk_file_record(
            next_frn + 2,
            videos_frn,
            "pinned.pdf",
            30 * 1024 * 1024,
            old_ms,
            ONEDRIVE_WIN_ATTR_REPARSE_POINT | ONEDRIVE_WIN_ATTR_PINNED,
            Some(IO_REPARSE_TAG_CLOUD),
        ));

        let tree = build_tree_from_mft(&vol, &records).unwrap();
        {
            let dir_hash_index = build_dir_hash_index(&tree);
            let engine = state.rule_engine().read().unwrap();
            let cls = engine.classify_tree_with_inventory(
                &tree,
                &InstalledSoftwareInventory::default(),
                &OrphanConfig::default(),
            );
            let indices = build_classification_indices(&tree, &cls, &engine);
            drop(engine);
            let initial_alloc = tree.stats().file_allocated;
            state.cached_scans().write().unwrap().insert(
                vol.clone(),
                CachedVolumeScan {
                    summary: VolumeSummary {
                        volume: vol.clone(),
                        label: Some("Data".to_string()),
                        filesystem: Some("NTFS".to_string()),
                        scan_mode: ScanMode::MftRaw,
                        total_capacity: 500 * 1024 * 1024 * 1024,
                        total_used: initial_alloc,
                        free_bytes: 500 * 1024 * 1024 * 1024 - initial_alloc,
                        file_allocated: initial_alloc,
                        ghost_bytes: 0,
                        meta_file_bytes: 0,
                        total_files: tree.stats().total_files,
                        total_dirs: tree.stats().total_dirs,
                        scanned_at: now_ms,
                        scan_duration_ms: 10,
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
                    scan_generation: 3,
                },
            );
        }

        let sync_roots = vec![OneDriveSyncRootInfo {
            path: sync_root.display().to_string(),
            canonical_path: canonicalize_action_path(&sync_root.display().to_string()).unwrap(),
            account_kind: OneDriveAccountKind::Personal,
            label: "OneDrive".to_string(),
            source: "registry_hkcu".to_string(),
            is_active_cloud_sync_root: true,
            sync_root_file_id: Some(901),
            provider_name: Some("OneDrive".to_string()),
        }];

        // Configure MockCloudFilterRuntime: holiday.mp4 reclaims 120 MiB immediately,
        // archive.mp4 stays 50 MiB pending async, pinned.pdf reclaims 30 MiB when unpinned.
        let cf_rt =
            MockCloudFilterRuntime::new().add_sync_root(sync_root.display().to_string(), 901);
        cf_rt.insert_file(
            &sync_file,
            MockCfFileBehavior::hydrated_in_sync(120 * 1024 * 1024),
        );
        let mut async_behavior = MockCfFileBehavior::hydrated_in_sync(50 * 1024 * 1024);
        async_behavior.physical_bytes_after = 50 * 1024 * 1024;
        async_behavior.dehydrate_error = Some(CfRuntimeError::DehydrationDisallowed(
            "deferred to background".to_string(),
        ));
        cf_rt.insert_file(&async_file, async_behavior);
        let mut pinned_behavior = MockCfFileBehavior::hydrated_in_sync(30 * 1024 * 1024);
        pinned_behavior.file_attributes |= ONEDRIVE_WIN_ATTR_PINNED;
        pinned_behavior.basic_info.pin_state = CfPinState::Pinned;
        cf_rt.insert_file(&pinned_file, pinned_behavior);

        let mut opts = BTreeMap::new();
        opts.insert("include_pinned".to_string(), serde_json::json!(true));
        let plan = state
            .preview_onedrive_dehydrate_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::OneDriveDehydrate,
                    volume: vol.clone(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: None,
                    options: opts,
                },
                &sync_roots,
                Some(now_ms),
            )
            .unwrap();

        assert!(!plan.requires_elevation);
        assert_eq!(plan.recipe_kind, RecipeKind::OneDriveDehydrate);
        assert!(plan
            .confirmations
            .iter()
            .any(|c| c.key == CONFIRM_UNPIN_ONEDRIVE_FILES));

        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();
        let vp = MockVolumeProbe::new(vec![VolumeCandidate {
            drive: vol.clone(),
            available_bytes: 100 * 1024 * 1024 * 1024,
            is_fixed: true,
            quarantine_root_override: None,
        }]);
        let q_mgr = QuarantineManager::new(&guard, &rm, &vp, QuarantineConfig::default());
        let kf_rt = MockKnownFolderRuntime::new();
        let kf_policy = KnownFolderTargetPolicy::default();
        let kf_deps = KnownFolderDeps {
            guard: &guard,
            runtime: &kf_rt,
            lock_inspector: &rm,
            vol_probe: &vp,
            policy: &kf_policy,
        };
        let docker_rt = WindowsDockerWslStepRuntime;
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
            kf_deps: &kf_deps,
            config_relocate_runtime: &cfg_rt,
            im_archive_runtime: &im_rt,
        };

        // Without accepting `confirm_unpin_onedrive_files`, execution MUST be blocked!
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

        // Now accept `confirm_unpin_onedrive_files` and execute!
        let receipt = state
            .execute_software_plan_with_v17_runtimes(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan.plan_id.clone(),
                    selected_optional_step_ids: Vec::new(),
                    accepted_confirmation_keys: vec![CONFIRM_UNPIN_ONEDRIVE_FILES.to_string()],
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
        // 120 MiB + 30 MiB immediately reclaimed -> negative target_physical_delta
        assert_eq!(
            receipt.space_delta.target_physical_delta.bytes,
            Some(-((150 * 1024 * 1024) as i64))
        );
        // 50 MiB deferred async stays strictly in pending_async_bytes!
        assert_eq!(receipt.space_delta.pending_async_bytes, 50 * 1024 * 1024);
        assert!(receipt
            .space_delta
            .target_physical_delta
            .note
            .as_deref()
            .is_some_and(|n| n.contains(ONEDRIVE_PENDING_ASYNC_NOTICE)));
        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);

        let _ = std::fs::remove_dir_all(&sandbox);
    }
}
