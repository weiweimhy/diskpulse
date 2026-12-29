//! Desktop-side three-stage duplicate file discovery and strictly quarantine-only,
//! primary-retaining reclamation (`E6.3b`, Spec 10 §5 & §9.1).
//!
//! Capabilities & hard safety invariants:
//! - Runs strictly in the normal-privilege UI process (`diskpulse.exe`).
//! - `discover_duplicate_files`: invokes [`core_rules::discover_duplicate_files_with_reader`] over
//!   the already-scanned in-memory `DirectoryTree`, streams throttled `OperationProgressEventDto`
//!   (`operation_kind = "discover_duplicates"`) over `OPERATION_PROGRESS_EVENT`, binds cooperative
//!   cancellation to the existing `cancel_operation(task_id)` registry, and caches the verified
//!   report bound to `(discovery_id, volume, scan_generation)`.
//! - `RecipeKind::DuplicateQuarantine` / `PlanStepKind::QuarantineDuplicatesVerified`:
//!   1. **Zero DirectDelete / Zero Hardlink Merge**: hard-rejects `DirectDelete` with
//!      `direct_delete_not_allowed` and any hard-link merge option with `hardlink_merge_not_allowed`.
//!   2. **Primary-Never-Lost Iron Law**: enforces [`core_rules::validate_duplicate_selection`]
//!      during `preview_software_plan` AND re-verifies per-group primary retention right before
//!      executing `execute_software_plan`, returning `duplicate_group_no_primary_retained` whenever
//!      any group would leave `< 1` surviving primary copy.
//!   3. **Pre-Quarantine Live Primary Verification**: before moving each duplicate copy, calls
//!      [`core_rules::verify_primary_and_target_with_reader`] to confirm the group's retained
//!      primary still exists, is not a cloud placeholder/reparse point, is NOT hard-linked to the
//!      target `(volume_serial, file_id)`, and matches its preflight size, `mtime`, and `SHA-256`;
//!      any mismatch poisons the group for the rest of the plan and skips with
//!      `skipped_primary_changed`.
//!   4. **Dual-Mode Honest Quarantine Only**: moves verified non-primary duplicates strictly via
//!      `QuarantineManager` (7-day exact restore, cross-drive immediate reclaim vs same-drive
//!      0 B staging), reconciles the in-memory `DirectoryTree`, and records
//!      `AuditActionType::DuplicateQuarantine`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

use core_actions::{
    is_permission_denied_action_error, path_requires_elevation_for_mutation, LockCheckOptions,
    LockInspector, PathGuard, QuarantineManager, QuarantineModePolicy, QuarantineStore,
    VolumeProbe,
};
use core_protocol::{normalize_path_for_hash, normalize_volume, CancelToken};
use core_rules::{
    apply_retention_policy_to_report, discover_duplicate_files_with_reader,
    validate_duplicate_selection, verify_primary_and_target_with_reader, DuplicateDiscoveryConfig,
    DuplicateDiscoveryError, DuplicateDiscoveryReport, DuplicateDiscoveryStats,
    DuplicateDispositionMode, DuplicateFileReader, DuplicateGroup, DuplicatePreQuarantineCheck,
    DuplicateRetentionPolicy, OsDuplicateFileReader, DEFAULT_DUPLICATE_MAX_GROUPS,
    DEFAULT_DUPLICATE_MIN_FILE_BYTES, DUPLICATE_HARDLINK_MERGE_ALLOWED,
    ERR_DUPLICATE_GROUP_NO_PRIMARY_RETAINED,
};
use serde::{Deserialize, Serialize};

use crate::actions::{
    compute_action_plan_fingerprint, current_epoch_ms_desktop, extract_drive_upper,
    format_bytes_rust, generate_plan_uuid_v4, ActionPlan, BatchCleanMode, CachedActionPlan,
    PlanLifecycleState, PlanReversibility, PlanStep, PlanStepKind, PlannedStepPayload,
    PreviewSoftwarePlanRequest, QuarantineStepArgs, SafeCacheStepOutcome, StepReceipt, StepStatus,
    DEFAULT_ACTION_PLAN_TTL_MS, PLAN_SETTLE_STEP_ID,
};
use crate::dto::{
    find_ignored_descendants, is_path_ignored, CommandError, EstimateConfidence,
    EstimatedReclaimRange, OperationProgressEventDto, ProgressThrottler, RecipeKind,
};
use crate::state::DesktopState;

/// Maximum cached duplicate discovery reports retained in memory across volumes/sessions.
const MAX_CACHED_DUPLICATE_REPORTS: usize = 16;

// ============================================================================
// IPC Request / Response DTOs (Spec 10 §5 & §9.1)
// ============================================================================

/// Request payload for `discover_duplicate_files` (Spec 10 §5.1 & §9.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoverDuplicateFilesRequest {
    pub volume: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_file_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_groups: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_policy: Option<DuplicateRetentionPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
}

/// Complete report returned by `discover_duplicate_files` (Spec 10 §5.1–§5.2 & §9.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateDiscoveryReportDto {
    pub discovery_id: String,
    pub volume: String,
    pub scan_generation: u64,
    pub scope_path: String,
    pub effective_min_file_bytes: u64,
    pub effective_max_groups: usize,
    pub retention_policy: DuplicateRetentionPolicy,
    pub disposition_mode: DuplicateDispositionMode,
    /// Always `false` (Spec 10 §5.2 & §10: DiskPulse never auto-merges duplicates via hard links).
    pub hardlink_merge_allowed: bool,
    pub total_groups_found: usize,
    pub truncated_groups_count: usize,
    pub total_wasted_physical_bytes: u64,
    pub returned_wasted_physical_bytes: u64,
    pub selected_reclaimable_bytes: u64,
    pub stats: DuplicateDiscoveryStats,
    pub groups: Vec<DuplicateGroup>,
}

/// In-memory cached duplicate discovery result bound to `(volume, scan_generation)`.
#[derive(Debug, Clone)]
pub(crate) struct CachedDuplicateDiscovery {
    pub discovery_id: String,
    pub volume: String,
    pub scan_generation: u64,
    pub created_at_ms: i64,
    pub report: DuplicateDiscoveryReport,
}

/// Backend-authoritative step payload for `RecipeKind::DuplicateQuarantine`.
///
/// Intentionally omits `clean_mode` and any hardlink-merge toggle: duplicate reclamation is 100%
/// dual-mode honest quarantine ONLY and MUST retain `>= 1` live verified primary copy per group
/// (Spec 10 §5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct DuplicateQuarantineStepPayload {
    pub discovery_id: String,
    pub group_id: String,
    pub sha256: String,
    pub logical_bytes: u64,
    pub group_member_count: usize,
    pub retained_primary_path: String,
    pub retained_primary_norm_path: String,
    pub retained_primary_mtime_ms: i64,
    pub full_path: String,
    pub normalized_path: String,
    pub identity: String,
    pub quarantine_policy: QuarantineModePolicy,
    pub expected_bytes: u64,
}

// ============================================================================
// DesktopState Implementation
// ============================================================================

impl DesktopState {
    /// Runs three-stage duplicate discovery on an already-scanned volume (without progress callback).
    pub fn discover_duplicate_files(
        &self,
        req: &DiscoverDuplicateFilesRequest,
    ) -> Result<DuplicateDiscoveryReportDto, CommandError> {
        self.discover_duplicate_files_with_progress(req, |_| {})
    }

    /// Runs three-stage duplicate discovery while streaming throttled [`OperationProgressEventDto`]
    /// updates (`operation_kind = "discover_duplicates"`) and supporting `cancel_operation(task_id)`.
    pub fn discover_duplicate_files_with_progress<F>(
        &self,
        req: &DiscoverDuplicateFilesRequest,
        on_progress: F,
    ) -> Result<DuplicateDiscoveryReportDto, CommandError>
    where
        F: FnMut(OperationProgressEventDto),
    {
        let reader = OsDuplicateFileReader;
        self.discover_duplicate_files_with_progress_and_reader(req, &reader, on_progress)
    }

    /// Testable entry point accepting an injectable [`DuplicateFileReader`].
    pub(crate) fn discover_duplicate_files_with_progress_and_reader<R, F>(
        &self,
        req: &DiscoverDuplicateFilesRequest,
        reader: &R,
        mut on_progress: F,
    ) -> Result<DuplicateDiscoveryReportDto, CommandError>
    where
        R: DuplicateFileReader + ?Sized,
        F: FnMut(OperationProgressEventDto),
    {
        let canonical_vol = normalize_volume(&req.volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;

        let trimmed_scope = req
            .scope_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        if let Some(ref scope) = trimmed_scope {
            let Some(scope_drive) = extract_drive_upper(scope) else {
                return Err(CommandError::new(
                    "invalid_request",
                    format!("重复文件扫描范围路径「{scope}」缺少有效的本地盘符"),
                ));
            };
            if !scope_drive.eq_ignore_ascii_case(&canonical_vol) {
                return Err(CommandError::new(
                    "cross_volume_not_allowed",
                    format!(
                        "扫描范围路径「{scope}」位于 {scope_drive}，与目标卷 {canonical_vol} 不一致"
                    ),
                ));
            }
        }

        let (resolved_task_id, cancel, _task_guard) =
            self.register_active_task(req.task_id.as_deref(), "duplicate-discover")?;

        let target_label = trimmed_scope
            .clone()
            .unwrap_or_else(|| format!("{canonical_vol}\\"));
        let mut throttler = ProgressThrottler::new();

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
                operation_kind: "discover_duplicates".to_string(),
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

        // Snapshot config and rule engine BEFORE taking `cached_scans` read lock (no nested locks).
        let ignored_paths: Vec<String> = self
            .ignored_paths_snapshot()
            .into_iter()
            .map(|e| e.display_path)
            .collect();
        let (env, blacklist) = {
            let engine = self
                .rule_engine()
                .read()
                .map_err(|_| CommandError::new("internal_error", "rule_engine lock poisoned"))?;
            (engine.env().clone(), engine.blacklist().clone())
        };

        let discovery_config = DuplicateDiscoveryConfig {
            scope_path: trimmed_scope,
            min_file_bytes: req
                .min_file_bytes
                .unwrap_or(DEFAULT_DUPLICATE_MIN_FILE_BYTES),
            max_groups: req.max_groups.unwrap_or(DEFAULT_DUPLICATE_MAX_GROUPS),
            retention_policy: req
                .retention_policy
                .unwrap_or(DuplicateRetentionPolicy::KeepOldest),
            ignored_paths,
            volume_serial: None,
        };

        let run_result: Result<(u64, DuplicateDiscoveryReport), CommandError> = {
            let scans = self
                .cached_scans()
                .read()
                .map_err(|_| CommandError::new("internal_error", "cached_scans lock poisoned"))?;
            if let Some(cached) = scans.get(&canonical_vol) {
                let scan_generation = cached.scan_generation;
                let mut on_core_progress = |prog: core_rules::DuplicateDiscoveryProgress| {
                    let ipc_ev = prog.to_ipc_progress_event();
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
                };
                discover_duplicate_files_with_reader(
                    &cached.tree,
                    &env,
                    &blacklist,
                    &discovery_config,
                    reader,
                    Some(&cancel),
                    &mut on_core_progress,
                )
                .map(|report| (scan_generation, report))
                .map_err(|err| match err {
                    DuplicateDiscoveryError::Cancelled => {
                        CommandError::new("operation_cancelled", "重复文件发现已安全取消")
                    }
                    DuplicateDiscoveryError::ScopeNotFound { scope_path } => CommandError::new(
                        "scope_not_found",
                        format!(
                            "未在卷 {canonical_vol} 的已扫描目录树中找到范围目录「{scope_path}」"
                        ),
                    ),
                })
            } else {
                Err(CommandError::new(
                    "not_scanned",
                    format!("卷 {canonical_vol} 尚未在当前会话扫描，请先执行扫描后再发现重复文件"),
                ))
            }
        };

        match run_result {
            Ok((scan_generation, report)) => {
                let discovery_id = format!("dupdisc-{}", generate_plan_uuid_v4());
                let dto = DuplicateDiscoveryReportDto {
                    discovery_id: discovery_id.clone(),
                    volume: report.volume.clone(),
                    scan_generation,
                    scope_path: report.scope_path.clone(),
                    effective_min_file_bytes: report.effective_min_file_bytes,
                    effective_max_groups: report.effective_max_groups,
                    retention_policy: report.retention_policy,
                    disposition_mode: DuplicateDispositionMode::QuarantineOnly,
                    hardlink_merge_allowed: DUPLICATE_HARDLINK_MERGE_ALLOWED,
                    total_groups_found: report.total_groups_found,
                    truncated_groups_count: report.truncated_groups_count,
                    total_wasted_physical_bytes: report.total_wasted_physical_bytes,
                    returned_wasted_physical_bytes: report.returned_wasted_physical_bytes,
                    selected_reclaimable_bytes: report.selected_reclaimable_bytes,
                    stats: report.stats,
                    groups: report.groups.clone(),
                };

                self.store_cached_duplicate_discovery(CachedDuplicateDiscovery {
                    discovery_id,
                    volume: canonical_vol,
                    scan_generation,
                    created_at_ms: current_epoch_ms_desktop(),
                    report,
                })?;

                emit_event(
                    &mut throttler,
                    &mut on_progress,
                    "done",
                    format!(
                        "重复文件发现完成：共 {} 组可核查重复（已排除 {} 项硬链接）",
                        dto.total_groups_found, dto.stats.already_hardlinked_skipped
                    ),
                    dto.stats.stage3_full_hashed_files,
                    Some(dto.stats.stage3_full_hashed_files),
                    dto.stats.total_bytes_hashed,
                    Some(dto.stats.total_bytes_hashed),
                    Some(100),
                    false,
                    None,
                );

                Ok(dto)
            }
            Err(err) => {
                let is_cancelled = err.code == "operation_cancelled";
                emit_event(
                    &mut throttler,
                    &mut on_progress,
                    if is_cancelled { "cancelled" } else { "failed" },
                    if is_cancelled {
                        "重复文件发现已取消".to_string()
                    } else {
                        format!("重复文件发现失败：{}", err.message)
                    },
                    0,
                    None,
                    0,
                    None,
                    None,
                    false,
                    None,
                );
                Err(err)
            }
        }
    }

    /// Generates an immutable, backend-cached, strictly quarantine-only [`ActionPlan`] for
    /// `RecipeKind::DuplicateQuarantine` (Spec 10 §5.2 & §9.1).
    pub(crate) fn preview_duplicate_quarantine_plan_with<
        'a,
        L: LockInspector,
        V: VolumeProbe,
        L2: LockInspector,
    >(
        &self,
        req: &PreviewSoftwarePlanRequest,
        q_mgr: &QuarantineManager<'a, L, V>,
        lock_inspector: &L2,
    ) -> Result<ActionPlan, CommandError> {
        // Hard invariant 1 (Spec 10 §5.2): NEVER expose DirectDelete bypass for duplicates.
        let option_requests_direct_delete = req
            .options
            .get("clean_mode")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("direct_delete"));
        if req.clean_mode == Some(BatchCleanMode::DirectDelete) || option_requests_direct_delete {
            return Err(CommandError::new(
                "direct_delete_not_allowed",
                "重复文件清理强制仅走双模式诚实隔离区（保留 7 天一键原位恢复），严禁直接永久删除。",
            ));
        }

        // Hard invariant 2 (Spec 10 §5.2 & §10): NEVER allow automatic hard-link merging.
        let requests_hardlink_merge = req
            .options
            .get("hardlink_merge")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            || req
                .options
                .get("merge_hardlinks")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            || req
                .options
                .get("disposition_mode")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.eq_ignore_ascii_case("quarantine_only"));
        if requests_hardlink_merge {
            return Err(CommandError::new(
                "hardlink_merge_not_allowed",
                "DiskPulse 默认且明确不支持自动硬链接合并重复文件，所有重复副本仅通过双模式诚实隔离区可逆回收。",
            ));
        }

        let canonical_vol = normalize_volume(&req.volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;

        let current_scan_gen = self.current_scan_generation(&canonical_vol).ok_or_else(|| {
            CommandError::new(
                "not_scanned",
                format!("卷 {canonical_vol} 尚未在当前会话扫描，请先执行扫描后再生成重复文件隔离计划"),
            )
        })?;

        let requested_discovery_id = req
            .options
            .get("discovery_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let cached_discovery = self.resolve_cached_duplicate_discovery(
            &canonical_vol,
            requested_discovery_id.as_deref(),
        )?;

        if cached_discovery.scan_generation != current_scan_gen {
            return Err(CommandError::new(
                "plan_stale_scan",
                format!(
                    "卷 {canonical_vol} 的扫描状态已变更，旧重复文件发现结果已失效，请重新执行重复文件发现"
                ),
            ));
        }

        let explicit_selected_paths =
            parse_optional_string_list_option(&req.options, "selected_paths")?;

        let (env, blacklist) = {
            let engine = self
                .rule_engine()
                .read()
                .map_err(|_| CommandError::new("internal_error", "rule_engine lock poisoned"))?;
            (engine.env().clone(), engine.blacklist().clone())
        };

        let mut report = cached_discovery.report;
        if explicit_selected_paths.is_none() {
            if let Some(policy_val) = req.options.get("retention_policy") {
                let policy: DuplicateRetentionPolicy = serde_json::from_value(policy_val.clone())
                    .map_err(|err| {
                    CommandError::new(
                        "invalid_request",
                        format!("options.retention_policy 非法：{err}"),
                    )
                })?;
                if policy != report.retention_policy {
                    apply_retention_policy_to_report(&mut report, policy, &env);
                }
            }
        }

        let candidate_paths: Vec<String> = match explicit_selected_paths {
            Some(paths) => paths,
            None => report
                .groups
                .iter()
                .flat_map(|g| g.members.iter())
                .filter(|m| m.selected_for_quarantine && !m.is_primary)
                .map(|m| m.path.clone())
                .collect(),
        };

        // Hard invariant 3 (Spec 10 §5.2): backend ALWAYS validates per-group primary retention
        // via `core_rules::validate_duplicate_selection` — never trusting frontend checkboxes.
        let validated_groups =
            validate_duplicate_selection(&report.groups, &candidate_paths, &blacklist)
                .map_err(|err| CommandError::new(err.error_code(), err.to_string()))?;

        let member_count_by_group_id: HashMap<&str, usize> = report
            .groups
            .iter()
            .map(|g| (g.group_id.as_str(), g.members.len()))
            .collect();

        let quarantine_policy = req.quarantine_policy.unwrap_or(QuarantineModePolicy::Auto);
        let ignored_paths = self.ignored_paths_snapshot();
        let guard = PathGuard::from_user_context(self.user_context());
        let lock_opts = LockCheckOptions::default();

        let volume_snapshot = q_mgr.list_quarantine_volume_snapshot(&canonical_vol).ok();
        let has_cross_drive = volume_snapshot
            .as_ref()
            .is_some_and(|s| !s.cross_drive_candidates.is_empty());

        let mut warnings: Vec<String> = Vec::new();
        if report.stats.already_hardlinked_skipped > 0 {
            warnings.push(format!(
                "发现阶段已自动排除 {} 项同 FRN 硬链接共享文件，绝不会误报或误删。",
                report.stats.already_hardlinked_skipped
            ));
        }

        let mut steps: Vec<PlanStep> = Vec::new();
        let mut payloads: BTreeMap<String, PlannedStepPayload> = BTreeMap::new();
        let mut interrupted_entities_set: BTreeSet<String> = BTreeSet::new();
        let mut target_step_count = 0usize;
        let mut default_enabled_count = 0usize;
        let mut default_reclaim_bytes = 0u64;
        let mut any_requires_elevation = false;
        let mut any_lock_truncated = false;
        let mut protected_primary_groups = 0usize;

        for group_sel in validated_groups {
            let group_member_count = member_count_by_group_id
                .get(group_sel.group_id.as_str())
                .copied()
                .unwrap_or(group_sel.quarantine_targets.len().saturating_add(1));

            // Defense-in-depth check: group must strictly retain >= 1 surviving copy.
            if group_member_count <= group_sel.quarantine_targets.len() {
                return Err(CommandError::new(
                    ERR_DUPLICATE_GROUP_NO_PRIMARY_RETAINED,
                    format!(
                        "{}: duplicate group '{}' must retain at least 1 primary copy",
                        ERR_DUPLICATE_GROUP_NO_PRIMARY_RETAINED, group_sel.group_id
                    ),
                ));
            }

            let mut added_for_group = 0usize;
            for target in group_sel.quarantine_targets {
                if target.normalized_path == group_sel.retained_primary.normalized_path {
                    return Err(CommandError::new(
                        ERR_DUPLICATE_GROUP_NO_PRIMARY_RETAINED,
                        format!(
                            "{}: target '{}' matches retained primary for group '{}'",
                            ERR_DUPLICATE_GROUP_NO_PRIMARY_RETAINED,
                            target.path,
                            group_sel.group_id
                        ),
                    ));
                }

                let Some(target_vol) = extract_drive_upper(&target.path) else {
                    warnings.push(format!("已跳过非法路径「{}」：缺少本地盘符。", target.path));
                    continue;
                };
                if !target_vol.eq_ignore_ascii_case(&canonical_vol) {
                    warnings.push(format!(
                        "已跳过跨卷路径「{}」：不属于当前计划卷 {}。",
                        target.path, canonical_vol
                    ));
                    continue;
                }

                if is_path_ignored(&target.path, &ignored_paths)
                    || !find_ignored_descendants(&target.path, &ignored_paths).is_empty()
                {
                    warnings.push(format!(
                        "已跳过重复副本「{}」：目标或其父路径位于忽略列表中。",
                        target.path
                    ));
                    continue;
                }

                let source_path = Path::new(&target.path);
                let mut requires_elevation =
                    path_requires_elevation_for_mutation(source_path, self.user_context());

                match guard.ensure_delete_scope_allowed_on_disk(source_path, false) {
                    Ok(_) => {}
                    Err(ref err) if is_permission_denied_action_error(err) => {
                        if let Err(lex_err) = guard.ensure_delete_scope_allowed(&target.path, false)
                        {
                            warnings
                                .push(format!("已拦截重复副本「{}」：{}", target.path, lex_err));
                            continue;
                        }
                        requires_elevation = true;
                    }
                    Err(err) => {
                        warnings.push(format!("已拦截重复副本「{}」：{}", target.path, err));
                        continue;
                    }
                }

                let lock_res = lock_inspector.inspect_path(source_path, &lock_opts);
                let mut is_locked = false;
                let mut lock_check_truncated = false;
                if let Ok(lr) = lock_res {
                    lock_check_truncated = lr.truncated;
                    if !lr.processes.is_empty() {
                        is_locked = true;
                        for proc_info in &lr.processes {
                            if !proc_info.app_name.trim().is_empty() {
                                interrupted_entities_set.insert(proc_info.app_name.clone());
                            }
                        }
                    }
                }
                if lock_check_truncated {
                    any_lock_truncated = true;
                }
                if requires_elevation {
                    any_requires_elevation = true;
                }

                let default_enabled = !is_locked;
                let identity = format!("重复文件 · {}", target.file_name);

                target_step_count += 1;
                added_for_group += 1;
                let step_id = format!("dup-quarantine-{target_step_count:03}");

                let mut params_preview = BTreeMap::new();
                params_preview.insert(
                    "discovery_id".to_string(),
                    cached_discovery.discovery_id.clone(),
                );
                params_preview.insert("group_id".to_string(), group_sel.group_id.clone());
                params_preview.insert("sha256".to_string(), group_sel.sha256.clone());
                params_preview.insert("path".to_string(), target.path.clone());
                params_preview.insert(
                    "primary_path".to_string(),
                    group_sel.retained_primary.path.clone(),
                );
                params_preview.insert("identity".to_string(), identity.clone());
                params_preview.insert(
                    "logical_bytes".to_string(),
                    group_sel.logical_bytes.to_string(),
                );
                params_preview.insert("bytes".to_string(), target.own_allocated_bytes.to_string());
                params_preview.insert("clean_mode".to_string(), "quarantine".to_string());
                params_preview.insert("quarantine_only".to_string(), "true".to_string());
                params_preview.insert("hardlink_merge_allowed".to_string(), "false".to_string());
                params_preview.insert("is_locked".to_string(), is_locked.to_string());
                params_preview.insert(
                    "lock_check_truncated".to_string(),
                    lock_check_truncated.to_string(),
                );
                params_preview.insert(
                    "requires_elevation".to_string(),
                    requires_elevation.to_string(),
                );

                if default_enabled {
                    default_enabled_count += 1;
                    default_reclaim_bytes =
                        default_reclaim_bytes.saturating_add(target.own_allocated_bytes);
                }

                steps.push(PlanStep {
                    step_id: step_id.clone(),
                    label: format!("验活主本并隔离副本 {}", target.file_name),
                    kind: PlanStepKind::QuarantineDuplicatesVerified,
                    required: false,
                    default_enabled,
                    critical: false,
                    depends_on: Vec::new(),
                    reversible: true,
                    requires_elevation,
                    confirmation_key: None,
                    params_preview,
                });

                payloads.insert(
                    step_id,
                    PlannedStepPayload::DuplicateQuarantine(DuplicateQuarantineStepPayload {
                        discovery_id: cached_discovery.discovery_id.clone(),
                        group_id: group_sel.group_id.clone(),
                        sha256: group_sel.sha256.clone(),
                        logical_bytes: group_sel.logical_bytes,
                        group_member_count,
                        retained_primary_path: group_sel.retained_primary.path.clone(),
                        retained_primary_norm_path: group_sel
                            .retained_primary
                            .normalized_path
                            .clone(),
                        retained_primary_mtime_ms: group_sel.retained_primary.modified_time_ms,
                        full_path: target.path,
                        normalized_path: target.normalized_path,
                        identity,
                        quarantine_policy,
                        expected_bytes: target.own_allocated_bytes,
                    }),
                );
            }

            if added_for_group > 0 {
                protected_primary_groups += 1;
            }
        }

        if target_step_count == 0 {
            warnings.push(format!(
                "卷 {canonical_vol} 当前无可纳入隔离计划的有效重复副本（所有选定路径已被安全护栏或忽略列表排除）。"
            ));
        }

        let is_same_drive_only = quarantine_policy == QuarantineModePolicy::ForceSameDrive
            || (quarantine_policy == QuarantineModePolicy::Auto && !has_cross_drive);
        if is_same_drive_only && target_step_count > 0 {
            warnings.push(format!(
                "当前隔离策略将采用同盘暂存，{canonical_vol} 不会立即释放可用空间，需在隔离区手动确认清空后才彻底释放。"
            ));
        }
        if any_lock_truncated {
            warnings.push(
                "部分重复副本的 Restart Manager 占用检测达到上限被截断，隔离时若文件被占用将安全失败并保留原文件。"
                    .to_string(),
            );
        }
        if any_requires_elevation {
            warnings.push(
                "部分重复副本位于受保护目录，执行时将通过受白名单校验的提权通道安全移入隔离区。"
                    .to_string(),
            );
        }

        steps.push(PlanStep {
            step_id: PLAN_SETTLE_STEP_ID.to_string(),
            label: "对账目录树并写入重复文件隔离审计日志".to_string(),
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

        let estimated_reclaim = if default_enabled_count == 0 {
            None
        } else if is_same_drive_only {
            Some(EstimatedReclaimRange {
                min_bytes: 0,
                max_bytes: 0,
                confidence: EstimateConfidence::High,
                basis: "same_drive_quarantine_staged".to_string(),
            })
        } else {
            Some(EstimatedReclaimRange {
                min_bytes: default_reclaim_bytes,
                max_bytes: default_reclaim_bytes,
                confidence: EstimateConfidence::High,
                basis: "cross_drive_duplicate_quarantine".to_string(),
            })
        };

        let plan_now_ms = current_epoch_ms_desktop();
        let plan_id = generate_plan_uuid_v4();
        let target_identity = format!("duplicate_discovery:{}", cached_discovery.discovery_id);
        let mut plan = ActionPlan {
            plan_id,
            recipe_kind: RecipeKind::DuplicateQuarantine,
            volume: canonical_vol,
            scan_generation: current_scan_gen,
            title: format!(
                "重复文件安全隔离 · {} 组保留主本 / {} 份副本",
                protected_primary_groups, target_step_count
            ),
            created_at_ms: plan_now_ms,
            expires_at_ms: plan_now_ms.saturating_add(DEFAULT_ACTION_PLAN_TTL_MS),
            requires_elevation: any_requires_elevation,
            reversibility: PlanReversibility::Reversible,
            interrupted_entities: interrupted_entities_set.into_iter().collect(),
            warnings,
            confirmations: Vec::new(),
            estimated_reclaim,
            steps,
            plan_fingerprint: String::new(),
        };
        plan.plan_fingerprint = compute_action_plan_fingerprint(
            &plan,
            &target_identity,
            Some(BatchCleanMode::Quarantine),
            Some(quarantine_policy),
            &payloads,
        );

        self.cache_action_plan(
            CachedActionPlan {
                plan: plan.clone(),
                state: PlanLifecycleState::Previewed,
                target_identity,
                clean_mode: Some(BatchCleanMode::Quarantine),
                quarantine_policy: Some(quarantine_policy),
                payloads,
            },
            plan_now_ms,
        )?;

        Ok(plan)
    }

    /// Executes a single `PlanStepKind::QuarantineDuplicatesVerified` step:
    /// 1. Short-circuits with `skipped_primary_changed` if this `sha256` group already failed
    ///    live primary verification earlier in the same plan run;
    /// 2. Re-verifies volume ownership, live ignore list, and `PathGuard` on disk;
    /// 3. Runs live [`verify_primary_and_target_with_reader`] checking primary existence,
    ///    non-cloud/non-reparse attributes, distinct NTFS `(volume_serial, file_id)`, size,
    ///    `mtime`, and exact `SHA-256`;
    /// 4. Moves the duplicate strictly via dual-mode honest quarantine (NEVER direct delete).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_duplicate_quarantine_step_with_reader<
        'a,
        L: LockInspector,
        V: VolumeProbe,
        R: DuplicateFileReader + ?Sized,
    >(
        &self,
        canonical_vol: &str,
        step_id: &str,
        payload: &DuplicateQuarantineStepPayload,
        primary_changed_groups: &mut HashSet<String>,
        reader: &R,
        q_mgr: &QuarantineManager<'a, L, V>,
        q_store: &mut QuarantineStore,
        cancel: &CancelToken,
    ) -> SafeCacheStepOutcome {
        let fail = |code: &str, summary: String| SafeCacheStepOutcome {
            receipt: StepReceipt {
                step_id: step_id.to_string(),
                status: StepStatus::Failed,
                summary,
                error_code: Some(code.to_string()),
                detail: None,
            },
            mutated_path: None,
            immediate_reclaim_bytes: 0,
            cross_volume_moved_bytes: 0,
            same_volume_staged_bytes: 0,
            dest_volume: None,
            delta_unmeasured: false,
            was_cancelled: false,
        };
        let skip = |code: &str, summary: String, detail: Option<String>| SafeCacheStepOutcome {
            receipt: StepReceipt {
                step_id: step_id.to_string(),
                status: StepStatus::Skipped,
                summary,
                error_code: Some(code.to_string()),
                detail,
            },
            mutated_path: None,
            immediate_reclaim_bytes: 0,
            cross_volume_moved_bytes: 0,
            same_volume_staged_bytes: 0,
            dest_volume: None,
            delta_unmeasured: false,
            was_cancelled: false,
        };

        let group_key = payload.sha256.to_ascii_lowercase();
        if primary_changed_groups.contains(&group_key) {
            return skip(
                "skipped_primary_changed",
                format!(
                    "已跳过「{}」：所属重复组（{}）的保留主本已变更或失效，为防止数据丢失跳过整组。",
                    payload.identity, payload.group_id
                ),
                Some(format!("primary={}", payload.retained_primary_path)),
            );
        }

        // Defense-in-depth: never quarantine the retained primary copy itself.
        if payload.normalized_path == payload.retained_primary_norm_path
            || normalize_path_for_hash(&payload.full_path)
                == normalize_path_for_hash(&payload.retained_primary_path)
        {
            primary_changed_groups.insert(group_key);
            return fail(
                ERR_DUPLICATE_GROUP_NO_PRIMARY_RETAINED,
                format!(
                    "已拦截「{}」：目标路径与保留主本相同，禁止隔离主本。",
                    payload.identity
                ),
            );
        }

        // Verify volume ownership.
        let Some(target_vol) = extract_drive_upper(&payload.full_path) else {
            return fail(
                "invalid_request",
                format!("已拦截「{}」：目标路径格式非法。", payload.identity),
            );
        };
        if !target_vol.eq_ignore_ascii_case(canonical_vol) {
            return fail(
                "cross_volume_not_allowed",
                format!(
                    "已拦截「{}」：目标位于 {target_vol}，不属于当前计划卷 {canonical_vol}。",
                    payload.identity
                ),
            );
        }

        // Re-check live ignore list so newly ignored paths are never quarantined.
        let ignored_paths = self.ignored_paths_snapshot();
        if is_path_ignored(&payload.full_path, &ignored_paths)
            || !find_ignored_descendants(&payload.full_path, &ignored_paths).is_empty()
        {
            return fail(
                "target_ignored",
                format!(
                    "已拦截「{}」：目标或其父路径已被加入忽略列表。",
                    payload.identity
                ),
            );
        }

        // Re-verify `PathGuard` blacklist / symlink / cloud / anti-cheat gate right before moving.
        let guard = PathGuard::from_user_context(self.user_context());
        let source_path = Path::new(&payload.full_path);
        match guard.ensure_delete_scope_allowed_on_disk(source_path, false) {
            Ok(_) => {}
            Err(ref err) if is_permission_denied_action_error(err) => {
                if let Err(lex_err) = guard.ensure_delete_scope_allowed(&payload.full_path, false) {
                    return fail(lex_err.code(), lex_err.to_string());
                }
            }
            Err(err) => return fail(err.code(), err.to_string()),
        }

        // Live pre-quarantine verification: primary existence, distinct file identity, size,
        // mtime, and exact SHA-256 consistency (Spec 10 §5.2).
        match verify_primary_and_target_with_reader(
            reader,
            Path::new(&payload.retained_primary_path),
            source_path,
            payload.logical_bytes,
            Some(payload.retained_primary_mtime_ms),
            &payload.sha256,
            Some(cancel),
        ) {
            DuplicatePreQuarantineCheck::Verified { .. } => {}
            DuplicatePreQuarantineCheck::PrimaryChanged { reason } => {
                primary_changed_groups.insert(group_key);
                return skip(
                    "skipped_primary_changed",
                    format!(
                        "已跳过「{}」：隔离前复验主本「{}」失败（已保护当前副本并跳过同组剩余项）。",
                        payload.identity, payload.retained_primary_path
                    ),
                    Some(reason),
                );
            }
            DuplicatePreQuarantineCheck::TargetChanged { reason } => {
                return skip(
                    "skipped_target_changed",
                    format!(
                        "已跳过「{}」：隔离前复验目标副本已变更或不可访问，已保留原文件。",
                        payload.identity
                    ),
                    Some(reason),
                );
            }
            DuplicatePreQuarantineCheck::Cancelled => {
                return SafeCacheStepOutcome {
                    receipt: StepReceipt {
                        step_id: step_id.to_string(),
                        status: StepStatus::Cancelled,
                        summary: format!("隔离重复副本「{}」已取消", payload.identity),
                        error_code: Some("operation_cancelled".to_string()),
                        detail: None,
                    },
                    mutated_path: None,
                    immediate_reclaim_bytes: 0,
                    cross_volume_moved_bytes: 0,
                    same_volume_staged_bytes: 0,
                    dest_volume: None,
                    delta_unmeasured: false,
                    was_cancelled: true,
                };
            }
        }

        // Strictly dual-mode honest quarantine (NEVER DirectDelete, NEVER hardlink merge).
        let suffix = format!(
            "（重复副本已移入隔离区，主本已验活保留；预计占用 {}）",
            format_bytes_rust(payload.expected_bytes)
        );
        self.execute_quarantine_step_inner(
            QuarantineStepArgs {
                canonical_vol,
                step_id,
                full_path: &payload.full_path,
                identity: &payload.identity,
                children_only: false,
                quarantine_policy: payload.quarantine_policy,
                summary_suffix: Some(&suffix),
            },
            q_mgr,
            q_store,
            cancel,
        )
    }

    fn store_cached_duplicate_discovery(
        &self,
        entry: CachedDuplicateDiscovery,
    ) -> Result<(), CommandError> {
        let mut cache = self.cached_duplicate_reports().lock().map_err(|_| {
            CommandError::new("internal_error", "cached_duplicate_reports lock poisoned")
        })?;
        cache.insert(entry.discovery_id.clone(), entry);
        while cache.len() > MAX_CACHED_DUPLICATE_REPORTS {
            if let Some(oldest_key) = cache
                .iter()
                .min_by_key(|(_, v)| v.created_at_ms)
                .map(|(k, _)| k.clone())
            {
                cache.remove(&oldest_key);
            } else {
                break;
            }
        }
        Ok(())
    }

    fn resolve_cached_duplicate_discovery(
        &self,
        canonical_vol: &str,
        requested_discovery_id: Option<&str>,
    ) -> Result<CachedDuplicateDiscovery, CommandError> {
        let cache = self.cached_duplicate_reports().lock().map_err(|_| {
            CommandError::new("internal_error", "cached_duplicate_reports lock poisoned")
        })?;
        if let Some(id) = requested_discovery_id {
            let Some(found) = cache.get(id) else {
                return Err(CommandError::new(
                    "duplicate_discovery_not_found",
                    format!("未找到重复文件发现记录 '{id}'，请重新执行重复文件发现"),
                ));
            };
            if !found.volume.eq_ignore_ascii_case(canonical_vol) {
                return Err(CommandError::new(
                    "cross_volume_not_allowed",
                    format!(
                        "重复文件发现记录 '{id}' 属于卷 {}，与请求卷 {canonical_vol} 不一致",
                        found.volume
                    ),
                ));
            }
            return Ok(found.clone());
        }

        cache
            .values()
            .filter(|e| e.volume.eq_ignore_ascii_case(canonical_vol))
            .max_by_key(|e| (e.scan_generation, e.created_at_ms))
            .cloned()
            .ok_or_else(|| {
                CommandError::new(
                    "duplicate_discovery_required",
                    format!("卷 {canonical_vol} 尚未执行重复文件发现，请先运行重复文件扫描"),
                )
            })
    }
}

/// Execution-time defense-in-depth validator ensuring that no selected set of
/// `DuplicateQuarantine` steps in `execution_order` can ever delete every copy of a `sha256` group
/// or target a group's retained primary copy (Spec 10 §5.2).
pub(crate) fn validate_duplicate_plan_execution_invariants(
    plan: &ActionPlan,
    payloads: &BTreeMap<String, PlannedStepPayload>,
    execution_order: &[usize],
) -> Result<(), CommandError> {
    if !matches!(
        plan.recipe_kind,
        RecipeKind::DuplicateQuarantine | RecipeKind::CustomPlaybook
    ) {
        return Ok(());
    }

    // Collect all directory/file-mutating non-duplicate targets in the same ActionPlan so a
    // multi-step CustomPlaybook can NEVER quarantine a copy in step 1 and then delete/quarantine
    // the retained primary's enclosing directory in step 2 (Part 3 P1-05).
    let mut non_dup_mutated_norms: Vec<(String, String)> = Vec::new();
    for &idx in execution_order {
        let step = &plan.steps[idx];
        let mutated_path = match payloads.get(&step.step_id) {
            Some(PlannedStepPayload::SafeCache(p)) => Some(p.full_path.as_str()),
            Some(PlannedStepPayload::DormantArtifact(p)) => Some(p.full_path.as_str()),
            Some(PlannedStepPayload::VersionFamilyQuarantine(p)) => Some(p.full_path.as_str()),
            Some(PlannedStepPayload::UninstallResidueReclaim(p)) => Some(p.full_path.as_str()),
            _ => None,
        };
        if let Some(p) = mutated_path {
            non_dup_mutated_norms.push((step.step_id.clone(), normalize_path_for_hash(p)));
        }
    }

    // sha256_lower -> (group_id, group_member_count, distinct_selected_target_norm_paths)
    let mut per_group: HashMap<String, (String, usize, HashSet<String>)> = HashMap::new();

    for &idx in execution_order {
        let step = &plan.steps[idx];
        let Some(PlannedStepPayload::DuplicateQuarantine(dq)) = payloads.get(&step.step_id) else {
            continue;
        };

        let retained_norm = normalize_path_for_hash(&dq.retained_primary_path);
        if dq.normalized_path == dq.retained_primary_norm_path
            || normalize_path_for_hash(&dq.full_path) == retained_norm
        {
            return Err(CommandError::new(
                ERR_DUPLICATE_GROUP_NO_PRIMARY_RETAINED,
                format!(
                    "{}: execution rejected because step '{}' targets retained primary '{}' in group '{}'",
                    ERR_DUPLICATE_GROUP_NO_PRIMARY_RETAINED,
                    step.step_id,
                    dq.retained_primary_path,
                    dq.group_id
                ),
            ));
        }

        // Cross-step primary-never-lost invariant: reject if any other mutating step in the same
        // plan targets the retained primary itself or any of its ancestor directories.
        for (other_step_id, other_norm) in &non_dup_mutated_norms {
            let covers_primary = |p_norm: &str| {
                p_norm == other_norm
                    || (p_norm.len() > other_norm.len()
                        && p_norm.starts_with(other_norm.as_str())
                        && p_norm.as_bytes()[other_norm.len()] == b'\\')
            };
            if covers_primary(&dq.retained_primary_norm_path) || covers_primary(&retained_norm) {
                return Err(CommandError::new(
                    ERR_DUPLICATE_GROUP_NO_PRIMARY_RETAINED,
                    format!(
                        "{}: execution rejected because step '{}' mutates ancestor/path '{}' enclosing retained primary '{}' of duplicate step '{}'",
                        ERR_DUPLICATE_GROUP_NO_PRIMARY_RETAINED,
                        other_step_id,
                        other_norm,
                        dq.retained_primary_path,
                        step.step_id
                    ),
                ));
            }
        }

        let key = dq.sha256.to_ascii_lowercase();
        let entry = per_group
            .entry(key)
            .or_insert_with(|| (dq.group_id.clone(), dq.group_member_count, HashSet::new()));
        // Always take the strictest (smallest) recorded member count for defense-in-depth.
        entry.1 = entry.1.min(dq.group_member_count);
        entry.2.insert(dq.normalized_path.clone());
    }

    for (sha256, (group_id, member_count, selected_norms)) in per_group {
        if member_count == 0 || selected_norms.len() >= member_count {
            return Err(CommandError::new(
                ERR_DUPLICATE_GROUP_NO_PRIMARY_RETAINED,
                format!(
                    "{}: execution rejected because duplicate group '{}' (sha256 {}..., {} members) would retain 0 copies",
                    ERR_DUPLICATE_GROUP_NO_PRIMARY_RETAINED,
                    group_id,
                    &sha256[..sha256.len().min(12)],
                    member_count
                ),
            ));
        }
    }

    Ok(())
}

fn parse_optional_string_list_option(
    options: &BTreeMap<String, serde_json::Value>,
    key: &str,
) -> Result<Option<Vec<String>>, CommandError> {
    let Some(val) = options.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(arr) = val.as_array() else {
        return Err(CommandError::new(
            "invalid_request",
            format!("options.{key} 必须是字符串数组"),
        ));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(CommandError::new(
                "invalid_request",
                format!("options.{key} 中所有元素必须是字符串"),
            ));
        };
        out.push(s.to_string());
    }
    Ok(Some(out))
}

// ============================================================================
// Unit & Negative Security Tests (`E6.3b`)
// ============================================================================

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use core_actions::{
        AuditActionType, AuditLogFilter, AuditLogStore, MockLockInspector, MockVolumeProbe,
        QuarantineConfig, QuarantineFilter, QuarantineManager, QuarantineRestoreOptions,
        QuarantineStore, VolumeCandidate,
    };
    use core_mft::{walk_directory_tree, WalkOptions};
    use core_protocol::{
        BackendKind, DataDirMode, DataDirResolution, GhostBreakdown, HelperStatus,
        InstalledSoftwareInventoryPayload, IpcError, IpcErrorCode, PongInfo, PrivilegedBackend,
        ScanMode, ScanVolumeIpcOutput, ScanVolumeIpcRequest, UserContext, VolumeSummary,
    };
    use core_rules::{
        DuplicateFileReadError, EnvContext, FullHashOutcome, LiveFileIdentity, PartialHashOutcome,
        SoftwareAttributionIndex,
    };

    use super::*;
    use crate::actions::{ExecuteSoftwarePlanRequest, PlanOverallStatus};
    use crate::state::{build_dir_hash_index, CachedVolumeScan};

    struct StubNoopBackend;

    impl PrivilegedBackend for StubNoopBackend {
        fn backend_kind(&self) -> BackendKind {
            BackendKind::OnDemandHelper
        }
        fn status(&self) -> HelperStatus {
            HelperStatus::stopped(BackendKind::OnDemandHelper, 300_000)
        }
        fn ping(&self, _: &UserContext) -> Result<PongInfo, IpcError> {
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
        fn shutdown(&self) -> Result<(), IpcError> {
            Ok(())
        }
    }

    static DUP_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_sandbox_dir(label: &str) -> PathBuf {
        let seq = DUP_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "diskpulse-e63b-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn build_test_state(sandbox: &Path, user_profile: &Path) -> DesktopState {
        let data_root = sandbox.join("data");
        let rules_dir = sandbox.join("rules");
        let local_app_data = user_profile.join("AppData\\Local");
        fs::create_dir_all(&data_root).unwrap();
        fs::create_dir_all(&rules_dir).unwrap();
        fs::create_dir_all(&local_app_data).unwrap();
        let data_dir = DataDirResolution {
            root: data_root.clone(),
            mode: DataDirMode::Portable,
            portable_candidate: data_root,
            fallback_reason: None,
        };
        let profile_str = user_profile.to_string_lossy().to_string();
        let user_ctx = UserContext {
            user_sid: "S-1-5-21-1000-1000-1000-1001".to_string(),
            username: Some("Tester".to_string()),
            user_profile: profile_str.clone(),
            local_app_data: local_app_data.to_string_lossy().to_string(),
            user_env_overrides: BTreeMap::new(),
        };
        let env = EnvContext::from_user_context(
            &user_ctx.user_profile,
            Some(&user_ctx.local_app_data),
            &user_ctx.user_env_overrides,
        );

        DesktopState::initialize_with(
            "1.7.0-test".to_string(),
            data_dir,
            &rules_dir,
            env,
            user_ctx,
            false,
            Arc::new(StubNoopBackend),
        )
        .unwrap()
    }

    fn seed_tree_from_root(state: &DesktopState, volume: &str, scan_root: &Path) -> u64 {
        let root_label = scan_root.to_string_lossy();
        let tree = walk_directory_tree(scan_root, &root_label, &WalkOptions::default())
            .expect("walk_directory_tree");
        let stats = *tree.stats();
        let dir_hash_index = build_dir_hash_index(&tree);

        let total_capacity = 500 * 1024 * 1024 * 1024u64;
        let total_used = stats.file_allocated.saturating_add(1024 * 1024 * 1024);
        let summary = VolumeSummary {
            volume: volume.to_string(),
            label: Some("System".to_string()),
            filesystem: Some("NTFS".to_string()),
            scan_mode: ScanMode::MftRaw,
            scanned_at: current_epoch_ms_desktop(),
            total_capacity,
            total_used,
            free_bytes: total_capacity.saturating_sub(total_used),
            file_allocated: stats.file_allocated,
            meta_file_bytes: stats.meta_file_bytes,
            ghost_bytes: VolumeSummary::compute_ghost_bytes(total_used, stats.file_allocated),
            ghost_breakdown: GhostBreakdown::from_ghost_and_vss(
                VolumeSummary::compute_ghost_bytes(total_used, stats.file_allocated),
                None,
            ),
            system_highlights: Vec::new(),
            total_files: stats.total_files,
            total_dirs: stats.total_dirs,
            scan_duration_ms: 12,
        };

        let gen = state.next_scan_generation();
        state.cached_scans().write().unwrap().insert(
            volume.to_string(),
            CachedVolumeScan {
                summary,
                tree,
                dir_hash_index,
                classification: None,
                class_by_node: HashMap::new(),
                class_by_norm_path: HashMap::new(),
                risk_ancestor_mask: HashMap::new(),
                subtree_summaries: HashMap::new(),
                software_index: Arc::new(SoftwareAttributionIndex::default()),
                attributions_by_node: HashMap::new(),
                fallback_reason: None,
                auto_snapshot_id: None,
                scan_generation: gen,
            },
        );
        gen
    }

    fn write_payload_file(path: &Path, byte: u8, len: usize) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let mut buf = vec![byte; len];
        // Add non-uniform head/mid/tail markers so partial + full hashes are realistic.
        if len >= 16 {
            buf[0] = byte.wrapping_add(1);
            buf[len / 2] = byte.wrapping_add(2);
            buf[len - 1] = byte.wrapping_add(3);
        }
        fs::write(path, &buf).unwrap();
    }

    #[test]
    fn e63b_discover_duplicate_files_streams_progress_and_supports_cancel_operation() {
        let sandbox = temp_sandbox_dir("discover-stream-cancel");
        let vol =
            extract_drive_upper(&sandbox.to_string_lossy()).unwrap_or_else(|| "C:".to_string());
        let user_profile = sandbox.join("Users\\Tester");
        let work_root = user_profile.join("Media");
        let file_a = work_root.join("alpha\\photo.bin");
        let file_b = work_root.join("beta\\photo_copy.bin");
        let len = 80 * 1024usize;
        write_payload_file(&file_a, 0x42, len);
        write_payload_file(&file_b, 0x42, len);

        let state = build_test_state(&sandbox, &user_profile);

        // Unscanned volume must fail with `not_scanned`.
        let err_unscanned = state
            .discover_duplicate_files(&DiscoverDuplicateFilesRequest {
                volume: vol.clone(),
                ..Default::default()
            })
            .unwrap_err();
        assert_eq!(err_unscanned.code, "not_scanned");

        let gen = seed_tree_from_root(&state, &vol, &work_root);

        // Cross-volume scope_path must be rejected.
        let other_vol = if vol.eq_ignore_ascii_case("C:") {
            "Z:\\Other"
        } else {
            "C:\\Other"
        };
        let err_cross = state
            .discover_duplicate_files(&DiscoverDuplicateFilesRequest {
                volume: vol.clone(),
                scope_path: Some(other_vol.to_string()),
                ..Default::default()
            })
            .unwrap_err();
        assert_eq!(err_cross.code, "cross_volume_not_allowed");

        // Streaming discovery emits `discover_duplicates` progress events and returns 1 group.
        let mut events: Vec<OperationProgressEventDto> = Vec::new();
        let report = state
            .discover_duplicate_files_with_progress(
                &DiscoverDuplicateFilesRequest {
                    volume: vol.clone(),
                    scope_path: Some(work_root.to_string_lossy().to_string()),
                    min_file_bytes: Some(64 * 1024),
                    max_groups: Some(50),
                    retention_policy: Some(DuplicateRetentionPolicy::KeepShortestPath),
                    task_id: Some("dup-task-1".to_string()),
                },
                |evt| events.push(evt),
            )
            .unwrap();

        assert_eq!(report.scan_generation, gen);
        assert!(!report.hardlink_merge_allowed);
        assert_eq!(
            report.disposition_mode,
            DuplicateDispositionMode::QuarantineOnly
        );
        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].members.len(), 2);
        assert_eq!(
            normalize_path_for_hash(&report.groups[0].primary_path),
            normalize_path_for_hash(&file_a.to_string_lossy())
        );
        assert!(events
            .iter()
            .all(|e| e.operation_kind == "discover_duplicates"));
        assert!(events.iter().all(|e| e.task_id == "dup-task-1"));
        assert_eq!(events.last().map(|e| e.phase.as_str()), Some("done"));
        assert_eq!(events.last().map(|e| e.cancellable), Some(false));

        // Cooperative cancellation via `DesktopState::cancel_operation(task_id)`.
        let state_arc = Arc::new(state);
        let cancel_state = Arc::clone(&state_arc);
        let mut cancel_events: Vec<OperationProgressEventDto> = Vec::new();
        let mut cancelled_once = false;
        let cancel_res = state_arc.discover_duplicate_files_with_progress(
            &DiscoverDuplicateFilesRequest {
                volume: vol.clone(),
                scope_path: Some(work_root.to_string_lossy().to_string()),
                min_file_bytes: Some(64 * 1024),
                max_groups: Some(50),
                retention_policy: Some(DuplicateRetentionPolicy::KeepOldest),
                task_id: Some("dup-task-cancel".to_string()),
            },
            |evt| {
                if !cancelled_once && evt.cancellable {
                    cancelled_once = true;
                    assert!(cancel_state.cancel_operation("dup-task-cancel").unwrap());
                }
                cancel_events.push(evt);
            },
        );
        let cancel_err = cancel_res.unwrap_err();
        assert_eq!(cancel_err.code, "operation_cancelled");
        assert_eq!(
            cancel_events.last().map(|e| e.phase.as_str()),
            Some("cancelled")
        );

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e63b_duplicate_quarantine_hard_rejects_all_selected_direct_delete_hardlink_merge_and_foreign_paths(
    ) {
        let sandbox = temp_sandbox_dir("neg-security-gates");
        let vol =
            extract_drive_upper(&sandbox.to_string_lossy()).unwrap_or_else(|| "C:".to_string());
        let user_profile = sandbox.join("Users\\Tester");
        let work_root = user_profile.join("Docs");
        let copy1 = work_root.join("a\\doc.bin");
        let copy2 = work_root.join("b\\doc_dup.bin");
        let unrelated = work_root.join("c\\unrelated.bin");
        let len = 72 * 1024usize;
        write_payload_file(&copy1, 0x55, len);
        write_payload_file(&copy2, 0x55, len);
        write_payload_file(&unrelated, 0x99, len);

        let state = build_test_state(&sandbox, &user_profile);
        seed_tree_from_root(&state, &vol, &work_root);

        let report = state
            .discover_duplicate_files(&DiscoverDuplicateFilesRequest {
                volume: vol.clone(),
                scope_path: Some(work_root.to_string_lossy().to_string()),
                min_file_bytes: Some(64 * 1024),
                retention_policy: Some(DuplicateRetentionPolicy::Manual),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.selected_reclaimable_bytes, 0);

        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();
        let vol_probe = MockVolumeProbe::single_drive(&vol, 50 * 1024 * 1024 * 1024);
        let q_mgr = QuarantineManager::new(&guard, &rm, &vol_probe, QuarantineConfig::default());

        // 1. DirectDelete via `clean_mode` or `options.clean_mode` -> `direct_delete_not_allowed`.
        let err_dd1 = state
            .preview_duplicate_quarantine_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::DuplicateQuarantine,
                    volume: vol.clone(),
                    software_id: None,
                    clean_mode: Some(BatchCleanMode::DirectDelete),
                    quarantine_policy: None,
                    target_path: None,
                    options: BTreeMap::new(),
                },
                &q_mgr,
                &rm,
            )
            .unwrap_err();
        assert_eq!(err_dd1.code, "direct_delete_not_allowed");

        let mut opts_dd = BTreeMap::new();
        opts_dd.insert("clean_mode".to_string(), serde_json::json!("direct_delete"));
        let err_dd2 = state
            .preview_duplicate_quarantine_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::DuplicateQuarantine,
                    volume: vol.clone(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: None,
                    options: opts_dd,
                },
                &q_mgr,
                &rm,
            )
            .unwrap_err();
        assert_eq!(err_dd2.code, "direct_delete_not_allowed");

        // 2. Hardlink merge toggle -> `hardlink_merge_not_allowed`.
        let mut opts_hl = BTreeMap::new();
        opts_hl.insert("hardlink_merge".to_string(), serde_json::json!(true));
        let err_hl = state
            .preview_duplicate_quarantine_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::DuplicateQuarantine,
                    volume: vol.clone(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: None,
                    options: opts_hl,
                },
                &q_mgr,
                &rm,
            )
            .unwrap_err();
        assert_eq!(err_hl.code, "hardlink_merge_not_allowed");

        // 3. Selecting ALL copies in the group -> `duplicate_group_no_primary_retained`.
        let mut opts_all = BTreeMap::new();
        opts_all.insert(
            "selected_paths".to_string(),
            serde_json::json!([
                copy1.to_string_lossy().to_string(),
                copy2.to_string_lossy().to_string()
            ]),
        );
        let err_all = state
            .preview_duplicate_quarantine_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::DuplicateQuarantine,
                    volume: vol.clone(),
                    software_id: None,
                    clean_mode: Some(BatchCleanMode::Quarantine),
                    quarantine_policy: None,
                    target_path: None,
                    options: opts_all,
                },
                &q_mgr,
                &rm,
            )
            .unwrap_err();
        assert_eq!(err_all.code, ERR_DUPLICATE_GROUP_NO_PRIMARY_RETAINED);

        // 4. Smuggling a foreign path outside discovered duplicate groups -> `duplicate_path_not_in_group`.
        let mut opts_foreign = BTreeMap::new();
        opts_foreign.insert(
            "selected_paths".to_string(),
            serde_json::json!([unrelated.to_string_lossy().to_string()]),
        );
        let err_foreign = state
            .preview_duplicate_quarantine_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::DuplicateQuarantine,
                    volume: vol.clone(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: None,
                    options: opts_foreign,
                },
                &q_mgr,
                &rm,
            )
            .unwrap_err();
        assert_eq!(err_foreign.code, "duplicate_path_not_in_group");

        // 5. Smuggling a protected blacklist path -> `duplicate_path_protected`.
        let mut opts_sys = BTreeMap::new();
        opts_sys.insert(
            "selected_paths".to_string(),
            serde_json::json!([r"C:\Windows\System32\cmd.exe"]),
        );
        let err_sys = state
            .preview_duplicate_quarantine_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::DuplicateQuarantine,
                    volume: vol.clone(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: None,
                    options: opts_sys,
                },
                &q_mgr,
                &rm,
            )
            .unwrap_err();
        assert_eq!(err_sys.code, "duplicate_path_protected");

        // 6. Manual mode with no selected paths -> `duplicate_selection_empty`.
        let err_empty = state
            .preview_duplicate_quarantine_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::DuplicateQuarantine,
                    volume: vol.clone(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: None,
                    options: BTreeMap::new(),
                },
                &q_mgr,
                &rm,
            )
            .unwrap_err();
        assert_eq!(err_empty.code, "duplicate_selection_empty");

        // 7. Defense-in-depth execution-time primary invariant check rejects tampered payloads.
        let mut opts_valid = BTreeMap::new();
        opts_valid.insert(
            "selected_paths".to_string(),
            serde_json::json!([copy2.to_string_lossy().to_string()]),
        );
        let valid_plan = state
            .preview_duplicate_quarantine_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::DuplicateQuarantine,
                    volume: vol.clone(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: None,
                    options: opts_valid,
                },
                &q_mgr,
                &rm,
            )
            .unwrap();
        let dup_step_id = valid_plan
            .steps
            .iter()
            .find(|s| s.kind == PlanStepKind::QuarantineDuplicatesVerified)
            .unwrap()
            .step_id
            .clone();
        let mut tampered_payloads = state
            .action_plans()
            .lock()
            .unwrap()
            .get(&valid_plan.plan_id)
            .unwrap()
            .payloads
            .clone();
        if let Some(PlannedStepPayload::DuplicateQuarantine(p)) =
            tampered_payloads.get_mut(&dup_step_id)
        {
            p.group_member_count = 1; // Simulates 0 surviving copies!
        }
        let inv_err =
            validate_duplicate_plan_execution_invariants(&valid_plan, &tampered_payloads, &[0])
                .unwrap_err();
        assert_eq!(inv_err.code, ERR_DUPLICATE_GROUP_NO_PRIMARY_RETAINED);

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e63b_duplicate_quarantine_skips_group_when_primary_mutated_or_deleted_before_execution() {
        let sandbox = temp_sandbox_dir("primary-mutated-deleted");
        let vol =
            extract_drive_upper(&sandbox.to_string_lossy()).unwrap_or_else(|| "C:".to_string());
        let user_profile = sandbox.join("Users\\Tester");
        let work_root = user_profile.join("Archive");
        let g1_primary = work_root.join("g1\\a.bin");
        let g1_dup1 = work_root.join("g1\\b_dup1.bin");
        let g1_dup2 = work_root.join("g1\\c_dup2.bin");
        let g2_primary = work_root.join("g2\\a.bin");
        let g2_dup = work_root.join("g2\\b_dup.bin");
        let len = 68 * 1024usize;
        write_payload_file(&g1_primary, 0x11, len);
        write_payload_file(&g1_dup1, 0x11, len);
        write_payload_file(&g1_dup2, 0x11, len);
        write_payload_file(&g2_primary, 0x22, len);
        write_payload_file(&g2_dup, 0x22, len);

        let state = build_test_state(&sandbox, &user_profile);
        seed_tree_from_root(&state, &vol, &work_root);

        let report = state
            .discover_duplicate_files(&DiscoverDuplicateFilesRequest {
                volume: vol.clone(),
                scope_path: Some(work_root.to_string_lossy().to_string()),
                min_file_bytes: Some(64 * 1024),
                retention_policy: Some(DuplicateRetentionPolicy::KeepShortestPath),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(report.groups.len(), 2);

        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();
        let vol_probe = MockVolumeProbe::single_drive(&vol, 50 * 1024 * 1024 * 1024);
        let q_dir = sandbox.join("same_drive_quarantine");
        let q_mgr = QuarantineManager::new(
            &guard,
            &rm,
            &vol_probe,
            QuarantineConfig {
                mode_policy: QuarantineModePolicy::ForceSameDrive,
                same_drive_root_override: Some(q_dir),
                ..QuarantineConfig::default()
            },
        );

        let plan = state
            .preview_duplicate_quarantine_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::DuplicateQuarantine,
                    volume: vol.clone(),
                    software_id: None,
                    clean_mode: Some(BatchCleanMode::Quarantine),
                    quarantine_policy: Some(QuarantineModePolicy::ForceSameDrive),
                    target_path: None,
                    options: BTreeMap::new(),
                },
                &q_mgr,
                &rm,
            )
            .unwrap();

        let dup_step_ids: Vec<String> = plan
            .steps
            .iter()
            .filter(|s| s.kind == PlanStepKind::QuarantineDuplicatesVerified)
            .map(|s| s.step_id.clone())
            .collect();
        assert_eq!(dup_step_ids.len(), 3);

        // Mutate Group 1's retained primary BEFORE execution (different content, same length).
        write_payload_file(&g1_primary, 0xFE, len);

        let receipt = state
            .execute_software_plan_with(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan.plan_id.clone(),
                    selected_optional_step_ids: dup_step_ids.clone(),
                    accepted_confirmation_keys: Vec::new(),
                    task_id: None,
                },
                &q_mgr,
                |_| {},
                &|_| Some(20 * 1024 * 1024 * 1024),
                &|_| {},
            )
            .unwrap();

        assert_eq!(receipt.overall_status, PlanOverallStatus::Partial);

        let skipped_primary_steps: Vec<&StepReceipt> = receipt
            .steps
            .iter()
            .filter(|s| s.error_code.as_deref() == Some("skipped_primary_changed"))
            .collect();
        assert_eq!(
            skipped_primary_steps.len(),
            2,
            "both duplicates in Group 1 must be skipped when primary changed"
        );
        assert!(skipped_primary_steps
            .iter()
            .all(|s| s.status == StepStatus::Skipped));

        // Both Group 1 duplicates MUST remain completely untouched on disk!
        assert!(g1_dup1.exists());
        assert!(g1_dup2.exists());
        // Group 2 primary remains intact, while Group 2 duplicate was quarantined.
        assert!(g2_primary.exists());
        assert!(!g2_dup.exists());

        // Now test mid-plan deletion of primary via `on_before_step` hook + target mutation!
        write_payload_file(&g1_primary, 0x11, len);
        write_payload_file(&g2_dup, 0x22, len);
        seed_tree_from_root(&state, &vol, &work_root);
        state
            .discover_duplicate_files(&DiscoverDuplicateFilesRequest {
                volume: vol.clone(),
                scope_path: Some(work_root.to_string_lossy().to_string()),
                min_file_bytes: Some(64 * 1024),
                retention_policy: Some(DuplicateRetentionPolicy::KeepShortestPath),
                ..Default::default()
            })
            .unwrap();
        let plan2 = state
            .preview_duplicate_quarantine_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::DuplicateQuarantine,
                    volume: vol.clone(),
                    software_id: None,
                    clean_mode: Some(BatchCleanMode::Quarantine),
                    quarantine_policy: Some(QuarantineModePolicy::ForceSameDrive),
                    target_path: None,
                    options: BTreeMap::new(),
                },
                &q_mgr,
                &rm,
            )
            .unwrap();
        let g1_steps: Vec<String> = plan2
            .steps
            .iter()
            .filter(|s| {
                s.kind == PlanStepKind::QuarantineDuplicatesVerified
                    && s.params_preview.get("primary_path").is_some_and(|p| {
                        normalize_path_for_hash(p)
                            == normalize_path_for_hash(&g1_primary.to_string_lossy())
                    })
            })
            .map(|s| s.step_id.clone())
            .collect();
        let g2_step = plan2
            .steps
            .iter()
            .find(|s| {
                s.kind == PlanStepKind::QuarantineDuplicatesVerified
                    && s.params_preview.get("primary_path").is_some_and(|p| {
                        normalize_path_for_hash(p)
                            == normalize_path_for_hash(&g2_primary.to_string_lossy())
                    })
            })
            .unwrap()
            .step_id
            .clone();
        assert_eq!(g1_steps.len(), 2);

        // Mutate g2_dup (target copy) before execution, and delete g1_primary right before g1_steps[1].
        write_payload_file(&g2_dup, 0xCC, len);
        let second_g1_step = g1_steps[1].clone();
        let g1_primary_to_delete = g1_primary.clone();

        let receipt2 = state
            .execute_software_plan_with(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan2.plan_id.clone(),
                    selected_optional_step_ids: vec![
                        g1_steps[0].clone(),
                        g1_steps[1].clone(),
                        g2_step.clone(),
                    ],
                    accepted_confirmation_keys: Vec::new(),
                    task_id: None,
                },
                &q_mgr,
                |_| {},
                &|_| Some(20 * 1024 * 1024 * 1024),
                &move |step_id| {
                    if step_id == second_g1_step {
                        let _ = fs::remove_file(&g1_primary_to_delete);
                    }
                },
            )
            .unwrap();

        assert_eq!(receipt2.overall_status, PlanOverallStatus::Partial);
        let r_g1_0 = receipt2
            .steps
            .iter()
            .find(|s| s.step_id == g1_steps[0])
            .unwrap();
        let r_g1_1 = receipt2
            .steps
            .iter()
            .find(|s| s.step_id == g1_steps[1])
            .unwrap();
        let r_g2 = receipt2
            .steps
            .iter()
            .find(|s| s.step_id == g2_step)
            .unwrap();
        assert_eq!(r_g1_0.status, StepStatus::Succeeded);
        assert_eq!(r_g1_1.status, StepStatus::Skipped);
        assert_eq!(
            r_g1_1.error_code.as_deref(),
            Some("skipped_primary_changed")
        );
        assert_eq!(r_g2.status, StepStatus::Skipped);
        assert_eq!(r_g2.error_code.as_deref(), Some("skipped_target_changed"));
        // Surviving second copy of Group 1 and mutated target of Group 2 both remain on disk!
        assert!(g1_dup2.exists());
        assert!(g2_dup.exists());

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e63b_duplicate_quarantine_skips_when_primary_and_target_share_live_hardlink_identity() {
        struct SameIdentityReader {
            sha256: String,
            size_bytes: u64,
            mtime_ms: i64,
        }

        impl DuplicateFileReader for SameIdentityReader {
            fn read_partial_hash(
                &self,
                _path: &Path,
                _expected_logical_bytes: u64,
                _cancel: Option<&CancelToken>,
            ) -> Result<PartialHashOutcome, DuplicateFileReadError> {
                unreachable!()
            }

            fn read_full_sha256(
                &self,
                _path: &Path,
                _expected_logical_bytes: Option<u64>,
                _expected_mtime_raw: Option<u64>,
                _cancel: Option<&CancelToken>,
                _on_chunk_bytes: &mut dyn FnMut(u64),
            ) -> Result<FullHashOutcome, DuplicateFileReadError> {
                Ok(FullHashOutcome {
                    sha256_hex: self.sha256.clone(),
                    size_bytes: self.size_bytes,
                    bytes_read: self.size_bytes,
                    live_identity: Some(LiveFileIdentity {
                        volume_serial: 0xDEAD_BEEF,
                        file_index: 777_888,
                        link_count: 2,
                    }),
                    live_mtime_ms: self.mtime_ms,
                    live_mtime_raw: 12345,
                })
            }
        }

        let sandbox = temp_sandbox_dir("live-hardlink-skip");
        let vol =
            extract_drive_upper(&sandbox.to_string_lossy()).unwrap_or_else(|| "C:".to_string());
        let user_profile = sandbox.join("Users\\Tester");
        let primary = user_profile.join("Data\\primary.bin");
        let target = user_profile.join("Data\\target.bin");
        let len = 64 * 1024usize;
        write_payload_file(&primary, 0x33, len);
        write_payload_file(&target, 0x33, len);

        let state = build_test_state(&sandbox, &user_profile);
        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();
        let vol_probe = MockVolumeProbe::single_drive(&vol, 50 * 1024 * 1024 * 1024);
        let q_mgr = QuarantineManager::new(&guard, &rm, &vol_probe, QuarantineConfig::default());
        let mut q_store = QuarantineStore::open_in_data_dir(state.data_dir()).unwrap();
        let cancel = CancelToken::new();
        let mut poisoned = HashSet::new();

        let fake_sha = "a".repeat(64);
        let reader = SameIdentityReader {
            sha256: fake_sha.clone(),
            size_bytes: len as u64,
            mtime_ms: 1_700_000_000_000,
        };
        let payload = DuplicateQuarantineStepPayload {
            discovery_id: "disc-1".to_string(),
            group_id: "dup_aaaaaaaaaaaaaaaa".to_string(),
            sha256: fake_sha.clone(),
            logical_bytes: len as u64,
            group_member_count: 2,
            retained_primary_path: primary.to_string_lossy().to_string(),
            retained_primary_norm_path: normalize_path_for_hash(&primary.to_string_lossy()),
            retained_primary_mtime_ms: 1_700_000_000_000,
            full_path: target.to_string_lossy().to_string(),
            normalized_path: normalize_path_for_hash(&target.to_string_lossy()),
            identity: "重复文件 · target.bin".to_string(),
            quarantine_policy: QuarantineModePolicy::ForceSameDrive,
            expected_bytes: len as u64,
        };

        let outcome = state.execute_duplicate_quarantine_step_with_reader(
            &vol,
            "dup-quarantine-001",
            &payload,
            &mut poisoned,
            &reader,
            &q_mgr,
            &mut q_store,
            &cancel,
        );

        assert_eq!(outcome.receipt.status, StepStatus::Skipped);
        assert_eq!(
            outcome.receipt.error_code.as_deref(),
            Some("skipped_primary_changed")
        );
        assert!(poisoned.contains(&fake_sha));
        assert!(target.exists(), "hard-linked target must remain untouched");
        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e63b_duplicate_quarantine_same_drive_and_cross_drive_honest_accounting_reconcile_and_audit()
    {
        // --- Part 1: Same-drive quarantine (honest 0 B immediate reclaim + tree reconcile + audit) ---
        let sandbox = temp_sandbox_dir("honest-quarantine-audit");
        let vol =
            extract_drive_upper(&sandbox.to_string_lossy()).unwrap_or_else(|| "C:".to_string());
        let user_profile = sandbox.join("Users\\Tester");
        let work_root = user_profile.join("Downloads");
        let primary = work_root.join("keep\\video.bin");
        let duplicate = work_root.join("extra\\video_copy.bin");
        let len = 96 * 1024usize;
        write_payload_file(&primary, 0x77, len);
        write_payload_file(&duplicate, 0x77, len);

        let state = build_test_state(&sandbox, &user_profile);
        let gen_before = seed_tree_from_root(&state, &vol, &work_root);

        state
            .discover_duplicate_files(&DiscoverDuplicateFilesRequest {
                volume: vol.clone(),
                scope_path: Some(work_root.to_string_lossy().to_string()),
                min_file_bytes: Some(64 * 1024),
                retention_policy: Some(DuplicateRetentionPolicy::KeepShortestPath),
                ..Default::default()
            })
            .unwrap();

        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();
        let single_vol_probe = MockVolumeProbe::single_drive(&vol, 50 * 1024 * 1024 * 1024);
        let same_q_root = sandbox.join("quarantine_same");
        let q_mgr_same = QuarantineManager::new(
            &guard,
            &rm,
            &single_vol_probe,
            QuarantineConfig {
                mode_policy: QuarantineModePolicy::ForceSameDrive,
                same_drive_root_override: Some(same_q_root),
                ..QuarantineConfig::default()
            },
        );

        let plan_same = state
            .preview_duplicate_quarantine_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::DuplicateQuarantine,
                    volume: vol.clone(),
                    software_id: None,
                    clean_mode: Some(BatchCleanMode::Quarantine),
                    quarantine_policy: Some(QuarantineModePolicy::ForceSameDrive),
                    target_path: None,
                    options: BTreeMap::new(),
                },
                &q_mgr_same,
                &rm,
            )
            .unwrap();
        let est_same = plan_same.estimated_reclaim.as_ref().unwrap();
        assert_eq!(est_same.min_bytes, 0);
        assert_eq!(est_same.max_bytes, 0);
        assert_eq!(est_same.basis, "same_drive_quarantine_staged");

        let step_id_same = plan_same
            .steps
            .iter()
            .find(|s| s.kind == PlanStepKind::QuarantineDuplicatesVerified)
            .unwrap()
            .step_id
            .clone();

        let receipt_same = state
            .execute_software_plan_with(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan_same.plan_id.clone(),
                    selected_optional_step_ids: vec![step_id_same],
                    accepted_confirmation_keys: Vec::new(),
                    task_id: None,
                },
                &q_mgr_same,
                |_| {},
                &|_| Some(40 * 1024 * 1024 * 1024),
                &|_| {},
            )
            .unwrap();

        assert_eq!(receipt_same.overall_status, PlanOverallStatus::Succeeded);
        assert_eq!(receipt_same.space_delta.cross_volume_moved_bytes, 0);
        assert_eq!(
            receipt_same.space_delta.same_volume_staged_bytes,
            len as u64
        );
        assert_eq!(
            receipt_same.space_delta.target_physical_delta.bytes,
            Some(0)
        );
        assert!(primary.exists(), "retained primary MUST stay intact");
        assert!(
            !duplicate.exists(),
            "duplicate copy MUST be moved to quarantine"
        );

        // In-memory DirectoryTree must be reconciled & scan_generation bumped.
        let gen_after_same = state.current_scan_generation(&vol).unwrap();
        assert!(gen_after_same > gen_before);
        {
            let scans = state.cached_scans().read().unwrap();
            let cached = scans.get(&vol).unwrap();
            assert!(cached
                .tree
                .find_by_path(&duplicate.to_string_lossy())
                .is_none());
            assert!(cached
                .tree
                .find_by_path(&primary.to_string_lossy())
                .is_some());
        }

        // Immutable audit log MUST record `AuditActionType::DuplicateQuarantine` with honest 0 reclaimed.
        let audit_store = AuditLogStore::open_in_data_dir(state.data_dir()).unwrap();
        let logs = audit_store
            .list(&AuditLogFilter {
                action_type: Some(AuditActionType::DuplicateQuarantine),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(logs.len(), 1);
        assert!(logs[0].success);
        assert_eq!(logs[0].reclaimed, 0);

        // Quarantined duplicate MUST be 100% restorable back to original location.
        let mut q_store = QuarantineStore::open_in_data_dir(state.data_dir()).unwrap();
        let items = q_store.list(&QuarantineFilter::default()).unwrap();
        assert_eq!(items.len(), 1);
        q_mgr_same
            .restore(
                &mut q_store,
                &items[0].id,
                &QuarantineRestoreOptions::default(),
            )
            .unwrap();
        assert!(duplicate.exists());

        // --- Part 2: Cross-drive quarantine (immediate source reclaim + dest_volume_free_delta) ---
        let cross_drive = if vol.eq_ignore_ascii_case("D:") {
            "E:"
        } else {
            "D:"
        };
        let dual_vol_probe = MockVolumeProbe::new(vec![
            VolumeCandidate::fixed(&vol, 200 * 1024 * 1024 * 1024),
            VolumeCandidate::fixed(cross_drive, 400 * 1024 * 1024 * 1024),
        ]);
        let q_mgr_cross = QuarantineManager::new(
            &guard,
            &rm,
            &dual_vol_probe,
            QuarantineConfig {
                mode_policy: QuarantineModePolicy::Auto,
                ..QuarantineConfig::default()
            },
        );

        // Re-seed and re-discover after restore.
        seed_tree_from_root(&state, &vol, &work_root);
        state
            .discover_duplicate_files(&DiscoverDuplicateFilesRequest {
                volume: vol.clone(),
                scope_path: Some(work_root.to_string_lossy().to_string()),
                min_file_bytes: Some(64 * 1024),
                retention_policy: Some(DuplicateRetentionPolicy::KeepShortestPath),
                ..Default::default()
            })
            .unwrap();

        let plan_cross = state
            .preview_duplicate_quarantine_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::DuplicateQuarantine,
                    volume: vol.clone(),
                    software_id: None,
                    clean_mode: Some(BatchCleanMode::Quarantine),
                    quarantine_policy: Some(QuarantineModePolicy::Auto),
                    target_path: None,
                    options: BTreeMap::new(),
                },
                &q_mgr_cross,
                &rm,
            )
            .unwrap();
        let est_cross = plan_cross.estimated_reclaim.as_ref().unwrap();
        assert_eq!(est_cross.min_bytes, len as u64);
        assert_eq!(est_cross.max_bytes, len as u64);
        assert_eq!(est_cross.basis, "cross_drive_duplicate_quarantine");

        // When the workspace sits on a different physical volume from temp_dir (e.g. C: vs D:),
        // execute real cross-drive quarantine into a temporary sandbox under `target/` and verify
        // real `cross_volume_moved_bytes`, negative `target_physical_delta`, and audit reclaimed bytes.
        let manifest_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let manifest_vol = extract_drive_upper(&manifest_path.to_string_lossy());
        if let Some(alt_vol) = manifest_vol.filter(|v| !v.eq_ignore_ascii_case(&vol)) {
            let cross_sandbox = manifest_path
                .join("..")
                .join("..")
                .join("..")
                .join("target")
                .join(format!(
                    "diskpulse-e63b-cross-q-{}-{}",
                    std::process::id(),
                    DUP_TEST_SEQ.fetch_add(1, Ordering::Relaxed)
                ));
            let _ = fs::remove_dir_all(&cross_sandbox);
            fs::create_dir_all(&cross_sandbox).unwrap();

            let real_cross_probe = MockVolumeProbe::new(vec![
                VolumeCandidate::fixed(&vol, 200 * 1024 * 1024 * 1024),
                VolumeCandidate::fixed(&alt_vol, 400 * 1024 * 1024 * 1024)
                    .with_root_override(cross_sandbox.clone()),
            ]);
            let real_q_mgr = QuarantineManager::new(
                &guard,
                &rm,
                &real_cross_probe,
                QuarantineConfig {
                    mode_policy: QuarantineModePolicy::Auto,
                    ..QuarantineConfig::default()
                },
            );

            let real_plan = state
                .preview_duplicate_quarantine_plan_with(
                    &PreviewSoftwarePlanRequest {
                        recipe_kind: RecipeKind::DuplicateQuarantine,
                        volume: vol.clone(),
                        software_id: None,
                        clean_mode: Some(BatchCleanMode::Quarantine),
                        quarantine_policy: Some(QuarantineModePolicy::Auto),
                        target_path: None,
                        options: BTreeMap::new(),
                    },
                    &real_q_mgr,
                    &rm,
                )
                .unwrap();

            let step_id_cross = real_plan
                .steps
                .iter()
                .find(|s| s.kind == PlanStepKind::QuarantineDuplicatesVerified)
                .unwrap()
                .step_id
                .clone();

            let receipt_cross = state
                .execute_software_plan_with(
                    &ExecuteSoftwarePlanRequest {
                        plan_id: real_plan.plan_id.clone(),
                        selected_optional_step_ids: vec![step_id_cross],
                        accepted_confirmation_keys: Vec::new(),
                        task_id: None,
                    },
                    &real_q_mgr,
                    |_| {},
                    &|_| Some(200 * 1024 * 1024 * 1024),
                    &|_| {},
                )
                .unwrap();

            assert_eq!(receipt_cross.overall_status, PlanOverallStatus::Succeeded);
            assert_eq!(
                receipt_cross.space_delta.cross_volume_moved_bytes,
                len as u64
            );
            assert_eq!(receipt_cross.space_delta.same_volume_staged_bytes, 0);
            assert_eq!(
                receipt_cross.space_delta.target_physical_delta.bytes,
                Some(-(len as i64))
            );
            assert!(primary.exists());
            assert!(!duplicate.exists());

            let logs_after = audit_store
                .list(&AuditLogFilter {
                    action_type: Some(AuditActionType::DuplicateQuarantine),
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(logs_after.len(), 2);
            assert_eq!(logs_after[0].reclaimed, len as u64);

            let _ = fs::remove_dir_all(&cross_sandbox);
        }

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn p3_p1_05_validate_duplicate_plan_execution_invariants_blocks_cross_step_primary_ancestor_mutation(
    ) {
        use crate::actions::SafeCacheStepPayload;

        let plan = ActionPlan {
            plan_id: "plan-p3-p1-05".to_string(),
            recipe_kind: RecipeKind::CustomPlaybook,
            volume: "C:".to_string(),
            scan_generation: 1,
            title: "Cross-step primary guard".to_string(),
            created_at_ms: 0,
            expires_at_ms: 60_000,
            requires_elevation: false,
            reversibility: PlanReversibility::Irreversible,
            interrupted_entities: Vec::new(),
            warnings: Vec::new(),
            confirmations: Vec::new(),
            estimated_reclaim: None,
            steps: vec![
                PlanStep {
                    step_id: "pb-s1-dup".to_string(),
                    label: "Quarantine dup".to_string(),
                    kind: PlanStepKind::QuarantineDuplicatesVerified,
                    required: false,
                    default_enabled: true,
                    critical: false,
                    depends_on: Vec::new(),
                    reversible: true,
                    requires_elevation: false,
                    confirmation_key: None,
                    params_preview: BTreeMap::new(),
                },
                PlanStep {
                    step_id: "pb-s2-cache".to_string(),
                    label: "Direct delete enclosing dir".to_string(),
                    kind: PlanStepKind::DirectDeleteTarget,
                    required: false,
                    default_enabled: true,
                    critical: false,
                    depends_on: Vec::new(),
                    reversible: false,
                    requires_elevation: false,
                    confirmation_key: None,
                    params_preview: BTreeMap::new(),
                },
            ],
            plan_fingerprint: "fp".to_string(),
        };

        let mut payloads = BTreeMap::new();
        payloads.insert(
            "pb-s1-dup".to_string(),
            PlannedStepPayload::DuplicateQuarantine(DuplicateQuarantineStepPayload {
                discovery_id: "disc-1".to_string(),
                group_id: "dup_001".to_string(),
                sha256: "a".repeat(64),
                logical_bytes: 4096,
                group_member_count: 2,
                retained_primary_path: r"C:\Users\Alice\AppData\Local\Cache\sub\primary.bin"
                    .to_string(),
                retained_primary_norm_path: normalize_path_for_hash(
                    r"C:\Users\Alice\AppData\Local\Cache\sub\primary.bin",
                ),
                retained_primary_mtime_ms: 0,
                full_path: r"C:\External\copy.bin".to_string(),
                normalized_path: normalize_path_for_hash(r"C:\External\copy.bin"),
                identity: "copy.bin".to_string(),
                quarantine_policy: QuarantineModePolicy::Auto,
                expected_bytes: 4096,
            }),
        );
        payloads.insert(
            "pb-s2-cache".to_string(),
            PlannedStepPayload::SafeCache(SafeCacheStepPayload {
                full_path: r"C:\Users\Alice\AppData\Local\Cache".to_string(),
                identity: "Cache".to_string(),
                children_only: false,
                clean_mode: BatchCleanMode::DirectDelete,
                quarantine_policy: QuarantineModePolicy::Auto,
                expected_bytes: 4096,
            }),
        );

        let err = validate_duplicate_plan_execution_invariants(&plan, &payloads, &[0, 1])
            .expect_err("mutating ancestor of retained primary in same CustomPlaybook MUST fail");
        assert_eq!(err.code, ERR_DUPLICATE_GROUP_NO_PRIMARY_RETAINED);

        // When step 2 targets an unrelated directory, invariants pass cleanly.
        payloads.insert(
            "pb-s2-cache".to_string(),
            PlannedStepPayload::SafeCache(SafeCacheStepPayload {
                full_path: r"C:\Users\Alice\AppData\Local\Cache2".to_string(),
                identity: "Cache2".to_string(),
                children_only: false,
                clean_mode: BatchCleanMode::DirectDelete,
                quarantine_policy: QuarantineModePolicy::Auto,
                expected_bytes: 4096,
            }),
        );
        validate_duplicate_plan_execution_invariants(&plan, &payloads, &[0, 1])
            .expect("non-overlapping cache dir must pass");
    }
}
