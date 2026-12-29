//! Normal-privilege desktop bridge for `estimate_wof_compression` (`E4.4b`, Spec 08 §6.2 & §7.1).
//!
//! Always executes directly inside the interactive user's UI process (`asInvoker`), passing the
//! real user's [`core_protocol::UserContext`] into [`core_actions::PathGuard`], forwarding any
//! cached `FingerprintKind::AiModelWeights` directories for the target volume, preferring the
//! portable `data_dir` when it resides on the same volume as `target_path`, and **never** calling
//! `PrivilegedBackend`.

use std::collections::BTreeMap;
use std::path::Path;
use std::str::FromStr;

use core_actions::{
    collect_wof_compress_targets, estimate_wof_compression_with, generate_wof_batch_id,
    path_requires_elevation_for_mutation, run_wof_compression_session, run_wof_undo_session,
    validate_wof_batch_request, ActionError, ActionProgress, CommandExecutionReport,
    CommandExecutor, CommandTemplate, PathGuard, WindowsWofRuntime, WofAlgorithm,
    WofBatchEntryCounts, WofBatchExecutionReport, WofBatchFilter, WofBatchRecord, WofBatchStatus,
    WofCompactBatchRequest, WofEstimateConfidence, WofEstimateOptions, WofEstimateReport,
    WofEstimateUnavailableReason, WofExclusionCounts, WofLedgerStore, WofLedgerSummary, WofRuntime,
    WofSamplingEnvironment, WofUndoBatchReport, WOF_MAX_BATCH_PAYLOAD_BYTES,
};
use core_protocol::{
    normalize_volume, require_backend_capability, CancelToken, PongInfo,
    CAP_WOF_COMPACT_PRIVILEGED_V1, MAX_JSON_CONTROL_FRAME_BYTES,
};
use core_rules::{FingerprintKind, MatchOrigin};
use serde::{Deserialize, Serialize};

use crate::actions::{
    compute_action_plan_fingerprint, current_epoch_ms_desktop, generate_plan_uuid_v4,
    map_action_err, query_volume_free_bytes, ActionPlan, CachedActionPlan, PlanLifecycleState,
    PlanReversibility, PlanStep, PlanStepKind, PlannedStepPayload, PreviewSoftwarePlanRequest,
    StepReceipt, StepStatus, DEFAULT_ACTION_PLAN_TTL_MS, PLAN_SETTLE_STEP_ID,
};
use crate::dto::{
    CommandError, EstimateConfidence, EstimatedReclaimRange, OperationProgressEventDto, RecipeKind,
};
use crate::state::DesktopState;

pub const STEP_WOF_COMPRESS: &str = "wof-compress";
pub const STEP_WOF_DECOMPRESS: &str = "wof-decompress";

/// Request payload for `estimate_wof_compression` (Spec 08 §7.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstimateWofCompressionRequest {
    /// Local Windows path to a directory (or single file) to estimate.
    pub target_path: String,
    /// WOF compression algorithm (defaults to `xpress8k`).
    #[serde(default)]
    pub algorithm: WofAlgorithm,
    /// Optional task identifier registered for cooperative cancellation via `cancel_operation`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
}

/// Serializable DTO returned by `estimate_wof_compression` (Spec 08 §6.2 & §7.1).
///
/// Reuses [`crate::dto::EstimatedReclaimRange`] so all frontend consumers share one uniform
/// `estimated_reclaim` contract (`None` means unmeasured / unavailable).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WofCompressionEstimateDto {
    pub target_path: String,
    pub canonical_path: String,
    pub volume: String,
    pub filesystem: String,
    pub algorithm: WofAlgorithm,
    pub min_file_logical_bytes: u64,
    pub estimated_reclaim: Option<EstimatedReclaimRange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<WofEstimateUnavailableReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saving_ratio: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_saved_bytes: Option<u64>,
    pub worth_compressing: bool,
    pub total_files_scanned: u64,
    pub eligible_files: u64,
    pub eligible_logical_bytes: u64,
    pub eligible_physical_bytes: u64,
    pub oversized_candidates: u64,
    pub oversized_candidate_bytes: u64,
    pub sampled_files: u64,
    pub sampled_logical_bytes: u64,
    pub sample_before_physical_bytes: u64,
    pub sample_after_physical_bytes: u64,
    pub exclusions: WofExclusionCounts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sampling_env: Option<WofSamplingEnvironment>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl From<WofEstimateReport> for WofCompressionEstimateDto {
    fn from(r: WofEstimateReport) -> Self {
        let estimated_reclaim = r.estimated_reclaim.map(|range| EstimatedReclaimRange {
            min_bytes: range.min_bytes,
            max_bytes: range.max_bytes,
            confidence: match range.confidence {
                WofEstimateConfidence::Low => EstimateConfidence::Low,
                WofEstimateConfidence::Medium => EstimateConfidence::Medium,
                WofEstimateConfidence::High => EstimateConfidence::High,
            },
            basis: range.basis,
        });
        Self {
            target_path: r.target_path,
            canonical_path: r.canonical_path,
            volume: r.volume,
            filesystem: r.filesystem,
            algorithm: r.algorithm,
            min_file_logical_bytes: r.min_file_logical_bytes,
            estimated_reclaim,
            unavailable_reason: r.unavailable_reason,
            unavailable_message: r.unavailable_message,
            saving_ratio: r.saving_ratio,
            expected_saved_bytes: r.expected_saved_bytes,
            worth_compressing: r.worth_compressing,
            total_files_scanned: r.total_files_scanned,
            eligible_files: r.eligible_files,
            eligible_logical_bytes: r.eligible_logical_bytes,
            eligible_physical_bytes: r.eligible_physical_bytes,
            oversized_candidates: r.oversized_candidates,
            oversized_candidate_bytes: r.oversized_candidate_bytes,
            sampled_files: r.sampled_files,
            sampled_logical_bytes: r.sampled_logical_bytes,
            sample_before_physical_bytes: r.sample_before_physical_bytes,
            sample_after_physical_bytes: r.sample_after_physical_bytes,
            exclusions: r.exclusions,
            sampling_env: r.sampling_env,
            warnings: r.warnings,
        }
    }
}

fn extract_volume_prefix(raw: &str) -> Option<String> {
    let trimmed = raw.trim().replace('/', "\\");
    let stripped = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix(r"\\.\"))
        .or_else(|| trimmed.strip_prefix(r"\??\"))
        .unwrap_or(&trimmed);
    let bytes = stripped.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

impl DesktopState {
    /// Checks target volume NTFS/WOF capability and runs stratified trial compression sampling
    /// in an ACL-protected RAII temporary directory (never touching `target_path` or calling
    /// `PrivilegedBackend`).
    pub fn estimate_wof_compression(
        &self,
        request: &EstimateWofCompressionRequest,
    ) -> Result<WofCompressionEstimateDto, CommandError> {
        self.estimate_wof_compression_with(request, &WindowsWofRuntime)
    }

    /// Dependency-injected variant used by desktop unit tests.
    pub(crate) fn estimate_wof_compression_with<R: WofRuntime>(
        &self,
        request: &EstimateWofCompressionRequest,
        runtime: &R,
    ) -> Result<WofCompressionEstimateDto, CommandError> {
        let trimmed = request.target_path.trim();
        if trimmed.is_empty() {
            return Err(CommandError::new("invalid_request", "target_path 不能为空"));
        }

        let guard = PathGuard::from_user_context(self.user_context());

        // Briefly inspect cached scan classification (no I/O while holding the lock) to forward
        // any known `FingerprintKind::AiModelWeights` directories on the target volume.
        let known_ai_weight_dirs = if let Some(vol) = extract_volume_prefix(trimmed) {
            self.cached_scans()
                .read()
                .ok()
                .and_then(|scans| {
                    let cached = scans.get(&vol)?;
                    let classification = cached.classification.as_ref()?;
                    let dirs: Vec<String> = classification
                        .items
                        .iter()
                        .filter(|item| {
                            matches!(
                                item.origin,
                                MatchOrigin::StructuralFingerprint {
                                    fingerprint: FingerprintKind::AiModelWeights
                                }
                            )
                        })
                        .map(|item| item.path.clone())
                        .collect();
                    Some(dirs)
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let options = WofEstimateOptions {
            preferred_same_volume_temp_dir: Some(self.data_dir().root.clone()),
            known_ai_weight_dirs,
            temp_space_headroom_bytes: None,
        };

        let (_task_id, cancel_token, _task_guard) =
            self.register_active_task(request.task_id.as_deref(), "wof-estimate")?;

        let report = estimate_wof_compression_with(
            Path::new(trimmed),
            request.algorithm,
            &guard,
            &options,
            Some(&cancel_token),
            runtime,
        )
        .map_err(map_action_err)?;

        Ok(WofCompressionEstimateDto::from(report))
    }

    /// Probes the active privileged backend (`WindowsService` or `OnDemandHelper`) to confirm it
    /// advertises [`CAP_WOF_COMPACT_PRIVILEGED_V1`] (`E4.4c`, Spec 08 §0 & §6.3).
    ///
    /// Legacy backends predating capability advertising are safely rejected with
    /// `unsupported_command` rather than silently downgraded.
    pub fn probe_wof_privileged_capability(&self) -> Result<PongInfo, CommandError> {
        require_backend_capability(
            self.backend().as_ref(),
            self.user_context(),
            CAP_WOF_COMPACT_PRIVILEGED_V1,
        )
        .map_err(CommandError::from_ipc)
    }

    /// Executes a single bounded WOF batch directly in the normal-privilege UI process using
    /// `CommandTemplate::WofCompactUser` (`requires_elevation() == false`).
    ///
    /// **Never** invokes `PrivilegedBackend`.
    pub fn execute_wof_batch_user(
        &self,
        request: &WofCompactBatchRequest,
        cancel: Option<&CancelToken>,
        on_progress: &mut dyn FnMut(ActionProgress),
    ) -> Result<WofBatchExecutionReport, CommandError> {
        let guard = PathGuard::from_user_context(self.user_context());
        let executor = CommandExecutor::new_windows(guard);
        let template = CommandTemplate::WofCompactUser(request.clone());
        let report = executor
            .execute_with_progress_and_cancel(&template, None, cancel, &mut |ev| on_progress(ev))
            .map_err(map_action_err)?;
        report.wof_report.ok_or_else(|| {
            CommandError::new(
                "internal_error",
                "WofCompactUser completed without a structured WofBatchExecutionReport",
            )
        })
    }

    /// Executes (or dry-run validates) a single bounded WOF batch on the privileged backend using
    /// `CommandTemplate::WofCompactPrivileged` (`requires_elevation() == true`).
    ///
    /// Enforces:
    /// 1. Local pre-validation (batch cap, relative-path syntax, `ActionKind::Compress`, app-root
    ///    whitelist, UTF-16 command-line ceiling, and `<= 8 MiB` / `< 16 MiB` payload cap).
    /// 2. Backend capability probe (`CAP_WOF_COMPACT_PRIVILEGED_V1`) via `Ping` BEFORE sending
    ///    `ExecuteCommandTemplate`; legacy backends are safely rejected and **never** silently
    ///    downgraded to `WofCompactUser`.
    pub fn execute_wof_batch_privileged(
        &self,
        request: &WofCompactBatchRequest,
        cancel: Option<&CancelToken>,
        on_progress: &mut dyn FnMut(ActionProgress),
    ) -> Result<WofBatchExecutionReport, CommandError> {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(CommandError::new(
                "operation_cancelled",
                "WOF 压缩已安全取消",
            ));
        }

        let guard = PathGuard::from_privileged_ipc_context(
            self.user_context(),
            &self.user_context().user_sid,
        );
        validate_wof_batch_request(request, "wof_compact_privileged", &guard, true, false, None)
            .map_err(map_action_err)?;

        let template = CommandTemplate::WofCompactPrivileged(request.clone());
        let template_json = serde_json::to_string(&template).map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "failed to serialize WofCompactPrivileged template",
                err.to_string(),
            )
        })?;
        if template_json.len() > WOF_MAX_BATCH_PAYLOAD_BYTES
            || template_json.len() >= MAX_JSON_CONTROL_FRAME_BYTES
        {
            return Err(CommandError::new(
                "invalid_request",
                format!(
                    "WofCompactPrivileged payload size {} exceeds IPC frame safety budget",
                    template_json.len()
                ),
            ));
        }

        // Probe capability BEFORE sending the privileged command; legacy backends fail closed.
        self.probe_wof_privileged_capability()?;

        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(CommandError::new(
                "operation_cancelled",
                "WOF 压缩已安全取消",
            ));
        }

        let report_json = self
            .backend()
            .execute_command_template_with_progress(
                self.user_context(),
                &template_json,
                false,
                cancel,
                &mut |ipc_ev| {
                    on_progress(ActionProgress {
                        phase: ipc_ev.phase,
                        phase_label: ipc_ev.phase_label,
                        files_done: ipc_ev.files_done,
                        files_total: ipc_ev.files_total,
                        bytes_done: ipc_ev.bytes_done,
                        bytes_total: ipc_ev.bytes_total,
                        percent: ipc_ev.percent,
                        cancellable: ipc_ev.cancellable,
                        current_item: ipc_ev.current_item,
                    });
                },
            )
            .map_err(CommandError::from_ipc)?;

        let report: CommandExecutionReport = serde_json::from_str(&report_json).map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "failed to deserialize privileged WOF CommandExecutionReport",
                err.to_string(),
            )
        })?;
        report.wof_report.ok_or_else(|| {
            CommandError::new(
                "internal_error",
                "privileged backend returned CommandExecutionReport without wof_report",
            )
        })
    }

    pub(crate) fn known_ai_weight_dirs_for_volume(&self, volume: &str) -> Vec<String> {
        self.cached_scans()
            .read()
            .ok()
            .and_then(|scans| {
                let cached = scans.get(volume)?;
                let classification = cached.classification.as_ref()?;
                let dirs: Vec<String> = classification
                    .items
                    .iter()
                    .filter(|item| {
                        matches!(
                            item.origin,
                            MatchOrigin::StructuralFingerprint {
                                fingerprint: FingerprintKind::AiModelWeights
                            }
                        )
                    })
                    .map(|item| item.path.clone())
                    .collect();
                Some(dirs)
            })
            .unwrap_or_default()
    }

    /// Paginated query over `wof_compression_batches` (`E4.4d`, Spec 08 §6.4 & §7.1).
    ///
    /// Automatically marks any stale `status = 'running'` batches without an active in-process
    /// execution handle as `interrupted` before returning the page.
    pub fn list_wof_batches(
        &self,
        request: &ListWofBatchesRequest,
    ) -> Result<WofBatchListDto, CommandError> {
        let mut store =
            WofLedgerStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
        let active_ids = self.active_wof_batch_ids_snapshot();
        let recovered = store
            .mark_stale_running_as_interrupted(&active_ids, None)
            .map_err(map_action_err)?;

        let summary = store.summary().map_err(map_action_err)?;
        let total_count = store.total_batch_count().map_err(map_action_err)?;

        let normalized_vol = match request
            .volume
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(v) => Some(
                normalize_volume(v)
                    .map_err(|err| CommandError::new("invalid_request", err.to_string()))?,
            ),
            None => None,
        };

        let filter = WofBatchFilter {
            volume: normalized_vol,
            status: request.status,
            limit: Some(request.limit.unwrap_or(50).clamp(1, 200)),
            offset: request.offset,
        };
        let filtered_count = store.count_batches(&filter).map_err(map_action_err)?;
        let rows = store.list_batches(&filter).map_err(map_action_err)?;
        let eff_offset = u64::try_from(filter.offset.unwrap_or(0)).unwrap_or(u64::MAX);
        let has_more = eff_offset.saturating_add(rows.len() as u64) < filtered_count;

        Ok(WofBatchListDto {
            summary,
            total_count,
            filtered_count,
            has_more,
            recovered_interrupted_count: recovered.len() as u64,
            items: rows
                .into_iter()
                .map(|(batch, counts)| WofBatchItemDto::from_parts(batch, counts))
                .collect(),
        })
    }

    /// Idempotently undoes a single WOF compression batch (`undo_wof_batch`, Spec 08 §6.4 & §7.1).
    pub fn undo_wof_batch(
        &self,
        request: &UndoWofBatchRequest,
    ) -> Result<UndoWofBatchResultDto, CommandError> {
        self.undo_wof_batch_with_progress(request, |_| {})
    }

    /// Streaming-progress variant of [`Self::undo_wof_batch`] wired to the Tauri command bridge.
    pub fn undo_wof_batch_with_progress<F>(
        &self,
        request: &UndoWofBatchRequest,
        mut on_progress: F,
    ) -> Result<UndoWofBatchResultDto, CommandError>
    where
        F: FnMut(OperationProgressEventDto),
    {
        let started = std::time::Instant::now();
        let (task_id, cancel, _task_guard) =
            self.register_active_task(request.task_id.as_deref(), "wof-undo")?;
        let batch_id = request.batch_id.trim().to_string();
        if batch_id.is_empty() {
            return Err(CommandError::new(
                "invalid_request",
                "缺少批次标识 batch_id",
            ));
        }

        let _write_guard = self
            .action_write_lock()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "action_write_lock poisoned"))?;

        let report = self.undo_wof_batch_locked_with(
            &batch_id,
            Some(&cancel),
            &query_volume_free_bytes,
            |requires_elevation, req, cancel_tok, prog| {
                let res = if requires_elevation {
                    self.execute_wof_batch_privileged(req, cancel_tok, prog)
                } else {
                    self.execute_wof_batch_user(req, cancel_tok, prog)
                };
                res.map_err(command_err_to_action_err)
            },
            |ev| {
                on_progress(OperationProgressEventDto {
                    task_id: task_id.clone(),
                    operation_kind: "wof_batch_undo".to_string(),
                    target_label: format!("撤销 WOF 压缩批次 {batch_id}"),
                    phase: ev.phase,
                    phase_label: ev.phase_label,
                    files_done: ev.files_done,
                    files_total: ev.files_total,
                    bytes_done: ev.bytes_done,
                    bytes_total: ev.bytes_total,
                    percent: ev.percent,
                    cancellable: ev.cancellable,
                    current_item: ev.current_item,
                    elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                });
            },
        )?;

        Ok(UndoWofBatchResultDto::from(report))
    }

    /// Dependency-injected undo core (caller holds `action_write_lock` or calls from tests).
    pub(crate) fn undo_wof_batch_locked_with<Q, D, F>(
        &self,
        batch_id: &str,
        cancel: Option<&CancelToken>,
        query_free_bytes: &Q,
        mut dispatch_sub_batch: D,
        on_progress: F,
    ) -> Result<WofUndoBatchReport, CommandError>
    where
        Q: Fn(&str) -> Option<u64>,
        D: FnMut(
            bool,
            &WofCompactBatchRequest,
            Option<&CancelToken>,
            &mut dyn FnMut(ActionProgress),
        ) -> Result<WofBatchExecutionReport, ActionError>,
        F: FnMut(ActionProgress),
    {
        let mut store =
            WofLedgerStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
        let active_ids = self.active_wof_batch_ids_snapshot();
        let _ = store
            .mark_stale_running_as_interrupted(&active_ids, None)
            .map_err(map_action_err)?;

        let (batch, _) = store
            .get_batch(batch_id)
            .map_err(map_action_err)?
            .ok_or_else(|| {
                map_action_err(ActionError::WofBatchNotFound {
                    batch_id: batch_id.to_string(),
                })
            })?;

        let requires_elevation =
            path_requires_elevation_for_mutation(Path::new(&batch.root_path), self.user_context());
        if requires_elevation {
            let guard = PathGuard::from_privileged_ipc_context(
                self.user_context(),
                &self.user_context().user_sid,
            );
            guard
                .ensure_privileged_wof_root_allowed(&batch.root_path)
                .map_err(map_action_err)?;
        }

        let report = run_wof_undo_session(
            &mut store,
            batch_id,
            true,
            cancel,
            query_free_bytes,
            |req, cancel_tok, prog| dispatch_sub_batch(requires_elevation, req, cancel_tok, prog),
            on_progress,
        )
        .map_err(map_action_err)?;

        Ok(report)
    }

    /// Builds and caches an immutable `WofInPlaceCompress` [`ActionPlan`] (Spec 08 §6.2–§6.4).
    pub(crate) fn preview_wof_compress_plan(
        &self,
        req: &PreviewSoftwarePlanRequest,
    ) -> Result<ActionPlan, CommandError> {
        self.preview_wof_compress_plan_with(req, &WindowsWofRuntime)
    }

    pub(crate) fn preview_wof_compress_plan_with<R: WofRuntime>(
        &self,
        req: &PreviewSoftwarePlanRequest,
        runtime: &R,
    ) -> Result<ActionPlan, CommandError> {
        let target_path = req
            .target_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CommandError::new("invalid_request", "缺少目标目录路径 target_path"))?;

        let algorithm = match req.options.get("algorithm").and_then(|v| v.as_str()) {
            Some(raw) if !raw.trim().is_empty() => WofAlgorithm::from_str(raw).map_err(|_| {
                CommandError::new(
                    "invalid_request",
                    format!(
                        "不支持的 WOF 压缩算法 '{raw}'（支持 xpress4k/xpress8k/xpress16k/lzx）"
                    ),
                )
            })?,
            _ => WofAlgorithm::Xpress8k,
        };

        let estimate = self.estimate_wof_compression_with(
            &EstimateWofCompressionRequest {
                target_path: target_path.to_string(),
                algorithm,
                task_id: None,
            },
            runtime,
        )?;

        let canonical_vol = if req.volume.trim().is_empty() {
            estimate.volume.clone()
        } else {
            let v = normalize_volume(&req.volume)
                .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;
            if !v.eq_ignore_ascii_case(&estimate.volume) {
                return Err(CommandError::new(
                    "invalid_request",
                    format!("目标目录所在卷 {} 与请求卷 {} 不一致", estimate.volume, v),
                ));
            }
            v
        };

        let requires_elevation = path_requires_elevation_for_mutation(
            Path::new(&estimate.canonical_path),
            self.user_context(),
        );
        if requires_elevation {
            let guard = PathGuard::from_privileged_ipc_context(
                self.user_context(),
                &self.user_context().user_sid,
            );
            guard
                .ensure_privileged_wof_root_allowed(&estimate.canonical_path)
                .map_err(map_action_err)?;
        }

        let mut warnings = estimate.warnings.clone();
        if !estimate.worth_compressing {
            warnings.push(
                "抽样预计节省比例 < 5% 或预计节省空间 < 100 MiB，通常不建议对此目录执行 WOF 压缩"
                    .to_string(),
            );
        }
        if estimate.eligible_files == 0 {
            return Err(CommandError::new(
                "no_eligible_targets",
                "目标目录中没有符合 WOF 安全压缩条件的候选文件",
            ));
        }

        let mut params_preview = BTreeMap::new();
        params_preview.insert("target_path".to_string(), estimate.canonical_path.clone());
        params_preview.insert("algorithm".to_string(), algorithm.as_str().to_string());
        params_preview.insert(
            "eligible_files".to_string(),
            estimate.eligible_files.to_string(),
        );
        params_preview.insert(
            "eligible_physical_bytes".to_string(),
            estimate.eligible_physical_bytes.to_string(),
        );

        let steps = vec![
            PlanStep {
                step_id: STEP_WOF_COMPRESS.to_string(),
                label: format!(
                    "执行 WOF 原地透明压缩（{}，约 {} 个候选文件）",
                    algorithm.as_str(),
                    estimate.eligible_files
                ),
                kind: PlanStepKind::WofCompress,
                required: true,
                default_enabled: true,
                critical: true,
                depends_on: Vec::new(),
                reversible: true,
                requires_elevation,
                confirmation_key: None,
                params_preview,
            },
            PlanStep {
                step_id: PLAN_SETTLE_STEP_ID.to_string(),
                label: "结算台账与不可变审计日志".to_string(),
                kind: PlanStepKind::SettleAndAudit,
                required: true,
                default_enabled: true,
                critical: false,
                depends_on: Vec::new(),
                reversible: false,
                requires_elevation: false,
                confirmation_key: None,
                params_preview: BTreeMap::new(),
            },
        ];

        let mut payloads = BTreeMap::new();
        payloads.insert(
            STEP_WOF_COMPRESS.to_string(),
            PlannedStepPayload::WofCompress(WofCompressStepPayload {
                target_root: estimate.canonical_path.clone(),
                volume: canonical_vol.clone(),
                algorithm,
                requires_elevation,
                eligible_files: estimate.eligible_files,
            }),
        );
        payloads.insert(
            PLAN_SETTLE_STEP_ID.to_string(),
            PlannedStepPayload::SettleAndAudit,
        );

        let created_at_ms = current_epoch_ms_desktop();
        let expires_at_ms = created_at_ms.saturating_add(DEFAULT_ACTION_PLAN_TTL_MS);
        let scan_generation = self.current_scan_generation(&canonical_vol).unwrap_or(0);
        let target_identity = format!(
            "wof_compress:{}:{}:{}",
            canonical_vol,
            estimate.canonical_path.to_ascii_lowercase(),
            algorithm.as_str()
        );

        let mut plan = ActionPlan {
            plan_id: generate_plan_uuid_v4(),
            recipe_kind: RecipeKind::WofInPlaceCompress,
            volume: canonical_vol,
            scan_generation,
            title: format!("WOF 原地透明压缩（{}）", algorithm.as_str()),
            created_at_ms,
            expires_at_ms,
            requires_elevation,
            reversibility: PlanReversibility::Reversible,
            interrupted_entities: Vec::new(),
            warnings,
            confirmations: Vec::new(),
            estimated_reclaim: estimate.estimated_reclaim,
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

    /// Builds and caches an immutable `WofBatchUndo` [`ActionPlan`] (Spec 08 §6.4).
    pub(crate) fn preview_wof_undo_plan(
        &self,
        req: &PreviewSoftwarePlanRequest,
    ) -> Result<ActionPlan, CommandError> {
        let batch_id = req
            .options
            .get("batch_id")
            .and_then(|v| v.as_str())
            .or(req.target_path.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CommandError::new("invalid_request", "缺少批次标识 batch_id"))?
            .to_string();

        let mut store =
            WofLedgerStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
        let active_ids = self.active_wof_batch_ids_snapshot();
        let _ = store
            .mark_stale_running_as_interrupted(&active_ids, None)
            .map_err(map_action_err)?;

        let (batch, counts) = store
            .get_batch(&batch_id)
            .map_err(map_action_err)?
            .ok_or_else(|| {
                map_action_err(ActionError::WofBatchNotFound {
                    batch_id: batch_id.clone(),
                })
            })?;

        if batch.status == WofBatchStatus::Running {
            return Err(map_action_err(ActionError::InvalidWofBatchState {
                batch_id,
                current_status: batch.status.as_str().to_string(),
                expected: "completed | partial | interrupted | cancelled | partial_undone",
            }));
        }

        let requires_elevation =
            path_requires_elevation_for_mutation(Path::new(&batch.root_path), self.user_context());
        if requires_elevation {
            let guard = PathGuard::from_privileged_ipc_context(
                self.user_context(),
                &self.user_context().user_sid,
            );
            guard
                .ensure_privileged_wof_root_allowed(&batch.root_path)
                .map_err(map_action_err)?;
        }

        let mut params_preview = BTreeMap::new();
        params_preview.insert("batch_id".to_string(), batch.batch_id.clone());
        params_preview.insert("root_path".to_string(), batch.root_path.clone());
        params_preview.insert(
            "undoable_files".to_string(),
            counts.undoable_compressed.to_string(),
        );
        params_preview.insert(
            "required_space_bytes".to_string(),
            counts.undo_required_space_bytes().to_string(),
        );

        let steps = vec![
            PlanStep {
                step_id: STEP_WOF_DECOMPRESS.to_string(),
                label: format!(
                    "仅撤销本次 WOF 压缩（{} 个待还原文件）",
                    counts.undoable_compressed
                ),
                kind: PlanStepKind::WofDecompress,
                required: true,
                default_enabled: true,
                critical: true,
                depends_on: Vec::new(),
                reversible: false,
                requires_elevation,
                confirmation_key: None,
                params_preview,
            },
            PlanStep {
                step_id: PLAN_SETTLE_STEP_ID.to_string(),
                label: "结算台账与不可变审计日志".to_string(),
                kind: PlanStepKind::SettleAndAudit,
                required: true,
                default_enabled: true,
                critical: false,
                depends_on: Vec::new(),
                reversible: false,
                requires_elevation: false,
                confirmation_key: None,
                params_preview: BTreeMap::new(),
            },
        ];

        let mut payloads = BTreeMap::new();
        payloads.insert(
            STEP_WOF_DECOMPRESS.to_string(),
            PlannedStepPayload::WofDecompress(WofUndoStepPayload {
                batch_id: batch.batch_id.clone(),
                root_path: batch.root_path.clone(),
                volume: batch.volume.clone(),
                requires_elevation,
            }),
        );
        payloads.insert(
            PLAN_SETTLE_STEP_ID.to_string(),
            PlannedStepPayload::SettleAndAudit,
        );

        let created_at_ms = current_epoch_ms_desktop();
        let expires_at_ms = created_at_ms.saturating_add(DEFAULT_ACTION_PLAN_TTL_MS);
        let scan_generation = self.current_scan_generation(&batch.volume).unwrap_or(0);
        let target_identity = format!("wof_undo:{}:{}", batch.volume, batch.batch_id);

        let mut warnings = Vec::new();
        if counts.undoable_compressed == 0 {
            warnings.push("该批次已无可撤销的压缩文件，执行将作为幂等空操作安全返回".to_string());
        }

        let mut plan = ActionPlan {
            plan_id: generate_plan_uuid_v4(),
            recipe_kind: RecipeKind::WofBatchUndo,
            volume: batch.volume,
            scan_generation,
            title: format!("撤销 WOF 压缩批次 {}", batch.batch_id),
            created_at_ms,
            expires_at_ms,
            requires_elevation,
            reversibility: PlanReversibility::Reversible,
            interrupted_entities: Vec::new(),
            warnings,
            confirmations: Vec::new(),
            estimated_reclaim: None,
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

/// Request payload for `list_wof_batches` (Spec 08 §6.4 & §7.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListWofBatchesRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<WofBatchStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<usize>,
}

/// Serializable WOF compression batch item returned by `list_wof_batches` / `undo_wof_batch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WofBatchItemDto {
    pub batch_id: String,
    pub volume: String,
    pub volume_serial: u32,
    pub root_path: String,
    pub algorithm: WofAlgorithm,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub status: WofBatchStatus,
    pub total_candidates: u64,
    pub files_compressed: u64,
    pub files_skipped: u64,
    pub files_failed: u64,
    pub before_physical_bytes: u64,
    pub after_physical_bytes: u64,
    pub saved_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undone_at_ms: Option<i64>,
    pub undoable_files: u64,
    pub undone_files: u64,
    pub undo_skipped_changed_files: u64,
    pub undo_failed_files: u64,
    pub undo_required_space_bytes: u64,
    pub can_undo: bool,
}

impl WofBatchItemDto {
    pub fn from_parts(batch: WofBatchRecord, counts: WofBatchEntryCounts) -> Self {
        let saved_bytes = batch.saved_bytes();
        let can_undo = batch.status.is_undoable_status() && counts.undoable_compressed > 0;
        Self {
            batch_id: batch.batch_id,
            volume: batch.volume,
            volume_serial: batch.volume_serial,
            root_path: batch.root_path,
            algorithm: batch.algorithm,
            created_at_ms: batch.created_at_ms,
            updated_at_ms: batch.updated_at_ms,
            status: batch.status,
            total_candidates: batch.total_candidates,
            files_compressed: batch.files_compressed,
            files_skipped: batch.files_skipped,
            files_failed: batch.files_failed,
            before_physical_bytes: batch.before_physical_bytes,
            after_physical_bytes: batch.after_physical_bytes,
            saved_bytes,
            undone_at_ms: batch.undone_at_ms,
            undoable_files: counts.undoable_compressed,
            undone_files: counts.undone,
            undo_skipped_changed_files: counts.undo_skipped_changed,
            undo_failed_files: counts.undo_failed,
            undo_required_space_bytes: counts.undo_required_space_bytes(),
            can_undo,
        }
    }
}

/// Paginated response DTO returned by `list_wof_batches` (Spec 08 §7.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WofBatchListDto {
    pub summary: WofLedgerSummary,
    pub total_count: u64,
    pub filtered_count: u64,
    pub has_more: bool,
    pub recovered_interrupted_count: u64,
    pub items: Vec<WofBatchItemDto>,
}

/// Request payload for `undo_wof_batch` (Spec 08 §6.4 & §7.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoWofBatchRequest {
    pub batch_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
}

/// Response DTO returned by `undo_wof_batch` (Spec 08 §6.4 & §7.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoWofBatchResultDto {
    pub batch: WofBatchItemDto,
    pub already_undone: bool,
    pub cancelled: bool,
    pub decompressed_count: u64,
    pub skipped_changed_count: u64,
    pub failed_count: u64,
    pub remaining_undoable_count: u64,
    pub physical_bytes_before: u64,
    pub physical_bytes_after: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_log_id: Option<i64>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl From<WofUndoBatchReport> for UndoWofBatchResultDto {
    fn from(r: WofUndoBatchReport) -> Self {
        Self {
            batch: WofBatchItemDto::from_parts(r.batch, r.counts),
            already_undone: r.already_undone,
            cancelled: r.cancelled,
            decompressed_count: r.decompressed_count,
            skipped_changed_count: r.skipped_changed_count,
            failed_count: r.failed_count,
            remaining_undoable_count: r.remaining_undoable_count,
            physical_bytes_before: r.physical_bytes_before,
            physical_bytes_after: r.physical_bytes_after,
            audit_log_id: r.audit_log_id,
            warnings: r.warnings,
        }
    }
}

/// Backend-authoritative step payload for `PlanStepKind::WofCompress`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct WofCompressStepPayload {
    pub target_root: String,
    pub volume: String,
    pub algorithm: WofAlgorithm,
    pub requires_elevation: bool,
    pub eligible_files: u64,
}

/// Backend-authoritative step payload for `PlanStepKind::WofDecompress`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct WofUndoStepPayload {
    pub batch_id: String,
    pub root_path: String,
    pub volume: String,
    pub requires_elevation: bool,
}

/// Step execution outcome returned to `actions::execute_software_plan_with_runtime`.
pub(crate) struct WofPlanStepOutcome {
    pub receipt: StepReceipt,
    pub mutated_path: Option<String>,
    pub immediate_reclaim_bytes: u64,
    pub physical_expansion_bytes: u64,
    pub delta_unmeasured: bool,
    pub was_cancelled: bool,
}

fn command_err_to_action_err(err: CommandError) -> ActionError {
    if err.code == "operation_cancelled" {
        return ActionError::Cancelled {
            phase: "wof_batch".to_string(),
            message: err.message,
        };
    }
    ActionError::CommandExecutionFailed {
        template_id: "wof_compact_privileged",
        program: "wof".to_string(),
        exit_code: None,
        stderr: err.detail.unwrap_or_default(),
        message: format!("[{}] {}", err.code, err.message),
    }
}

/// Executes a `PlannedStepPayload::WofCompress` step inside `execute_software_plan`.
pub(crate) fn execute_wof_compress_plan_step<P>(
    state: &DesktopState,
    step_id: &str,
    payload: &WofCompressStepPayload,
    cancel: &CancelToken,
    emit_progress: &P,
) -> WofPlanStepOutcome
where
    P: Fn(&str, &str, bool, Option<String>),
{
    if cancel.is_cancelled() {
        return WofPlanStepOutcome {
            receipt: StepReceipt {
                step_id: step_id.to_string(),
                status: StepStatus::Cancelled,
                summary: "WOF 原地透明压缩已取消".to_string(),
                error_code: Some("operation_cancelled".to_string()),
                detail: None,
            },
            mutated_path: None,
            immediate_reclaim_bytes: 0,
            physical_expansion_bytes: 0,
            delta_unmeasured: false,
            was_cancelled: true,
        };
    }

    let guard = PathGuard::from_privileged_ipc_context(
        state.user_context(),
        &state.user_context().user_sid,
    );
    if payload.requires_elevation {
        if let Err(err) = guard.ensure_privileged_wof_root_allowed(&payload.target_root) {
            return WofPlanStepOutcome {
                receipt: StepReceipt {
                    step_id: step_id.to_string(),
                    status: StepStatus::Failed,
                    summary: "目标目录不在受权提权 WOF 应用根白名单内".to_string(),
                    error_code: Some(err.code().to_string()),
                    detail: Some(err.to_string()),
                },
                mutated_path: None,
                immediate_reclaim_bytes: 0,
                physical_expansion_bytes: 0,
                delta_unmeasured: false,
                was_cancelled: false,
            };
        }
        if let Err(err) = state.probe_wof_privileged_capability() {
            return WofPlanStepOutcome {
                receipt: StepReceipt {
                    step_id: step_id.to_string(),
                    status: StepStatus::Failed,
                    summary: err.message,
                    error_code: Some(err.code),
                    detail: err.detail,
                },
                mutated_path: None,
                immediate_reclaim_bytes: 0,
                physical_expansion_bytes: 0,
                delta_unmeasured: false,
                was_cancelled: false,
            };
        }
    }

    emit_progress(
        "collecting",
        "正在收集符合 WOF 安全条件的候选文件",
        true,
        Some(payload.target_root.clone()),
    );
    let known_ai = state.known_ai_weight_dirs_for_volume(&payload.volume);
    let collected = match collect_wof_compress_targets(
        Path::new(&payload.target_root),
        &guard,
        &known_ai,
        Some(cancel),
    ) {
        Ok(c) => c,
        Err(ActionError::Cancelled { message, .. }) => {
            return WofPlanStepOutcome {
                receipt: StepReceipt {
                    step_id: step_id.to_string(),
                    status: StepStatus::Cancelled,
                    summary: message,
                    error_code: Some("operation_cancelled".to_string()),
                    detail: None,
                },
                mutated_path: None,
                immediate_reclaim_bytes: 0,
                physical_expansion_bytes: 0,
                delta_unmeasured: false,
                was_cancelled: true,
            };
        }
        Err(err) => {
            return WofPlanStepOutcome {
                receipt: StepReceipt {
                    step_id: step_id.to_string(),
                    status: StepStatus::Failed,
                    summary: format!("收集 WOF 候选文件失败：{err}"),
                    error_code: Some(err.code().to_string()),
                    detail: Some(err.to_string()),
                },
                mutated_path: None,
                immediate_reclaim_bytes: 0,
                physical_expansion_bytes: 0,
                delta_unmeasured: false,
                was_cancelled: false,
            };
        }
    };

    if collected.targets.is_empty() {
        return WofPlanStepOutcome {
            receipt: StepReceipt {
                step_id: step_id.to_string(),
                status: StepStatus::Succeeded,
                summary: "目标目录当前无待压缩的新增候选文件".to_string(),
                error_code: None,
                detail: None,
            },
            mutated_path: None,
            immediate_reclaim_bytes: 0,
            physical_expansion_bytes: 0,
            delta_unmeasured: false,
            was_cancelled: false,
        };
    }

    let mut store = match WofLedgerStore::open_in_data_dir(state.data_dir()) {
        Ok(s) => s,
        Err(err) => {
            return WofPlanStepOutcome {
                receipt: StepReceipt {
                    step_id: step_id.to_string(),
                    status: StepStatus::Failed,
                    summary: format!("打开 WOF SQLite 台账失败：{err}"),
                    error_code: Some(err.code().to_string()),
                    detail: Some(err.to_string()),
                },
                mutated_path: None,
                immediate_reclaim_bytes: 0,
                physical_expansion_bytes: 0,
                delta_unmeasured: false,
                was_cancelled: false,
            };
        }
    };

    let batch_id = generate_wof_batch_id();
    let _active_guard = state.register_active_wof_batch(batch_id.clone());

    match run_wof_compression_session(
        &mut store,
        batch_id,
        &collected.volume,
        collected.volume_serial,
        &payload.target_root,
        payload.algorithm,
        &collected.targets,
        true,
        Some(cancel),
        |req, cancel_tok, prog| {
            let res = if payload.requires_elevation {
                state.execute_wof_batch_privileged(req, cancel_tok, prog)
            } else {
                state.execute_wof_batch_user(req, cancel_tok, prog)
            };
            res.map_err(command_err_to_action_err)
        },
        |ev| {
            emit_progress(&ev.phase, &ev.phase_label, ev.cancellable, ev.current_item);
        },
    ) {
        Ok(run) => {
            let saved = run.batch.saved_bytes();
            let status = if run.cancelled {
                StepStatus::Cancelled
            } else if run.batch.files_failed > 0 {
                StepStatus::Partial
            } else {
                StepStatus::Succeeded
            };
            let detail = serde_json::json!({
                "batch_id": run.batch.batch_id,
                "status": run.batch.status,
                "files_compressed": run.batch.files_compressed,
                "files_skipped": run.batch.files_skipped,
                "files_failed": run.batch.files_failed,
                "before_physical_bytes": run.batch.before_physical_bytes,
                "after_physical_bytes": run.batch.after_physical_bytes,
                "saved_bytes": saved,
                "audit_log_id": run.audit_log_id,
            })
            .to_string();
            WofPlanStepOutcome {
                receipt: StepReceipt {
                    step_id: step_id.to_string(),
                    status,
                    summary: format!(
                        "WOF 批次 {}：压缩 {} 个文件，跳过 {} 个，失败 {} 个",
                        run.batch.batch_id,
                        run.batch.files_compressed,
                        run.batch.files_skipped,
                        run.batch.files_failed
                    ),
                    error_code: if run.cancelled {
                        Some("operation_cancelled".to_string())
                    } else {
                        None
                    },
                    detail: Some(detail),
                },
                mutated_path: if run.batch.files_compressed > 0 {
                    Some(payload.target_root.clone())
                } else {
                    None
                },
                immediate_reclaim_bytes: saved,
                physical_expansion_bytes: 0,
                delta_unmeasured: false,
                was_cancelled: run.cancelled,
            }
        }
        Err(err) => WofPlanStepOutcome {
            receipt: StepReceipt {
                step_id: step_id.to_string(),
                status: StepStatus::Failed,
                summary: format!("WOF 压缩批次中断：{err}"),
                error_code: Some(err.code().to_string()),
                detail: Some(err.to_string()),
            },
            mutated_path: None,
            immediate_reclaim_bytes: 0,
            physical_expansion_bytes: 0,
            delta_unmeasured: true,
            was_cancelled: false,
        },
    }
}

/// Executes a `PlannedStepPayload::WofDecompress` step inside `execute_software_plan`.
pub(crate) fn execute_wof_undo_plan_step<Q, P>(
    state: &DesktopState,
    step_id: &str,
    payload: &WofUndoStepPayload,
    cancel: &CancelToken,
    query_free_bytes: &Q,
    emit_progress: &P,
) -> WofPlanStepOutcome
where
    Q: Fn(&str) -> Option<u64>,
    P: Fn(&str, &str, bool, Option<String>),
{
    if cancel.is_cancelled() {
        return WofPlanStepOutcome {
            receipt: StepReceipt {
                step_id: step_id.to_string(),
                status: StepStatus::Cancelled,
                summary: "WOF 撤销已取消".to_string(),
                error_code: Some("operation_cancelled".to_string()),
                detail: None,
            },
            mutated_path: None,
            immediate_reclaim_bytes: 0,
            physical_expansion_bytes: 0,
            delta_unmeasured: false,
            was_cancelled: true,
        };
    }

    match state.undo_wof_batch_locked_with(
        &payload.batch_id,
        Some(cancel),
        query_free_bytes,
        |requires_elevation, req, cancel_tok, prog| {
            let res = if requires_elevation {
                state.execute_wof_batch_privileged(req, cancel_tok, prog)
            } else {
                state.execute_wof_batch_user(req, cancel_tok, prog)
            };
            res.map_err(command_err_to_action_err)
        },
        |ev| {
            emit_progress(&ev.phase, &ev.phase_label, ev.cancellable, ev.current_item);
        },
    ) {
        Ok(report) => {
            let status = if report.cancelled {
                StepStatus::Cancelled
            } else if report.failed_count > 0 {
                StepStatus::Partial
            } else {
                StepStatus::Succeeded
            };
            let expansion = report
                .physical_bytes_after
                .saturating_sub(report.physical_bytes_before);
            let detail = serde_json::json!({
                "batch_id": report.batch.batch_id,
                "status": report.batch.status,
                "already_undone": report.already_undone,
                "decompressed_count": report.decompressed_count,
                "skipped_changed_count": report.skipped_changed_count,
                "failed_count": report.failed_count,
                "remaining_undoable_count": report.remaining_undoable_count,
                "physical_expansion_bytes": expansion,
            })
            .to_string();
            WofPlanStepOutcome {
                receipt: StepReceipt {
                    step_id: step_id.to_string(),
                    status,
                    summary: if report.already_undone {
                        format!("批次 {} 已无可撤销文件（幂等返回）", report.batch.batch_id)
                    } else {
                        format!(
                            "撤销批次 {}：还原 {} 个文件，因变更跳过 {} 个，失败 {} 个",
                            report.batch.batch_id,
                            report.decompressed_count,
                            report.skipped_changed_count,
                            report.failed_count
                        )
                    },
                    error_code: if report.cancelled {
                        Some("operation_cancelled".to_string())
                    } else {
                        None
                    },
                    detail: Some(detail),
                },
                mutated_path: if report.decompressed_count > 0 {
                    Some(payload.root_path.clone())
                } else {
                    None
                },
                immediate_reclaim_bytes: 0,
                physical_expansion_bytes: expansion,
                delta_unmeasured: false,
                was_cancelled: report.cancelled,
            }
        }
        Err(err) => WofPlanStepOutcome {
            receipt: StepReceipt {
                step_id: step_id.to_string(),
                status: StepStatus::Failed,
                summary: err.message,
                error_code: Some(err.code),
                detail: err.detail,
            },
            mutated_path: None,
            immediate_reclaim_bytes: 0,
            physical_expansion_bytes: 0,
            delta_unmeasured: false,
            was_cancelled: false,
        },
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    use core_actions::{
        ReparsePointKind, WofAlgorithm, WofCompressOutcome, WofEstimateUnavailableReason,
        WofFileProbe, WofRuntime, WofRuntimeError, WofVolumeInfo,
    };
    use core_protocol::{
        BackendKind, CancelToken, DataDirMode, DataDirResolution, HelperStatus,
        InstalledSoftwareInventoryPayload, IpcError, IpcErrorCode, IpcProgressEvent, PongInfo,
        PrivilegedBackend, ScanVolumeIpcOutput, ScanVolumeIpcRequest, UserContext,
    };
    use core_rules::EnvContext;

    use super::*;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "dp-desktop-wof-{label}-{}-{nanos:x}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct CountingBackend {
        calls: AtomicUsize,
    }
    impl CountingBackend {
        fn new() -> Self {
            Self {
                calls: AtomicUsize::new(0),
            }
        }
    }
    impl PrivilegedBackend for CountingBackend {
        fn backend_kind(&self) -> BackendKind {
            BackendKind::OnDemandHelper
        }
        fn status(&self) -> HelperStatus {
            HelperStatus::stopped(BackendKind::OnDemandHelper, 300_000)
        }
        fn ping(&self, _: &UserContext) -> Result<PongInfo, IpcError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(IpcError::new(
                IpcErrorCode::UnsupportedCommand,
                "unexpected",
            ))
        }
        fn scan_volume(
            &self,
            _: &UserContext,
            _: &ScanVolumeIpcRequest,
        ) -> Result<ScanVolumeIpcOutput, IpcError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(IpcError::new(
                IpcErrorCode::UnsupportedCommand,
                "unexpected",
            ))
        }
        fn collect_software_inventory(
            &self,
            _: &UserContext,
        ) -> Result<InstalledSoftwareInventoryPayload, IpcError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(IpcError::new(
                IpcErrorCode::UnsupportedCommand,
                "unexpected",
            ))
        }
        fn execute_command_template_with_progress(
            &self,
            _: &UserContext,
            _: &str,
            _: bool,
            _: Option<&CancelToken>,
            _: &mut dyn FnMut(IpcProgressEvent),
        ) -> Result<String, IpcError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(IpcError::new(
                IpcErrorCode::UnsupportedCommand,
                "unexpected",
            ))
        }
        fn shutdown(&self) -> Result<(), IpcError> {
            Ok(())
        }
    }

    fn build_test_state(dir: &Path) -> (DesktopState, Arc<CountingBackend>) {
        let data_root = dir.join("data");
        fs::create_dir_all(&data_root).unwrap();
        let profile = dir.join("Users").join("RealAlice");
        let local_app_data = profile.join("AppData").join("Local");
        let user_ctx = UserContext {
            user_sid: "S-1-5-21-1-2-3-1001".to_string(),
            user_profile: profile.to_string_lossy().to_string(),
            local_app_data: local_app_data.to_string_lossy().to_string(),
            username: Some("RealAlice".to_string()),
            user_env_overrides: BTreeMap::new(),
        };
        let env_ctx = EnvContext::from_user_context(
            &user_ctx.user_profile,
            Some(&user_ctx.local_app_data),
            &user_ctx.user_env_overrides,
        );
        let repo_rules = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("rules");
        let backend = Arc::new(CountingBackend::new());
        let state = DesktopState::initialize_with(
            "0.1.0-test".to_string(),
            DataDirResolution {
                root: data_root.clone(),
                mode: DataDirMode::Portable,
                portable_candidate: data_root,
                fallback_reason: None,
            },
            &repo_rules,
            env_ctx,
            user_ctx,
            false,
            Arc::clone(&backend) as Arc<dyn PrivilegedBackend>,
        )
        .unwrap();
        (state, backend)
    }

    struct StubWofRuntime {
        fs_name: String,
        wof_supported: bool,
        free_bytes: u64,
        system_temp: PathBuf,
        created_dirs: Mutex<Vec<PathBuf>>,
    }

    impl StubWofRuntime {
        fn ntfs(system_temp: PathBuf) -> Self {
            Self {
                fs_name: "NTFS".to_string(),
                wof_supported: true,
                free_bytes: 500 * 1024 * 1024,
                system_temp,
                created_dirs: Mutex::new(Vec::new()),
            }
        }
    }

    impl WofRuntime for StubWofRuntime {
        fn query_volume_info(&self, volume: &str) -> Result<WofVolumeInfo, WofRuntimeError> {
            Ok(WofVolumeInfo {
                volume: volume.to_ascii_uppercase(),
                filesystem: self.fs_name.clone(),
                volume_serial: 0x1234_5678,
                cluster_size_bytes: 4096,
                free_bytes_available: self.free_bytes,
            })
        }

        fn probe_file(
            &self,
            _path: &Path,
            logical_bytes: u64,
        ) -> Result<WofFileProbe, WofRuntimeError> {
            Ok(WofFileProbe {
                hard_link_count: 1,
                reparse_kind: ReparsePointKind::None,
                physical_bytes: logical_bytes,
            })
        }

        fn create_protected_temp_dir(
            &self,
            parent: &Path,
            name: &str,
        ) -> Result<PathBuf, WofRuntimeError> {
            let p = parent.join(name);
            fs::create_dir(&p).map_err(|e| WofRuntimeError::Other(e.to_string()))?;
            self.created_dirs.lock().unwrap().push(p.clone());
            Ok(p)
        }

        fn physical_size(&self, _path: &Path, fallback_logical: u64) -> u64 {
            fallback_logical
        }

        fn compress_temp_file(
            &self,
            path: &Path,
            _algorithm: WofAlgorithm,
            _verify_backing: bool,
        ) -> Result<WofCompressOutcome, WofRuntimeError> {
            if !self.wof_supported {
                return Err(WofRuntimeError::Unsupported("wof disabled".into()));
            }
            let len = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            Ok(WofCompressOutcome::Compressed {
                after_physical_bytes: len / 2,
            })
        }

        fn copy_sample_file(
            &self,
            src: &Path,
            dst: &Path,
            max_bytes: u64,
            _cancel: Option<&CancelToken>,
        ) -> Result<u64, WofRuntimeError> {
            let bytes = fs::read(src).map_err(|e| WofRuntimeError::Other(e.to_string()))?;
            let take = bytes.len().min(max_bytes as usize);
            fs::write(dst, &bytes[..take]).map_err(|e| WofRuntimeError::Other(e.to_string()))?;
            Ok(take as u64)
        }

        fn system_temp_dir(&self) -> PathBuf {
            self.system_temp.clone()
        }
    }

    #[test]
    fn desktop_estimate_wof_maps_errors_uses_user_context_and_never_calls_backend() {
        let dir = TempDir::new("bridge");
        let (state, backend) = build_test_state(&dir.0);
        let root = dir.0.join("MyApp");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("code.dll"), vec![b'A'; 16 * 1024]).unwrap();

        let stub = StubWofRuntime::ntfs(dir.0.clone());
        let dto = state
            .estimate_wof_compression_with(
                &EstimateWofCompressionRequest {
                    target_path: root.display().to_string(),
                    algorithm: WofAlgorithm::Xpress8k,
                    task_id: None,
                },
                &stub,
            )
            .expect("estimate should succeed");

        assert_eq!(dto.algorithm, WofAlgorithm::Xpress8k);
        assert_eq!(dto.sampled_files, 1);
        assert_eq!(
            dto.estimated_reclaim.as_ref().map(|r| r.basis.as_str()),
            Some("sampled_wof")
        );
        assert!(!dto.worth_compressing, "16 KiB saving is < 100 MiB");
        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);

        // Preferred same-volume temp dir (data_root) was used and RAII-cleaned up.
        let created_dirs = stub.created_dirs.lock().unwrap();
        assert_eq!(created_dirs.len(), 1);
        assert!(created_dirs[0].starts_with(dir.0.join("data")));
        assert!(
            !created_dirs[0].exists(),
            "temp dir leaked: {}",
            created_dirs[0].display()
        );
        drop(created_dirs);

        // Non-NTFS volume returns `unsupported_filesystem`.
        let exfat = StubWofRuntime {
            fs_name: "exFAT".to_string(),
            ..StubWofRuntime::ntfs(dir.0.clone())
        };
        let err = state
            .estimate_wof_compression_with(
                &EstimateWofCompressionRequest {
                    target_path: root.display().to_string(),
                    algorithm: WofAlgorithm::Lzx,
                    task_id: None,
                },
                &exfat,
            )
            .expect_err("exFAT must be rejected");
        assert_eq!(err.code, "unsupported_filesystem");

        // Low temp space returns Ok with `estimated_reclaim: None`.
        let tight = StubWofRuntime {
            free_bytes: 2 * 1024 * 1024,
            ..StubWofRuntime::ntfs(dir.0.clone())
        };
        let tight_dto = state
            .estimate_wof_compression_with(
                &EstimateWofCompressionRequest {
                    target_path: root.display().to_string(),
                    algorithm: WofAlgorithm::Xpress8k,
                    task_id: None,
                },
                &tight,
            )
            .expect("tight space returns Ok(None)");
        assert!(tight_dto.estimated_reclaim.is_none());
        assert_eq!(
            tight_dto.unavailable_reason,
            Some(WofEstimateUnavailableReason::InsufficientTempSpace)
        );

        // Anti-cheat target is rejected via PathGuard::ensure_compress_allowed_on_disk.
        let eac = root.join("EasyAntiCheat");
        fs::create_dir_all(&eac).unwrap();
        let eac_err = state
            .estimate_wof_compression_with(
                &EstimateWofCompressionRequest {
                    target_path: eac.display().to_string(),
                    algorithm: WofAlgorithm::Xpress8k,
                    task_id: None,
                },
                &stub,
            )
            .expect_err("EasyAntiCheat target must be blocked");
        assert_eq!(eac_err.code, "blacklist_blocked");

        // User-context-specific protected path (RealAlice\AppData\Local\Packages) is blocked.
        let pkg = dir
            .0
            .join("Users")
            .join("RealAlice")
            .join("AppData")
            .join("Local")
            .join("Packages")
            .join("SomeApp");
        fs::create_dir_all(&pkg).unwrap();
        let pkg_err = state
            .estimate_wof_compression_with(
                &EstimateWofCompressionRequest {
                    target_path: pkg.display().to_string(),
                    algorithm: WofAlgorithm::Xpress8k,
                    task_id: None,
                },
                &stub,
            )
            .expect_err("RealAlice Packages must be blocked");
        assert_eq!(pkg_err.code, "blacklist_blocked");
        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
    }

    struct CapabilityStubBackend {
        capabilities: Vec<String>,
        ping_calls: AtomicUsize,
        exec_calls: AtomicUsize,
        last_template_json: Mutex<Option<String>>,
    }

    impl CapabilityStubBackend {
        fn new(capabilities: Vec<String>) -> Self {
            Self {
                capabilities,
                ping_calls: AtomicUsize::new(0),
                exec_calls: AtomicUsize::new(0),
                last_template_json: Mutex::new(None),
            }
        }
    }

    impl PrivilegedBackend for CapabilityStubBackend {
        fn backend_kind(&self) -> BackendKind {
            BackendKind::OnDemandHelper
        }
        fn status(&self) -> HelperStatus {
            HelperStatus::stopped(BackendKind::OnDemandHelper, 300_000)
        }
        fn ping(&self, _: &UserContext) -> Result<PongInfo, IpcError> {
            self.ping_calls.fetch_add(1, Ordering::SeqCst);
            Ok(PongInfo {
                helper_pid: 7777,
                helper_version: if self.capabilities.is_empty() {
                    "1.5.0".to_string()
                } else {
                    "1.6.0".to_string()
                },
                is_elevated: true,
                uptime_ms: 50,
                idle_timeout_ms: 300_000,
                remaining_idle_ms: 299_950,
                capabilities: self.capabilities.clone(),
            })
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
        fn execute_command_template_with_progress(
            &self,
            _: &UserContext,
            template_json: &str,
            _: bool,
            _: Option<&CancelToken>,
            _: &mut dyn FnMut(IpcProgressEvent),
        ) -> Result<String, IpcError> {
            self.exec_calls.fetch_add(1, Ordering::SeqCst);
            *self.last_template_json.lock().unwrap() = Some(template_json.to_string());
            let wof_report = WofBatchExecutionReport {
                mode: core_actions::WofCompactMode::Compress,
                algorithm: WofAlgorithm::Xpress8k,
                target_root: r"C:\Program Files\DemoApp".to_string(),
                volume_serial: 0x1122_3344,
                total_entries: 1,
                succeeded_count: 1,
                skipped_count: 0,
                failed_count: 0,
                before_physical_bytes: 65_536,
                after_physical_bytes: 16_384,
                used_compact_fallback: false,
                entries: vec![core_actions::WofFileOutcome {
                    rel_path: r"bin\app.dll".to_string(),
                    status: core_actions::WofFileOutcomeStatus::Compressed,
                    engine: Some(core_actions::WofExecutionEngine::NativeHandleIoctl),
                    file_id: 42,
                    volume_serial: 0x1122_3344,
                    logical_bytes: Some(65_536),
                    before_provider: Some(0),
                    before_physical_bytes: Some(65_536),
                    before_mtime_ms: Some(1_700_000_000_000),
                    after_provider: Some(2),
                    after_algorithm: Some(WofAlgorithm::Xpress8k),
                    after_physical_bytes: Some(16_384),
                    note: None,
                }],
                warnings: Vec::new(),
            };
            let report = CommandExecutionReport {
                template_id: "wof_compact_privileged".to_string(),
                target_summary: r"C:\Program Files\DemoApp (1 file(s))".to_string(),
                requires_elevation: true,
                reclaimed_bytes: 49_152,
                steps: Vec::new(),
                vhdx_stats: None,
                wof_report: Some(wof_report),
                msix_outcome: None,
                warnings: Vec::new(),
            };
            Ok(serde_json::to_string(&report).unwrap())
        }
        fn shutdown(&self) -> Result<(), IpcError> {
            Ok(())
        }
    }

    fn build_state_with_cap_backend(
        dir: &Path,
        backend: Arc<CapabilityStubBackend>,
    ) -> DesktopState {
        let data_root = dir.join("data");
        fs::create_dir_all(&data_root).unwrap();
        let profile = dir.join("Users").join("RealAlice");
        let local_app_data = profile.join("AppData").join("Local");
        let user_ctx = UserContext {
            user_sid: "S-1-5-21-1-2-3-1001".to_string(),
            user_profile: profile.to_string_lossy().to_string(),
            local_app_data: local_app_data.to_string_lossy().to_string(),
            username: Some("RealAlice".to_string()),
            user_env_overrides: BTreeMap::new(),
        };
        let env_ctx = EnvContext::from_user_context(
            &user_ctx.user_profile,
            Some(&user_ctx.local_app_data),
            &user_ctx.user_env_overrides,
        );
        let repo_rules = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("rules");
        DesktopState::initialize_with(
            "0.1.0-test".to_string(),
            DataDirResolution {
                root: data_root.clone(),
                mode: DataDirMode::Portable,
                portable_candidate: data_root,
                fallback_reason: None,
            },
            &repo_rules,
            env_ctx,
            user_ctx,
            false,
            backend as Arc<dyn PrivilegedBackend>,
        )
        .unwrap()
    }

    fn sample_privileged_wof_req() -> WofCompactBatchRequest {
        WofCompactBatchRequest {
            mode: core_actions::WofCompactMode::Compress,
            algorithm: WofAlgorithm::Xpress8k,
            target_root: r"C:\Program Files\DemoApp".to_string(),
            relative_paths: vec![core_actions::WofTargetEntry {
                rel_path: r"bin\app.dll".to_string(),
                file_id: 42,
                volume_serial: 0x1122_3344,
                expected_before_state: core_actions::WofExpectedBeforeState::Uncompressed {
                    logical_bytes: Some(65_536),
                },
            }],
            allow_compact_fallback: true,
        }
    }

    #[test]
    fn e44c_desktop_rejects_legacy_backend_without_downgrade_and_dispatches_capable_backend() {
        let dir = TempDir::new("cap");
        let legacy_backend = Arc::new(CapabilityStubBackend::new(Vec::new()));
        let legacy_state =
            build_state_with_cap_backend(&dir.0.join("legacy"), legacy_backend.clone());

        let req = sample_privileged_wof_req();
        let err = legacy_state
            .execute_wof_batch_privileged(&req, None, &mut |_| {})
            .expect_err("legacy backend without capability must be rejected");
        assert_eq!(err.code, "unsupported_command");
        assert_eq!(legacy_backend.ping_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            legacy_backend.exec_calls.load(Ordering::SeqCst),
            0,
            "legacy backend must never receive WofCompactPrivileged or silently downgrade"
        );

        // Non-whitelisted target root fails locally before even pinging the backend.
        let mut bad_root_req = req.clone();
        bad_root_req.target_root = r"C:\RandomUnlisted\App".to_string();
        let bad_err = legacy_state
            .execute_wof_batch_privileged(&bad_root_req, None, &mut |_| {})
            .expect_err("non-whitelisted root must be rejected");
        assert_eq!(bad_err.code, "invalid_command_parameter");
        assert_eq!(legacy_backend.ping_calls.load(Ordering::SeqCst), 1);

        // Capable backend passes probe and executes WofCompactPrivileged.
        let modern_backend = Arc::new(CapabilityStubBackend::new(vec![
            CAP_WOF_COMPACT_PRIVILEGED_V1.to_string(),
        ]));
        let modern_state =
            build_state_with_cap_backend(&dir.0.join("modern"), modern_backend.clone());
        let report = modern_state
            .execute_wof_batch_privileged(&req, None, &mut |_| {})
            .expect("capable backend should succeed");
        assert_eq!(report.succeeded_count, 1);
        assert_eq!(modern_backend.ping_calls.load(Ordering::SeqCst), 1);
        assert_eq!(modern_backend.exec_calls.load(Ordering::SeqCst), 1);
        let sent = modern_backend
            .last_template_json
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        assert!(sent.contains("\"wof_compact_privileged\""));
        assert!(!sent.contains("file_list_path"));

        // `execute_wof_batch_user` runs locally and NEVER touches PrivilegedBackend.
        let user_root = dir.0.join("user_app");
        fs::create_dir_all(&user_root).unwrap();
        let user_file = user_root.join("payload.bin");
        fs::write(&user_file, vec![b'Z'; 64 * 1024]).unwrap();
        let entry = core_actions::probe_wof_target_entry(
            &user_root,
            "payload.bin",
            core_actions::WofCompactMode::Compress,
        )
        .expect("probe user file");
        let user_req = WofCompactBatchRequest {
            mode: core_actions::WofCompactMode::Compress,
            algorithm: WofAlgorithm::Xpress8k,
            target_root: user_root.display().to_string(),
            relative_paths: vec![entry],
            allow_compact_fallback: true,
        };
        let user_report = modern_state
            .execute_wof_batch_user(&user_req, None, &mut |_| {})
            .expect("user batch should execute locally");
        assert_eq!(user_report.total_entries, 1);
        assert_eq!(modern_backend.exec_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn e44d_startup_recovery_and_list_wof_batches_pagination() {
        let dir = TempDir::new("startup-rec");
        let data_root = dir.0.join("data");
        fs::create_dir_all(&data_root).unwrap();
        let db_path = data_root.join("diskpulse.db");

        // Pre-populate diskpulse.db with a stale crashed `running` batch and a `completed` batch.
        {
            let mut store = WofLedgerStore::open(&db_path).unwrap();
            store
                .begin_batch(&core_actions::NewWofBatch {
                    batch_id: "crashed-before-restart".to_string(),
                    volume: "C:".to_string(),
                    volume_serial: 0x1020_3040,
                    root_path: r"C:\Apps\Crashed".to_string(),
                    algorithm: WofAlgorithm::Xpress8k,
                    total_candidates: 4,
                    created_at_ms: Some(1_700_000_000_000),
                })
                .unwrap();
            store
                .commit_compress_sub_batch(
                    "crashed-before-restart",
                    &[core_actions::WofEntryRecord {
                        batch_id: "crashed-before-restart".to_string(),
                        rel_path: r"mod.dll".to_string(),
                        file_id: 7001,
                        before_provider: 0,
                        before_logical_bytes: 102_400,
                        before_physical_bytes: 102_400,
                        before_mtime_ms: 1_699_000_000_000,
                        after_provider: Some(core_actions::WOF_PROVIDER_FILE),
                        after_algorithm: Some(WofAlgorithm::Xpress8k),
                        after_physical_bytes: Some(32_768),
                        status: core_actions::WofEntryStatus::Compressed,
                        error_note: None,
                    }],
                    Some(1_700_000_001_000),
                )
                .unwrap();

            store
                .begin_batch(&core_actions::NewWofBatch {
                    batch_id: "completed-older".to_string(),
                    volume: "D:".to_string(),
                    volume_serial: 0x5060_7080,
                    root_path: r"D:\Games\Older".to_string(),
                    algorithm: WofAlgorithm::Lzx,
                    total_candidates: 1,
                    created_at_ms: Some(1_699_000_000_000),
                })
                .unwrap();
            store
                .finish_batch("completed-older", false, Some(1_699_000_005_000))
                .unwrap();
        }

        // DesktopState startup MUST automatically recover stale `running` -> `interrupted`.
        let (state, _backend) = build_test_state(&dir.0);

        // Insert a live active batch and register it as in-progress.
        {
            let mut store = WofLedgerStore::open_in_data_dir(state.data_dir()).unwrap();
            store
                .begin_batch(&core_actions::NewWofBatch {
                    batch_id: "live-active-batch".to_string(),
                    volume: "C:".to_string(),
                    volume_serial: 0x1020_3040,
                    root_path: r"C:\Apps\Live".to_string(),
                    algorithm: WofAlgorithm::Xpress16k,
                    total_candidates: 2,
                    created_at_ms: Some(1_700_000_010_000),
                })
                .unwrap();
        }
        let _active_guard = state.register_active_wof_batch("live-active-batch".to_string());

        let page1 = state
            .list_wof_batches(&ListWofBatchesRequest {
                volume: None,
                status: None,
                limit: Some(2),
                offset: Some(0),
            })
            .expect("list page 1");
        assert_eq!(page1.total_count, 3);
        assert_eq!(page1.filtered_count, 3);
        assert!(page1.has_more);
        assert_eq!(page1.recovered_interrupted_count, 0);
        assert_eq!(page1.items.len(), 2);
        // Newest is still `running` because it is registered active!
        assert_eq!(page1.items[0].batch_id, "live-active-batch");
        assert_eq!(page1.items[0].status, WofBatchStatus::Running);
        assert!(!page1.items[0].can_undo);
        // Second is `crashed-before-restart`, recovered to `interrupted` at startup, still undoable!
        assert_eq!(page1.items[1].batch_id, "crashed-before-restart");
        assert_eq!(page1.items[1].status, WofBatchStatus::Interrupted);
        assert!(page1.items[1].can_undo);
        assert_eq!(page1.items[1].undoable_files, 1);
        assert_eq!(page1.items[1].saved_bytes, 69_632);

        let page2 = state
            .list_wof_batches(&ListWofBatchesRequest {
                volume: None,
                status: None,
                limit: Some(2),
                offset: Some(2),
            })
            .expect("list page 2");
        assert!(!page2.has_more);
        assert_eq!(page2.items.len(), 1);
        assert_eq!(page2.items[0].batch_id, "completed-older");

        // Drop active guard; next `list_wof_batches` marks stale `live-active-batch` as `interrupted`.
        drop(_active_guard);
        let after_drop = state
            .list_wof_batches(&ListWofBatchesRequest {
                volume: Some("c:".to_string()),
                status: Some(WofBatchStatus::Interrupted),
                limit: Some(10),
                offset: None,
            })
            .expect("list interrupted on C:");
        assert_eq!(after_drop.recovered_interrupted_count, 1);
        assert_eq!(after_drop.filtered_count, 2);
        assert_eq!(after_drop.items.len(), 2);
    }

    #[test]
    fn e44d_core_mft_record_722_755_wof_accounting_cross_check() {
        // Exact WOF fixture matching `crates/core-mft/src/record.rs:722-755`:
        // unnamed sparse $DATA (logical=102_400, compressed_size=0) + named "WofCompressedData"
        // (allocated=32_768, data_size=30_000), reparse_tag=IO_REPARSE_TAG_WOF.
        let mut merger = core_mft::MftRecordMerger::default();
        merger.push_record(core_mft::ParsedRawRecord {
            frn: 41,
            header: core_mft::FileRecordHeader {
                usa_offset: 0x30,
                usa_count: 3,
                lsn: 1,
                sequence_number: 1,
                hard_link_count: 1,
                first_attr_offset: 0x38,
                flags: core_mft::FILE_RECORD_FLAG_IN_USE,
                used_size: 0x100,
                allocated_size: 1024,
                base_file_record: None,
                next_attr_id: 4,
                record_number: Some(41),
            },
            standard_info: None,
            names: vec![],
            data_extents: vec![
                core_mft::RawDataExtent {
                    name: String::new(),
                    is_resident: false,
                    flags: core_mft::ATTR_FLAG_SPARSE,
                    compression_unit: 0,
                    lowest_vcn: 0,
                    highest_vcn: 24,
                    header_allocated_size: 102_400,
                    header_data_size: 102_400,
                    header_compressed_size: Some(0),
                    non_sparse_clusters: None,
                },
                core_mft::RawDataExtent {
                    name: "WofCompressedData".to_string(),
                    is_resident: false,
                    flags: 0,
                    compression_unit: 0,
                    lowest_vcn: 0,
                    highest_vcn: 7,
                    header_allocated_size: 32_768,
                    header_data_size: 30_000,
                    header_compressed_size: None,
                    non_sparse_clusters: None,
                },
            ],
            reparse_tag: Some(core_mft::IO_REPARSE_TAG_WOF),
        });

        let (mft_records, _) = merger.finish(4096);
        assert_eq!(mft_records.len(), 1);
        assert_eq!(mft_records[0].allocated_size, 32_768);
        assert_eq!(mft_records[0].logical_size, 102_400);
        assert_eq!(
            mft_records[0].reparse_tag,
            Some(core_mft::IO_REPARSE_TAG_WOF)
        );

        // Cross-check identical values in WofLedgerStore + list_wof_batches + undo space precheck.
        let dir = TempDir::new("mft-acct");
        let (state, _backend) = build_test_state(&dir.0);
        let mut store = WofLedgerStore::open_in_data_dir(state.data_dir()).unwrap();
        store
            .begin_batch(&core_actions::NewWofBatch {
                batch_id: "mft-check".to_string(),
                volume: "C:".to_string(),
                volume_serial: 0x0041_0041,
                root_path: r"C:\Apps\MftCheck".to_string(),
                algorithm: WofAlgorithm::Xpress8k,
                total_candidates: 1,
                created_at_ms: Some(1_700_000_000_000),
            })
            .unwrap();
        store
            .commit_compress_sub_batch(
                "mft-check",
                &[core_actions::WofEntryRecord {
                    batch_id: "mft-check".to_string(),
                    rel_path: "wof_fixture.dll".to_string(),
                    file_id: mft_records[0].frn,
                    before_provider: 0,
                    before_logical_bytes: mft_records[0].logical_size,
                    before_physical_bytes: mft_records[0].logical_size,
                    before_mtime_ms: 1_700_000_000_000,
                    after_provider: Some(core_actions::WOF_PROVIDER_FILE),
                    after_algorithm: Some(WofAlgorithm::Xpress8k),
                    after_physical_bytes: Some(mft_records[0].allocated_size),
                    status: core_actions::WofEntryStatus::Compressed,
                    error_note: None,
                }],
                Some(1_700_000_001_000),
            )
            .unwrap();
        let (batch, _) = store
            .finish_batch("mft-check", false, Some(1_700_000_002_000))
            .unwrap();

        let expected_saved = mft_records[0].logical_size - mft_records[0].allocated_size;
        assert_eq!(expected_saved, 69_632);
        assert_eq!(batch.saved_bytes(), expected_saved);

        let listed = state
            .list_wof_batches(&ListWofBatchesRequest::default())
            .unwrap();
        assert_eq!(listed.items.len(), 1);
        assert_eq!(listed.items[0].before_physical_bytes, 102_400);
        assert_eq!(listed.items[0].after_physical_bytes, 32_768);
        assert_eq!(listed.items[0].saved_bytes, expected_saved);
        assert_eq!(
            listed.items[0].undo_required_space_bytes,
            expected_saved + core_actions::WOF_UNDO_SPACE_HEADROOM_BYTES
        );
    }

    #[cfg(windows)]
    #[test]
    fn e44d_desktop_wof_plan_compress_upgrade_skip_and_idempotent_undo_e2e() {
        let dir = TempDir::new("e2e-plan");
        let (state, backend) = build_test_state(&dir.0);
        let app_root = dir.0.join("LocalUserApp");
        fs::create_dir_all(app_root.join("lib")).unwrap();

        let payload: Vec<u8> = b"DiskPulse-Desktop-WOF-E2E-Compressible-Data-0123456789"
            .iter()
            .copied()
            .cycle()
            .take(256 * 1024)
            .collect();
        let keep_file = app_root.join("lib").join("keep.dll");
        let upgrade_file = app_root.join("lib").join("upgrade.dll");
        fs::write(&keep_file, &payload).unwrap();
        fs::write(&upgrade_file, &payload).unwrap();

        let vol = extract_volume_prefix(&app_root.to_string_lossy()).expect("drive letter");
        let mut opts = BTreeMap::new();
        opts.insert(
            "algorithm".to_string(),
            serde_json::Value::String("xpress8k".to_string()),
        );

        let plan = state
            .preview_software_plan(&PreviewSoftwarePlanRequest {
                recipe_kind: RecipeKind::WofInPlaceCompress,
                volume: vol.clone(),
                software_id: None,
                clean_mode: None,
                quarantine_policy: None,
                target_path: Some(app_root.to_string_lossy().to_string()),
                options: opts,
            })
            .expect("preview WofInPlaceCompress");
        assert_eq!(plan.recipe_kind, RecipeKind::WofInPlaceCompress);
        assert_eq!(plan.reversibility, PlanReversibility::Reversible);
        assert!(!plan.requires_elevation);
        assert!(plan.estimated_reclaim.is_some());

        let receipt = state
            .execute_software_plan(&crate::actions::ExecuteSoftwarePlanRequest {
                plan_id: plan.plan_id.clone(),
                selected_optional_step_ids: Vec::new(),
                accepted_confirmation_keys: Vec::new(),
                task_id: None,
            })
            .expect("execute WofInPlaceCompress");
        assert_eq!(
            receipt.overall_status,
            crate::actions::PlanOverallStatus::Succeeded
        );
        assert!(
            receipt
                .space_delta
                .target_physical_delta
                .bytes
                .is_some_and(|b| b < 0),
            "target physical delta must be negative after WOF compression: {:?}",
            receipt.space_delta.target_physical_delta
        );
        // Normal user directory must NEVER touch PrivilegedBackend.
        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);

        let listed = state
            .list_wof_batches(&ListWofBatchesRequest::default())
            .expect("list batches");
        assert_eq!(listed.items.len(), 1);
        let batch_id = listed.items[0].batch_id.clone();
        assert_eq!(listed.items[0].status, WofBatchStatus::Completed);
        assert_eq!(listed.items[0].files_compressed, 2);
        assert_eq!(listed.items[0].undoable_files, 2);
        assert!(listed.items[0].saved_bytes > 0);
        assert!(listed.items[0].can_undo);

        // Low-space precheck rejects BEFORE decompressing anything.
        let low_space_err = state
            .undo_wof_batch_locked_with(
                &batch_id,
                None,
                &|_| Some(1024),
                |_, _, _, _| unreachable!("must not dispatch when free space is insufficient"),
                |_| {},
            )
            .expect_err("insufficient space must block undo");
        assert_eq!(low_space_err.code, "insufficient_space");

        // Simulate app upgrade replacing `upgrade.dll`.
        let new_bytes = b"APP-V2-UPGRADED-BINARY-CONTENT".repeat(500);
        fs::remove_file(&upgrade_file).unwrap();
        fs::write(&upgrade_file, &new_bytes).unwrap();

        // Execute desktop `undo_wof_batch`.
        let undo_res = state
            .undo_wof_batch(&UndoWofBatchRequest {
                batch_id: batch_id.clone(),
                task_id: None,
            })
            .expect("undo_wof_batch");
        assert!(!undo_res.already_undone);
        assert_eq!(undo_res.decompressed_count, 1);
        assert_eq!(undo_res.skipped_changed_count, 1);
        assert_eq!(undo_res.failed_count, 0);
        assert_eq!(undo_res.batch.status, WofBatchStatus::PartialUndone);
        assert_eq!(fs::read(&keep_file).unwrap(), payload);
        assert_eq!(fs::read(&upgrade_file).unwrap(), new_bytes);

        // Second call is strictly idempotent.
        let undo_again = state
            .undo_wof_batch(&UndoWofBatchRequest {
                batch_id: batch_id.clone(),
                task_id: None,
            })
            .expect("idempotent second undo_wof_batch");
        assert!(undo_again.already_undone);
        assert_eq!(undo_again.decompressed_count, 0);
        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn p1_3_wof_batch_dto_keeps_can_undo_true_for_undo_failed_entries_until_retry_succeeds() {
        use core_actions::{
            WofBatchEntryCounts, WofBatchRecord, WofEntryStatus, WofFileOutcome,
            WofFileOutcomeStatus, WofLedgerStore, WofUndoUpdate,
        };

        let sample_batch = WofBatchRecord {
            batch_id: "b-retry".to_string(),
            volume: "C:".to_string(),
            volume_serial: 0x1111,
            root_path: r"C:\Apps\Demo".to_string(),
            algorithm: WofAlgorithm::Xpress8k,
            created_at_ms: 1_700_000_000_000,
            updated_at_ms: 1_700_000_000_000,
            status: WofBatchStatus::PartialUndone,
            total_candidates: 2,
            files_compressed: 2,
            files_skipped: 0,
            files_failed: 0,
            before_physical_bytes: 2_000_000,
            after_physical_bytes: 1_000_000,
            undone_at_ms: None,
        };
        let counts_with_failed = WofBatchEntryCounts {
            undoable_compressed: 1,
            undone: 1,
            undo_skipped_changed: 0,
            undo_failed: 1,
            skipped: 0,
            failed: 0,
            undo_expansion_bytes: 500_000,
        };
        let dto = WofBatchItemDto::from_parts(sample_batch, counts_with_failed);
        assert!(dto.can_undo);
        assert_eq!(dto.undoable_files, 1);
        assert_eq!(dto.undo_failed_files, 1);
        assert!(dto.undo_required_space_bytes > 500_000);

        // End-to-end DesktopState ledger query + retry through `list_wof_batches` & `undo_wof_batch_locked_with`.
        let temp = TempDir::new("wof_p1_3_retry");
        let app_dir = temp.0.join("app");
        fs::create_dir_all(&app_dir).unwrap();
        let (state, _backend) = build_test_state(&temp.0);

        let mut store = WofLedgerStore::open_in_data_dir(state.data_dir()).unwrap();
        let new_batch = core_actions::NewWofBatch {
            batch_id: "b-desktop-retry".to_string(),
            volume: "C:".to_string(),
            volume_serial: 0x2222,
            root_path: app_dir.to_string_lossy().into_owned(),
            algorithm: WofAlgorithm::Xpress8k,
            total_candidates: 1,
            created_at_ms: Some(1_700_000_000_000),
        };
        store.begin_batch(&new_batch).unwrap();
        store
            .commit_compress_sub_batch(
                "b-desktop-retry",
                &[core_actions::WofEntryRecord {
                    batch_id: "b-desktop-retry".to_string(),
                    rel_path: r"bin\locked.exe".to_string(),
                    file_id: 777,
                    before_provider: 0,
                    before_logical_bytes: 2_000_000,
                    before_physical_bytes: 2_000_000,
                    before_mtime_ms: 1_700_000_000_000,
                    after_provider: Some(core_actions::WOF_PROVIDER_FILE),
                    after_algorithm: Some(WofAlgorithm::Xpress8k),
                    after_physical_bytes: Some(1_000_000),
                    status: WofEntryStatus::Compressed,
                    error_note: None,
                }],
                Some(1_700_000_001_000),
            )
            .unwrap();
        store
            .finish_batch("b-desktop-retry", false, Some(1_700_000_002_000))
            .unwrap();
        // Simulate first undo hitting a transient lock -> `undo_failed` + `partial_undone`.
        store
            .commit_undo_sub_batch(
                "b-desktop-retry",
                &[WofUndoUpdate {
                    rel_path: r"bin\locked.exe".to_string(),
                    status: WofEntryStatus::UndoFailed,
                    error_note: Some("locked by running app".to_string()),
                }],
                Some(1_700_000_003_000),
            )
            .unwrap();
        store
            .finalize_undo_batch(
                "b-desktop-retry",
                false,
                0,
                0,
                1,
                1_000_000,
                1_000_000,
                Some(1_700_000_004_000),
            )
            .unwrap();
        drop(store);

        let listed = state
            .list_wof_batches(&ListWofBatchesRequest::default())
            .expect("list_wof_batches");
        assert_eq!(listed.items.len(), 1);
        assert_eq!(listed.items[0].status, WofBatchStatus::PartialUndone);
        assert!(
            listed.items[0].can_undo,
            "UI undo button MUST remain enabled for undo_failed"
        );
        assert_eq!(listed.items[0].undoable_files, 1);
        assert_eq!(listed.items[0].undo_failed_files, 1);
        assert_eq!(listed.summary.active_undoable_batches, 1);

        // Retry succeeds without false `already_undone`.
        let retry = state
            .undo_wof_batch_locked_with(
                "b-desktop-retry",
                None,
                &|_| Some(200 * 1024 * 1024),
                |_elev, req, _, _| {
                    Ok(WofBatchExecutionReport {
                        mode: req.mode,
                        algorithm: req.algorithm,
                        target_root: req.target_root.clone(),
                        volume_serial: 0x2222,
                        total_entries: req.relative_paths.len(),
                        succeeded_count: 1,
                        skipped_count: 0,
                        failed_count: 0,
                        before_physical_bytes: 1_000_000,
                        after_physical_bytes: 2_000_000,
                        used_compact_fallback: false,
                        entries: vec![WofFileOutcome {
                            rel_path: r"bin\locked.exe".to_string(),
                            status: WofFileOutcomeStatus::Decompressed,
                            engine: Some(core_actions::WofExecutionEngine::NativeHandleIoctl),
                            file_id: 777,
                            volume_serial: 0x2222,
                            logical_bytes: Some(2_000_000),
                            before_provider: Some(core_actions::WOF_PROVIDER_FILE),
                            before_physical_bytes: Some(1_000_000),
                            before_mtime_ms: None,
                            after_provider: Some(0),
                            after_algorithm: None,
                            after_physical_bytes: Some(2_000_000),
                            note: None,
                        }],
                        warnings: Vec::new(),
                    })
                },
                |_| {},
            )
            .expect("retry undo");
        assert!(!retry.already_undone);
        assert_eq!(retry.decompressed_count, 1);
        assert_eq!(retry.batch.status, WofBatchStatus::Undone);
        let listed_after = state
            .list_wof_batches(&ListWofBatchesRequest::default())
            .expect("list_wof_batches after retry");
        assert!(!listed_after.items[0].can_undo);
        assert_eq!(listed_after.summary.active_undoable_batches, 0);
    }
}
