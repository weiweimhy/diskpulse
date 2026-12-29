//! Normal-privilege desktop bridge for V1.7 WeChat / QQ cold media cross-drive archiving and
//! one-click exact in-place restoration (`discover_im_cold_media`,
//! `RecipeKind::ImColdMediaArchive`, `list_im_archive_batches`, `restore_im_archive_batch`,
//! `E5.4b`, Spec 09 §7 & §10.1).
//!
//! **Execution context invariant**: Discovery, preflight, cross-drive archiving, ledger queries,
//! and restoration MUST ONLY execute inside the normal-privilege interactive user process
//! (`diskpulse.exe`), NEVER routed to Helper or Service.

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::str::FromStr;

use core_actions::{
    default_im_archive_categories, discover_im_cold_media_for_account, enumerate_im_account_roots,
    execute_im_archive_with, im_client_process_names, parse_yyyy_mm, preflight_im_archive_with,
    restore_im_archive_batch_with, ActionError, ActionProgress, ImAccountRootInput,
    ImArchiveAppKind, ImArchiveBatchEntryCounts, ImArchiveBatchFilter, ImArchiveBatchRecord,
    ImArchiveBatchStatus, ImArchiveDeps, ImArchiveEntryRecord, ImArchiveExecutionReport,
    ImArchiveLedgerStore, ImArchiveLedgerSummary, ImArchiveMediaCategory, ImArchiveRequest,
    ImArchiveRestoreReport, ImArchiveRestoreRequest, ImColdMediaDiscoveryOptions,
    ImColdMediaMonthBucket, LockCheckOptions, PathGuard, ProcessNameProbe, RunningProcessInfo,
    WindowsImVolumeFsProbe, WindowsProcessNameProbe, WindowsRestartManager, WindowsVolumeProbe,
    CONFIRM_IM_COLD_ARCHIVE, DEFAULT_IM_ARCHIVE_MAX_WALK_DEPTH, DEFAULT_IM_ARCHIVE_MIN_AGE_DAYS,
    DEFAULT_IM_ARCHIVE_MIN_FILE_BYTES, IM_ARCHIVE_AGE_PRESET_DAYS, IM_ARCHIVE_TRANSPARENCY_NOTICE,
};
use core_protocol::{
    normalize_path_for_hash, normalize_volume, CancelToken, UserContext, VolumeDriveInfo,
};
use core_rules::{probe_local_dynamic_paths, DynamicPathHints, EnvContext};
use diskpulse_helper::list_local_volumes;
use serde::{Deserialize, Serialize};

use crate::actions::{
    collect_target_drives, compute_action_plan_fingerprint, current_epoch_ms_desktop,
    format_action_error_for_ui, generate_plan_uuid_v4, map_action_err, ActionPlan,
    CachedActionPlan, PlanConfirmation, PlanLifecycleState, PlanReversibility, PlanStep,
    PlanStepKind, PlannedStepPayload, PreviewSoftwarePlanRequest, StepReceipt, StepStatus,
    TargetDriveOptionDto, DEFAULT_ACTION_PLAN_TTL_MS, PLAN_SETTLE_STEP_ID,
};
use crate::dto::{
    CommandError, EstimateConfidence, EstimatedReclaimRange, OperationProgressEventDto,
    ProgressThrottler, RecipeKind,
};
use crate::state::DesktopState;

pub const STEP_IM_COLD_ARCHIVE: &str = "im-cold-media-archive";
const DEFAULT_MAX_SAMPLE_FILES_PER_ACCOUNT: usize = 200;
const MAX_SAMPLE_FILES_PER_ACCOUNT_CAP: usize = 2_000;

/// Request payload for `discover_im_cold_media` (Spec 09 §7 & §10.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoverImColdMediaRequest {
    /// Optional volume filter (e.g. `"C:"`) to limit discovered accounts to a single drive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    /// Optional IM client family filter (`wechat_v3` | `wechat_v4` | `ntqq` | `qq_legacy`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_kind: Option<ImArchiveAppKind>,
    /// Minimum coldness age in days (defaults to `90`, Spec 09 §7.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_age_days: Option<u32>,
    /// Minimum file size in bytes (defaults to `1 MiB`, adjustable down to `0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_file_bytes: Option<u64>,
    /// Enabled media categories (defaults to `[video, file]`; `image` unchecked by default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub categories: Option<Vec<ImArchiveMediaCategory>>,
    /// Optional preferred non-source target drive (e.g. `"D:"`) for default archive suggestion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_target_drive: Option<String>,
    /// Optional cap on sample candidate file entries returned per account (`0..=2000`, default
    /// `200`). Totals and `month_buckets` are always computed over 100% of candidate files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_files_per_account: Option<usize>,
}

/// Lightweight serializable cold media file entry returned by `discover_im_cold_media`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImColdMediaCandidateFileDto {
    pub rel_path: String,
    pub full_path: String,
    pub media_category: ImArchiveMediaCategory,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub month_ym: Option<String>,
    pub file_size: u64,
    pub physical_bytes: u64,
    pub mtime_ms: i64,
}

/// Discovered IM account cold media summary returned by `discover_im_cold_media`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImColdMediaAccountDto {
    pub app_kind: ImArchiveAppKind,
    pub app_display_name: String,
    pub account_label: String,
    pub account_hash8: String,
    pub source_root: String,
    pub source_volume: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_source: Option<String>,
    pub min_age_days: u32,
    pub min_file_bytes: u64,
    pub total_candidate_files: u64,
    pub total_logical_bytes: u64,
    pub total_physical_bytes: u64,
    pub skipped_forbidden_count: u64,
    pub skipped_reparse_count: u64,
    pub skipped_too_recent_count: u64,
    pub skipped_too_small_count: u64,
    pub skipped_category_count: u64,
    pub month_buckets: Vec<ImColdMediaMonthBucket>,
    pub sample_files: Vec<ImColdMediaCandidateFileDto>,
    pub files_truncated: bool,
    #[serde(default)]
    pub running_processes: Vec<RunningProcessInfo>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Aggregated discovery report returned by `discover_im_cold_media` (Spec 09 §10.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImColdMediaDiscoveryReportDto {
    pub min_age_days: u32,
    pub min_file_bytes: u64,
    pub categories: Vec<ImArchiveMediaCategory>,
    pub age_preset_days: Vec<u32>,
    pub available_target_drives: Vec<TargetDriveOptionDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_target_drive: Option<String>,
    pub total_accounts: usize,
    pub total_candidate_files: u64,
    pub total_logical_bytes: u64,
    pub total_physical_bytes: u64,
    pub transparency_notice: String,
    pub accounts: Vec<ImColdMediaAccountDto>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Request payload for `list_im_archive_batches` (Spec 09 §10.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListImArchiveBatchesRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_kind: Option<ImArchiveAppKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<ImArchiveBatchStatus>,
    /// Optional single-batch filter (useful when drilling into per-file entries of one batch).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_id: Option<String>,
    /// When `true`, attaches persisted per-file `entries` on each returned batch item.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_entries: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<usize>,
}

/// Serializable IM archive batch item returned by `list_im_archive_batches` and
/// `restore_im_archive_batch` (matches `ImArchiveBatchDto` in `apps/desktop/src/types/ipc.ts`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImArchiveBatchDto {
    pub batch_id: String,
    pub app_kind: ImArchiveAppKind,
    pub account_label: String,
    pub source_root: String,
    pub archive_root: String,
    pub min_age_days: u32,
    pub status: ImArchiveBatchStatus,
    pub total_files: u64,
    pub archived_files: u64,
    pub restored_files: u64,
    pub failed_files: u64,
    pub archived_bytes: u64,
    pub manifest_path: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub restorable_files: u64,
    pub restorable_bytes: u64,
    pub restore_skipped_conflict_files: u64,
    pub restore_failed_files: u64,
    pub can_restore: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entries: Option<Vec<ImArchiveEntryRecord>>,
}

impl ImArchiveBatchDto {
    pub fn from_parts(
        batch: ImArchiveBatchRecord,
        counts: ImArchiveBatchEntryCounts,
        entries: Option<Vec<ImArchiveEntryRecord>>,
    ) -> Self {
        let can_restore = batch.status.is_restorable_status() && counts.restorable_files > 0;
        Self {
            batch_id: batch.batch_id,
            app_kind: batch.app_kind,
            account_label: batch.account_label,
            source_root: batch.source_root,
            archive_root: batch.archive_root,
            min_age_days: batch.min_age_days,
            status: batch.status,
            total_files: batch.total_files,
            archived_files: batch.archived_files,
            restored_files: batch.restored_files,
            failed_files: batch.failed_files,
            archived_bytes: batch.archived_bytes,
            manifest_path: batch.manifest_path,
            created_at_ms: batch.created_at_ms,
            updated_at_ms: batch.updated_at_ms,
            restorable_files: counts.restorable_files,
            restorable_bytes: counts.restorable_bytes,
            restore_skipped_conflict_files: counts.restore_skipped_conflict,
            restore_failed_files: counts.restore_failed,
            can_restore,
            entries,
        }
    }
}

/// Paginated response returned by `list_im_archive_batches` (matches `ImArchiveBatchListDto`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImArchiveBatchListDto {
    pub summary: ImArchiveLedgerSummary,
    pub total_count: u64,
    pub filtered_count: u64,
    pub has_more: bool,
    pub recovered_interrupted_count: u64,
    pub items: Vec<ImArchiveBatchDto>,
}

/// Request payload for `restore_im_archive_batch` (Spec 09 §7.2 & §10.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreImArchiveBatchRequest {
    pub batch_id: String,
    /// Optional subset of `rel_path` entries to restore; `None` or empty restores all restorable
    /// entries in the batch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rel_paths: Option<Vec<String>>,
    /// When `true`, deletes verified archive copies (and empty folders under `archive_root`,
    /// preserving `manifest.json`) AFTER SHA-256 verified restoration. Defaults to `false`.
    #[serde(default)]
    pub remove_archive_copy_after_verify: bool,
    /// Optional cooperative cancellation task ID (reuses `cancel_operation`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
}

/// Final report returned by `restore_im_archive_batch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreImArchiveBatchReportDto {
    pub batch: ImArchiveBatchDto,
    pub targeted_files: u64,
    pub restored_files: u64,
    pub skipped_conflict_files: u64,
    pub failed_files: u64,
    pub restored_bytes: u64,
    pub removed_archive_copies: u64,
    pub commit_chunks_written: u64,
    pub cancelled: bool,
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl From<ImArchiveRestoreReport> for RestoreImArchiveBatchReportDto {
    fn from(r: ImArchiveRestoreReport) -> Self {
        Self {
            batch: ImArchiveBatchDto::from_parts(r.batch, r.counts, None),
            targeted_files: r.targeted_files,
            restored_files: r.restored_files,
            skipped_conflict_files: r.skipped_conflict_files,
            failed_files: r.failed_files,
            restored_bytes: r.restored_bytes,
            removed_archive_copies: r.removed_archive_copies,
            commit_chunks_written: r.commit_chunks_written,
            cancelled: r.cancelled,
            warnings: r.warnings,
        }
    }
}

/// Backend-authoritative step payload for `RecipeKind::ImColdMediaArchive` /
/// `PlanStepKind::ArchiveColdMedia`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ImArchiveStepPayload {
    pub app_kind: ImArchiveAppKind,
    pub account_label: String,
    pub account_hash8: String,
    pub source_root: String,
    pub source_volume: String,
    pub target_base_dir: String,
    pub target_volume: String,
    pub planned_archive_parent: String,
    pub min_age_days: u32,
    pub min_file_bytes: u64,
    pub categories: Vec<ImArchiveMediaCategory>,
    pub selected_rel_paths: Vec<String>,
    pub expected_files: u64,
    pub expected_logical_bytes: u64,
    pub expected_physical_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now_ms: Option<i64>,
}

/// Outcome returned by executing a `PlannedStepPayload::ImColdMediaArchive` step inside
/// `execute_software_plan_with_v17_runtimes`.
pub(crate) struct ImArchiveStepExecutionOutcome {
    pub receipt: StepReceipt,
    pub mutated_path: Option<String>,
    pub dest_volume: Option<String>,
    pub immediate_reclaim_bytes: u64,
    pub cross_volume_moved_bytes: u64,
    pub delta_unmeasured: bool,
    pub was_cancelled: bool,
}

/// Injectable execution runtime for `RecipeKind::ImColdMediaArchive` steps so desktop tests can
/// run the full `ActionPlan` pipeline without touching real system processes or multiple physical
/// drives.
pub(crate) trait ImArchiveStepRuntime: Send + Sync {
    fn execute_im_archive(
        &self,
        req: &ImArchiveRequest,
        store: &mut ImArchiveLedgerStore,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ActionProgress),
    ) -> Result<ImArchiveExecutionReport, ActionError>;
}

/// Production Windows runtime strictly bound to the real interactive user's normal-privilege
/// process (`diskpulse.exe`; zero `PrivilegedBackend` calls).
pub(crate) struct WindowsImArchiveStepRuntime<'a> {
    pub user_ctx: &'a UserContext,
}

impl ImArchiveStepRuntime for WindowsImArchiveStepRuntime<'_> {
    fn execute_im_archive(
        &self,
        req: &ImArchiveRequest,
        store: &mut ImArchiveLedgerStore,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ActionProgress),
    ) -> Result<ImArchiveExecutionReport, ActionError> {
        let guard = PathGuard::from_user_context(self.user_ctx);
        let rm = WindowsRestartManager::new();
        let proc_probe = WindowsProcessNameProbe;
        let vol_probe = WindowsVolumeProbe::new();
        let fs_probe = WindowsImVolumeFsProbe::new();
        let deps = ImArchiveDeps::new(&guard, &rm, &proc_probe, &vol_probe, &fs_probe);
        execute_im_archive_with(req, store, &deps, Some(cancel), on_progress)
    }
}

pub(crate) fn im_app_kind_display_name(app_kind: ImArchiveAppKind) -> &'static str {
    match app_kind {
        ImArchiveAppKind::WechatV3 => "微信 3.x",
        ImArchiveAppKind::WechatV4 => "微信 4.0",
        ImArchiveAppKind::Ntqq => "QQ (NTQQ)",
        ImArchiveAppKind::QqLegacy => "旧版 QQ",
    }
}

fn extract_volume_upper(path: &str) -> Option<String> {
    let trimmed = path.trim();
    let stripped = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix(r"\??\"))
        .unwrap_or(trimmed);
    let bytes = stripped.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

fn infer_app_kind_from_source_root(source_root: &str) -> Option<ImArchiveAppKind> {
    let lower = source_root.replace('/', "\\").to_ascii_lowercase();
    if lower.contains(r"\xwechat_files\") || lower.ends_with(r"\xwechat_files") {
        return Some(ImArchiveAppKind::WechatV4);
    }
    if lower.contains(r"\wechat files\") || lower.ends_with(r"\wechat files") {
        return Some(ImArchiveAppKind::WechatV3);
    }
    None
}

fn parse_categories_option(
    raw: &serde_json::Value,
) -> Result<Vec<ImArchiveMediaCategory>, CommandError> {
    let arr = raw.as_array().ok_or_else(|| {
        CommandError::new(
            "invalid_request",
            "options.categories 必须为字符串数组（支持 video / file / image）",
        )
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            CommandError::new(
                "invalid_request",
                "options.categories 中的每一项必须为字符串（video / file / image）",
            )
        })?;
        let cat = ImArchiveMediaCategory::from_str(s).map_err(|_| {
            CommandError::new(
                "invalid_request",
                format!("不支持的媒体分类 '{s}'（仅支持 video / file / image）"),
            )
        })?;
        if !out.contains(&cat) {
            out.push(cat);
        }
    }
    Ok(out)
}

fn parse_months_option(raw: &serde_json::Value) -> Result<HashSet<String>, CommandError> {
    let arr = raw.as_array().ok_or_else(|| {
        CommandError::new(
            "invalid_request",
            "options.months 必须为 YYYY-MM 字符串数组",
        )
    })?;
    let mut out = HashSet::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                CommandError::new(
                    "invalid_request",
                    "options.months 中的每一项必须为非空 YYYY-MM",
                )
            })?;
        if parse_yyyy_mm(s).is_none() {
            return Err(CommandError::new(
                "invalid_request",
                format!("options.months 包含非法月份 '{s}'（需符合 YYYY-MM）"),
            ));
        }
        out.insert(s.to_string());
    }
    Ok(out)
}

fn parse_rel_paths_option(raw: &serde_json::Value) -> Result<Vec<String>, CommandError> {
    let arr = raw.as_array().ok_or_else(|| {
        CommandError::new(
            "invalid_request",
            "options.selected_rel_paths 必须为相对路径字符串数组",
        )
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                CommandError::new(
                    "invalid_request",
                    "options.selected_rel_paths 中的每一项必须为非空字符串",
                )
            })?;
        out.push(s.to_string());
    }
    Ok(out)
}

fn format_epoch_ms_as_yyyy_mm_local(epoch_ms: i64) -> String {
    let secs = epoch_ms.div_euclid(1_000);
    let days = secs.div_euclid(86_400);
    // Howard Hinnant civil-from-days algorithm (UTC, matching `im_archive.rs`).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}")
}

/// Collects deduplicated `(app_kind, container_dir, probe_source)` candidates from
/// `core_rules::probe_local_dynamic_paths` hints and standard `%USERPROFILE%\Documents` roots
/// (Spec 09 §7.1).
fn collect_im_container_roots(
    env: &EnvContext,
    user_profile_fallback: &str,
    dynamic_hints: &DynamicPathHints,
    app_kind_filter: Option<ImArchiveAppKind>,
) -> Vec<(ImArchiveAppKind, PathBuf, String)> {
    let mut raw: Vec<(ImArchiveAppKind, PathBuf, String)> = Vec::new();

    // 1. Dynamically probed non-default paths from `core-rules/src/path_probes.rs`
    for binding in &dynamic_hints.bindings {
        if binding.rule_id == "im-wechat-files" {
            let lower_path = binding
                .path_template
                .replace('/', "\\")
                .to_ascii_lowercase();
            let lower_src = binding.probe_source.to_ascii_lowercase();
            let kind = if lower_path.ends_with(r"\xwechat_files") || lower_src.contains("weixin") {
                ImArchiveAppKind::WechatV4
            } else {
                ImArchiveAppKind::WechatV3
            };
            raw.push((
                kind,
                PathBuf::from(&binding.path_template),
                binding.probe_source.clone(),
            ));
        } else if binding.rule_id == "im-qq-data" {
            let base = PathBuf::from(&binding.path_template);
            raw.push((
                ImArchiveAppKind::Ntqq,
                base.clone(),
                binding.probe_source.clone(),
            ));
            raw.push((
                ImArchiveAppKind::QqLegacy,
                base.clone(),
                binding.probe_source.clone(),
            ));
            let lower_path = binding
                .path_template
                .replace('/', "\\")
                .to_ascii_lowercase();
            if !lower_path.ends_with(r"\tencent files") {
                let nested = base.join("Tencent Files");
                raw.push((
                    ImArchiveAppKind::Ntqq,
                    nested.clone(),
                    binding.probe_source.clone(),
                ));
                raw.push((
                    ImArchiveAppKind::QqLegacy,
                    nested,
                    binding.probe_source.clone(),
                ));
            }
        }
    }

    // 2. Standard default Documents containers (`%USERPROFILE%\Documents\{WeChat Files, xwechat_files, Tencent Files}`)
    let profile = env
        .get("USERPROFILE")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(user_profile_fallback)
        .trim_end_matches(['\\', '/']);
    if !profile.is_empty() {
        let docs = PathBuf::from(profile).join("Documents");
        raw.push((
            ImArchiveAppKind::WechatV3,
            docs.join("WeChat Files"),
            r"default:Documents\WeChat Files".to_string(),
        ));
        raw.push((
            ImArchiveAppKind::WechatV4,
            docs.join("xwechat_files"),
            r"default:Documents\xwechat_files".to_string(),
        ));
        raw.push((
            ImArchiveAppKind::Ntqq,
            docs.join("Tencent Files"),
            r"default:Documents\Tencent Files".to_string(),
        ));
        raw.push((
            ImArchiveAppKind::QqLegacy,
            docs.join("Tencent Files"),
            r"default:Documents\Tencent Files".to_string(),
        ));
    }

    let mut seen: HashSet<(ImArchiveAppKind, String)> = HashSet::new();
    let mut deduped = Vec::new();
    for (kind, path, src) in raw {
        if let Some(filter_kind) = app_kind_filter {
            if kind != filter_kind {
                continue;
            }
        }
        let norm = normalize_path_for_hash(&path.to_string_lossy());
        if norm.is_empty() || !seen.insert((kind, norm)) {
            continue;
        }
        deduped.push((kind, path, src));
    }
    deduped
}

impl DesktopState {
    /// Read-only WeChat 3.x / 4.0 & QQ / NTQQ cold media candidate discovery strictly in the
    /// normal-privilege UI process (reuses `core_rules::probe_local_dynamic_paths` + default
    /// `Documents` containers; zero `PrivilegedBackend` calls; Spec 09 §7.1 & §10.1).
    pub fn discover_im_cold_media(
        &self,
        req: &DiscoverImColdMediaRequest,
    ) -> Result<ImColdMediaDiscoveryReportDto, CommandError> {
        let env = {
            let eng = self
                .rule_engine()
                .read()
                .map_err(|_| CommandError::new("internal_error", "rule_engine lock poisoned"))?;
            eng.env().clone()
        };
        let inventory = self.last_inventory();
        let dynamic_hints = probe_local_dynamic_paths(
            &env,
            inventory.as_ref(),
            Some(&self.user_context().user_sid),
        );
        let volumes = list_local_volumes();
        let proc_probe = WindowsProcessNameProbe;
        self.discover_im_cold_media_with(req, &env, &dynamic_hints, &volumes, &proc_probe, None)
    }

    pub(crate) fn discover_im_cold_media_with(
        &self,
        req: &DiscoverImColdMediaRequest,
        env: &EnvContext,
        dynamic_hints: &DynamicPathHints,
        volumes: &[VolumeDriveInfo],
        process_probe: &dyn ProcessNameProbe,
        now_ms: Option<i64>,
    ) -> Result<ImColdMediaDiscoveryReportDto, CommandError> {
        let volume_filter = match req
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

        let min_age_days = req.min_age_days.unwrap_or(DEFAULT_IM_ARCHIVE_MIN_AGE_DAYS);
        let min_file_bytes = req
            .min_file_bytes
            .unwrap_or(DEFAULT_IM_ARCHIVE_MIN_FILE_BYTES);
        let categories = match req.categories.as_ref() {
            Some(cats) if !cats.is_empty() => {
                let mut uniq = Vec::with_capacity(cats.len());
                for &c in cats {
                    if !uniq.contains(&c) {
                        uniq.push(c);
                    }
                }
                uniq
            }
            _ => default_im_archive_categories(),
        };
        let max_files = req
            .max_files_per_account
            .unwrap_or(DEFAULT_MAX_SAMPLE_FILES_PER_ACCOUNT)
            .min(MAX_SAMPLE_FILES_PER_ACCOUNT_CAP);

        let guard = PathGuard::from_user_context(self.user_context());
        let containers = collect_im_container_roots(
            env,
            &self.user_context().user_profile,
            dynamic_hints,
            req.app_kind,
        );

        let mut warnings = dynamic_hints.warnings.clone();
        let mut seen_accounts: HashSet<(ImArchiveAppKind, String)> = HashSet::new();
        let mut account_inputs: Vec<ImAccountRootInput> = Vec::new();

        for (app_kind, container, probe_source) in &containers {
            for acc in enumerate_im_account_roots(*app_kind, container, Some(probe_source.as_str()))
            {
                let norm = normalize_path_for_hash(&acc.source_root.to_string_lossy());
                if norm.is_empty() || !seen_accounts.insert((acc.app_kind, norm)) {
                    continue;
                }
                if let Some(ref vf) = volume_filter {
                    let src_vol = extract_volume_upper(&acc.source_root.to_string_lossy());
                    if src_vol.as_deref() != Some(vf.as_str()) {
                        continue;
                    }
                }
                account_inputs.push(acc);
            }
        }

        let discovery_opts = ImColdMediaDiscoveryOptions {
            min_age_days,
            min_file_bytes,
            categories: categories.clone(),
            now_ms,
            max_walk_depth: DEFAULT_IM_ARCHIVE_MAX_WALK_DEPTH,
        };

        let mut proc_cache: BTreeMap<&'static str, Vec<RunningProcessInfo>> = BTreeMap::new();
        let mut accounts: Vec<ImColdMediaAccountDto> = Vec::new();
        let mut total_candidate_files = 0u64;
        let mut total_logical_bytes = 0u64;
        let mut total_physical_bytes = 0u64;

        for input in &account_inputs {
            match discover_im_cold_media_for_account(input, &guard, &discovery_opts) {
                Ok(disc) => {
                    let source_volume =
                        extract_volume_upper(&disc.source_root).unwrap_or_else(|| "C:".to_string());
                    let running_processes = proc_cache
                        .entry(disc.app_kind.as_str())
                        .or_insert_with(|| {
                            process_probe
                                .find_running_processes(im_client_process_names(disc.app_kind))
                                .unwrap_or_default()
                        })
                        .clone();

                    total_candidate_files =
                        total_candidate_files.saturating_add(disc.total_candidate_files);
                    total_logical_bytes =
                        total_logical_bytes.saturating_add(disc.total_logical_bytes);
                    total_physical_bytes =
                        total_physical_bytes.saturating_add(disc.total_physical_bytes);

                    let files_truncated = disc.files.len() > max_files;
                    let sample_files: Vec<ImColdMediaCandidateFileDto> = disc
                        .files
                        .into_iter()
                        .take(max_files)
                        .map(|f| ImColdMediaCandidateFileDto {
                            rel_path: f.rel_path,
                            full_path: f.full_path.display().to_string(),
                            media_category: f.media_category,
                            month_ym: f.month_ym,
                            file_size: f.file_size,
                            physical_bytes: f.physical_bytes,
                            mtime_ms: f.mtime_ms,
                        })
                        .collect();

                    accounts.push(ImColdMediaAccountDto {
                        app_kind: disc.app_kind,
                        app_display_name: im_app_kind_display_name(disc.app_kind).to_string(),
                        account_label: disc.account_label,
                        account_hash8: disc.account_hash8,
                        source_root: disc.source_root,
                        source_volume,
                        probe_source: disc.probe_source,
                        min_age_days: disc.min_age_days,
                        min_file_bytes: disc.min_file_bytes,
                        total_candidate_files: disc.total_candidate_files,
                        total_logical_bytes: disc.total_logical_bytes,
                        total_physical_bytes: disc.total_physical_bytes,
                        skipped_forbidden_count: disc.skipped_forbidden_count,
                        skipped_reparse_count: disc.skipped_reparse_count,
                        skipped_too_recent_count: disc.skipped_too_recent_count,
                        skipped_too_small_count: disc.skipped_too_small_count,
                        skipped_category_count: disc.skipped_category_count,
                        month_buckets: disc.month_buckets,
                        sample_files,
                        files_truncated,
                        running_processes,
                        warnings: disc.warnings,
                    });
                }
                Err(err) => {
                    warnings.push(format!(
                        "跳过账号目录 '{}'：{}",
                        input.source_root.display(),
                        format_action_error_for_ui(&err)
                    ));
                }
            }
        }

        accounts.sort_by(|a, b| {
            b.total_physical_bytes
                .cmp(&a.total_physical_bytes)
                .then_with(|| a.source_root.cmp(&b.source_root))
        });

        let excluded_source_vol = volume_filter
            .clone()
            .or_else(|| accounts.first().map(|a| a.source_volume.clone()))
            .or_else(|| extract_volume_upper(&self.user_context().user_profile))
            .unwrap_or_else(|| "C:".to_string());
        let available_target_drives = collect_target_drives(&excluded_source_vol, volumes);

        let selected_target_drive = req
            .preferred_target_drive
            .as_deref()
            .and_then(|d| normalize_volume(d).ok())
            .filter(|d| {
                available_target_drives
                    .iter()
                    .any(|cand| cand.volume.eq_ignore_ascii_case(d))
            })
            .or_else(|| {
                self.user_preferences_config()
                    .default_migrate_drive
                    .as_deref()
                    .and_then(|d| normalize_volume(d).ok())
                    .filter(|d| {
                        available_target_drives
                            .iter()
                            .any(|cand| cand.volume.eq_ignore_ascii_case(d))
                    })
            })
            .or_else(|| available_target_drives.first().map(|c| c.volume.clone()));

        Ok(ImColdMediaDiscoveryReportDto {
            min_age_days,
            min_file_bytes,
            categories,
            age_preset_days: IM_ARCHIVE_AGE_PRESET_DAYS.to_vec(),
            available_target_drives,
            selected_target_drive,
            total_accounts: accounts.len(),
            total_candidate_files,
            total_logical_bytes,
            total_physical_bytes,
            transparency_notice: IM_ARCHIVE_TRANSPARENCY_NOTICE.to_string(),
            accounts,
            warnings,
        })
    }

    /// Generates an immutable, backend-cached `RecipeKind::ImColdMediaArchive` [`ActionPlan`]
    /// strictly in the normal-privilege UI process (Spec 09 §7.2 & §10.1).
    pub fn preview_im_cold_media_archive_plan(
        &self,
        req: &PreviewSoftwarePlanRequest,
    ) -> Result<ActionPlan, CommandError> {
        let guard = PathGuard::from_user_context(self.user_context());
        let rm = WindowsRestartManager::new();
        let proc_probe = WindowsProcessNameProbe;
        let vol_probe = WindowsVolumeProbe::new();
        let fs_probe = WindowsImVolumeFsProbe::new();
        let deps = ImArchiveDeps::new(&guard, &rm, &proc_probe, &vol_probe, &fs_probe);
        let volumes = list_local_volumes();
        self.preview_im_cold_media_archive_plan_with(req, &deps, &volumes, None)
    }

    pub(crate) fn preview_im_cold_media_archive_plan_with(
        &self,
        req: &PreviewSoftwarePlanRequest,
        deps: &ImArchiveDeps<'_>,
        volumes: &[VolumeDriveInfo],
        now_ms: Option<i64>,
    ) -> Result<ActionPlan, CommandError> {
        let source_root = req
            .options
            .get("source_root")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CommandError::new(
                    "invalid_request",
                    "缺少微信/QQ 账号数据根目录 options.source_root",
                )
            })?
            .to_string();

        let app_kind = match req
            .options
            .get("app_kind")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => ImArchiveAppKind::from_str(raw).map_err(|_| {
                CommandError::new(
                    "invalid_request",
                    format!(
                        "不支持的客户端类型 '{raw}'（支持 wechat_v3 / wechat_v4 / ntqq / qq_legacy）"
                    ),
                )
            })?,
            None => infer_app_kind_from_source_root(&source_root).ok_or_else(|| {
                CommandError::new(
                    "invalid_request",
                    "缺少客户端类型 options.app_kind（支持 wechat_v3 / wechat_v4 / ntqq / qq_legacy）",
                )
            })?,
        };

        let source_volume = extract_volume_upper(&source_root).ok_or_else(|| {
            CommandError::new(
                "invalid_request",
                format!("账号数据根目录 '{source_root}' 必须为本地绝对盘符路径"),
            )
        })?;

        let target_base_dir = if let Some(tp) = req
            .target_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            tp.to_string()
        } else if let Some(td) = req
            .options
            .get("target_drive")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let norm = normalize_volume(td)
                .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;
            format!(r"{norm}\")
        } else {
            let candidates = collect_target_drives(&source_volume, volumes);
            let pref = self
                .user_preferences_config()
                .default_migrate_drive
                .as_deref()
                .and_then(|d| normalize_volume(d).ok())
                .filter(|d| candidates.iter().any(|c| c.volume.eq_ignore_ascii_case(d)))
                .or_else(|| candidates.first().map(|c| c.volume.clone()));
            let drive = pref.ok_or_else(|| {
                CommandError::new(
                    "no_target_drive",
                    "当前未检测到除源盘外的本地固定目标盘，请手动指定跨盘归档目标路径 target_path",
                )
            })?;
            format!(r"{drive}\")
        };

        let min_age_days = match req.options.get("min_age_days") {
            Some(v) => {
                let raw = v.as_u64().ok_or_else(|| {
                    CommandError::new("invalid_request", "options.min_age_days 必须为非负整数")
                })?;
                u32::try_from(raw).map_err(|_| {
                    CommandError::new("invalid_request", "options.min_age_days 超出有效范围")
                })?
            }
            None => DEFAULT_IM_ARCHIVE_MIN_AGE_DAYS,
        };

        let min_file_bytes = match req.options.get("min_file_bytes") {
            Some(v) => v.as_u64().ok_or_else(|| {
                CommandError::new("invalid_request", "options.min_file_bytes 必须为非负整数")
            })?,
            None => DEFAULT_IM_ARCHIVE_MIN_FILE_BYTES,
        };

        let categories = match req.options.get("categories") {
            Some(v) => {
                let parsed = parse_categories_option(v)?;
                if parsed.is_empty() {
                    return Err(CommandError::new(
                        "invalid_request",
                        "options.categories 至少需要选择一项媒体分类（video / file / image）",
                    ));
                }
                parsed
            }
            None => default_im_archive_categories(),
        };

        let month_filter = match req.options.get("months") {
            Some(v) => {
                let parsed = parse_months_option(v)?;
                if parsed.is_empty() {
                    None
                } else {
                    Some(parsed)
                }
            }
            None => None,
        };

        let explicit_rel_paths = match req.options.get("selected_rel_paths") {
            Some(v) => {
                let parsed = parse_rel_paths_option(v)?;
                if parsed.is_empty() {
                    None
                } else {
                    Some(parsed)
                }
            }
            None => None,
        };

        let account_label_override = req
            .options
            .get("account_label")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let initial_req = ImArchiveRequest {
            app_kind,
            source_root: PathBuf::from(&source_root),
            account_label: account_label_override.clone(),
            target_base_dir: PathBuf::from(&target_base_dir),
            min_age_days,
            min_file_bytes,
            categories: categories.clone(),
            selected_rel_paths: explicit_rel_paths,
            confirm_im_cold_archive: false,
            commit_chunk_size: None,
            now_ms,
        };

        let mut preflight =
            preflight_im_archive_with(&initial_req, deps).map_err(map_action_err)?;

        // Apply optional `options.months` filter and re-run preflight on the exact filtered
        // `selected_rel_paths` so totals, space margin, and Restart Manager locks reflect the
        // exact month selection.
        if let Some(ref months) = month_filter {
            let filtered_paths: Vec<String> = preflight
                .candidate_files
                .iter()
                .filter(|f| {
                    let ym = f
                        .month_ym
                        .clone()
                        .unwrap_or_else(|| format_epoch_ms_as_yyyy_mm_local(f.mtime_ms));
                    months.contains(&ym)
                })
                .map(|f| f.rel_path.clone())
                .collect();
            if filtered_paths.is_empty() {
                return Err(CommandError::new(
                    "no_candidates",
                    "所选月份与分类条件下未找到符合冷度要求的微信/QQ 冷媒体文件",
                ));
            }
            let refined_req = ImArchiveRequest {
                selected_rel_paths: Some(filtered_paths),
                ..initial_req
            };
            preflight = preflight_im_archive_with(&refined_req, deps).map_err(map_action_err)?;
        }

        if preflight.total_files == 0 {
            return Err(CommandError::new(
                "no_candidates",
                "未发现符合当前冷度与分类条件的微信/QQ 冷媒体文件（已自动保护全部聊天数据库与近期文件）",
            ));
        }

        if preflight.available_target_bytes < preflight.required_target_bytes {
            return Err(map_action_err(ActionError::InsufficientSpace {
                path: PathBuf::from(&target_base_dir),
                required_bytes: preflight.required_target_bytes,
                available_bytes: preflight.available_target_bytes,
            }));
        }

        let target_volume =
            extract_volume_upper(&preflight.planned_archive_parent.to_string_lossy())
                .or_else(|| extract_volume_upper(&target_base_dir))
                .unwrap_or_else(|| "D:".to_string());

        let canonical_vol = if !req.volume.trim().is_empty() {
            normalize_volume(&req.volume)
                .map_err(|err| CommandError::new("invalid_request", err.to_string()))?
        } else {
            source_volume.clone()
        };
        let scan_generation = self.current_scan_generation(&canonical_vol).unwrap_or(0);

        let frozen_rel_paths: Vec<String> = preflight
            .candidate_files
            .iter()
            .map(|f| f.rel_path.clone())
            .collect();

        let categories_label: Vec<&str> = preflight.categories.iter().map(|c| c.as_str()).collect();

        let mut step_params = BTreeMap::new();
        step_params.insert(
            "app_kind".to_string(),
            preflight.app_kind.as_str().to_string(),
        );
        step_params.insert("account_label".to_string(), preflight.account_label.clone());
        step_params.insert(
            "source_root".to_string(),
            preflight.canonical_source_root.clone(),
        );
        step_params.insert(
            "archive_parent".to_string(),
            preflight.planned_archive_parent.display().to_string(),
        );
        step_params.insert("target_volume".to_string(), target_volume.clone());
        step_params.insert(
            "target_filesystem".to_string(),
            preflight.target_filesystem.clone(),
        );
        step_params.insert(
            "min_age_days".to_string(),
            preflight.min_age_days.to_string(),
        );
        step_params.insert(
            "min_file_bytes".to_string(),
            preflight.min_file_bytes.to_string(),
        );
        step_params.insert("categories".to_string(), categories_label.join(","));
        step_params.insert("file_count".to_string(), preflight.total_files.to_string());
        step_params.insert(
            "logical_bytes".to_string(),
            preflight.total_logical_bytes.to_string(),
        );
        step_params.insert(
            "physical_bytes".to_string(),
            preflight.total_physical_bytes.to_string(),
        );

        let confirmation_label = format!(
            "确认将 {}（{}）的 {} 个冷媒体文件跨盘归档至 {}：{}",
            im_app_kind_display_name(preflight.app_kind),
            preflight.account_label,
            preflight.total_files,
            preflight.planned_archive_parent.display(),
            preflight.transparency_notice
        );
        let confirmations = vec![PlanConfirmation {
            key: CONFIRM_IM_COLD_ARCHIVE.to_string(),
            label: confirmation_label,
            required_by_step_ids: vec![STEP_IM_COLD_ARCHIVE.to_string()],
        }];

        let mut interrupted_entities: Vec<String> = Vec::new();
        let mut seen_proc: HashSet<String> = HashSet::new();
        for p in &preflight.blocking_processes {
            let label = format!("{} (PID {})", p.app_name, p.pid);
            if seen_proc.insert(label.clone()) {
                interrupted_entities.push(label);
            }
        }

        let mut warnings = preflight.warnings;
        if !interrupted_entities.is_empty() {
            warnings.push(format!(
                "检测到客户端仍在运行或占用目标媒体（{}），执行前必须先关闭微信/QQ 客户端。",
                interrupted_entities.join("、")
            ));
        }
        if preflight.lock_check_truncated {
            warnings.push(
                "占用文件数超出单次 Restart Manager 句柄上限，执行前已同步执行客户端进程名检查。"
                    .to_string(),
            );
        }
        warnings.push(format!(
            "跨盘冷媒体归档将把冷媒体从 {source_volume} 转移至 {target_volume}\\DiskPulseArchive：释放 {source_volume} 空间的同时 {target_volume} 将增加对应占用（并非全机净释放）；可随时一键精确原位恢复。"
        ));
        warnings.push(preflight.transparency_notice.clone());

        let step_label = format!(
            "跨盘归档 {}（{}）的 {} 个冷媒体文件至 {}（仅白名单媒体，不动聊天数据库）",
            im_app_kind_display_name(preflight.app_kind),
            preflight.account_label,
            preflight.total_files,
            preflight.planned_archive_parent.display()
        );

        let steps = vec![
            PlanStep {
                step_id: STEP_IM_COLD_ARCHIVE.to_string(),
                label: step_label,
                kind: PlanStepKind::ArchiveColdMedia,
                required: true,
                default_enabled: true,
                critical: true,
                depends_on: Vec::new(),
                reversible: true,
                requires_elevation: false,
                confirmation_key: Some(CONFIRM_IM_COLD_ARCHIVE.to_string()),
                params_preview: step_params,
            },
            PlanStep {
                step_id: PLAN_SETTLE_STEP_ID.to_string(),
                label: "刷新本地空间口径并校验归档批次与审计日志".to_string(),
                kind: PlanStepKind::SettleAndAudit,
                required: true,
                default_enabled: true,
                critical: false,
                depends_on: Vec::new(),
                reversible: true,
                requires_elevation: false,
                confirmation_key: None,
                params_preview: BTreeMap::new(),
            },
        ];

        let mut payloads = BTreeMap::new();
        payloads.insert(
            STEP_IM_COLD_ARCHIVE.to_string(),
            PlannedStepPayload::ImColdMediaArchive(ImArchiveStepPayload {
                app_kind: preflight.app_kind,
                account_label: preflight.account_label.clone(),
                account_hash8: preflight.account_hash8.clone(),
                source_root: preflight.canonical_source_root.clone(),
                source_volume: source_volume.clone(),
                target_base_dir: target_base_dir.clone(),
                target_volume: target_volume.clone(),
                planned_archive_parent: preflight.planned_archive_parent.display().to_string(),
                min_age_days: preflight.min_age_days,
                min_file_bytes: preflight.min_file_bytes,
                categories: preflight.categories.clone(),
                selected_rel_paths: frozen_rel_paths,
                expected_files: preflight.total_files,
                expected_logical_bytes: preflight.total_logical_bytes,
                expected_physical_bytes: preflight.total_physical_bytes,
                now_ms,
            }),
        );
        payloads.insert(
            PLAN_SETTLE_STEP_ID.to_string(),
            PlannedStepPayload::SettleAndAudit,
        );

        let estimated_reclaim = Some(EstimatedReclaimRange {
            min_bytes: preflight.total_physical_bytes,
            max_bytes: preflight.total_physical_bytes,
            confidence: EstimateConfidence::High,
            basis: "im_cold_media_cross_volume_physical_transfer".to_string(),
        });

        let created_at_ms = current_epoch_ms_desktop();
        let target_identity = format!(
            "im_archive:{}:{}:{}",
            preflight.app_kind.as_str(),
            preflight.account_hash8,
            target_volume
        );

        let mut plan = ActionPlan {
            plan_id: generate_plan_uuid_v4(),
            recipe_kind: RecipeKind::ImColdMediaArchive,
            volume: canonical_vol,
            scan_generation,
            title: format!(
                "{} 冷媒体跨盘归档（{}）",
                im_app_kind_display_name(preflight.app_kind),
                preflight.account_label
            ),
            created_at_ms,
            expires_at_ms: created_at_ms.saturating_add(DEFAULT_ACTION_PLAN_TTL_MS),
            requires_elevation: false,
            reversibility: PlanReversibility::Reversible,
            interrupted_entities,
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

    /// Paginated query over persisted `im_archive_batches` with automatic crash recovery
    /// (`running -> interrupted` when no live in-process archive task holds `action_write_lock`;
    /// Spec 09 §3.2 & §10.1).
    pub fn list_im_archive_batches(
        &self,
        req: &ListImArchiveBatchesRequest,
    ) -> Result<ImArchiveBatchListDto, CommandError> {
        let mut store =
            ImArchiveLedgerStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;

        let recovered = if let Ok(_no_mutation_guard) = self.action_write_lock().try_lock() {
            let active_ids = self.active_im_archive_batch_ids_snapshot();
            store
                .mark_stale_running_as_interrupted(&active_ids, None)
                .map_err(map_action_err)?
        } else {
            Vec::new()
        };

        let include_entries = req.include_entries.unwrap_or(false);
        let summary = store.summary().map_err(map_action_err)?;
        let total_count = summary.total_batches;

        if let Some(batch_id) = req
            .batch_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let maybe = store.get_batch(batch_id).map_err(map_action_err)?;
            let mut items = Vec::new();
            if let Some((batch, counts)) = maybe {
                let kind_ok = req.app_kind.is_none_or(|k| k == batch.app_kind);
                let status_ok = req.status.is_none_or(|s| s == batch.status);
                if kind_ok && status_ok {
                    let entries = if include_entries {
                        Some(
                            store
                                .list_entries(&batch.batch_id, None)
                                .map_err(map_action_err)?,
                        )
                    } else {
                        None
                    };
                    items.push(ImArchiveBatchDto::from_parts(batch, counts, entries));
                }
            }
            let filtered_count = items.len() as u64;
            return Ok(ImArchiveBatchListDto {
                summary,
                total_count,
                filtered_count,
                has_more: false,
                recovered_interrupted_count: recovered.len() as u64,
                items,
            });
        }

        let requested_limit = req.limit.unwrap_or(50).clamp(1, 500);
        let count_filter = ImArchiveBatchFilter {
            app_kind: req.app_kind,
            status: req.status,
            limit: None,
            offset: None,
        };
        let filtered_count = store
            .count_filtered(&count_filter)
            .map_err(map_action_err)?;

        let page_filter = ImArchiveBatchFilter {
            app_kind: req.app_kind,
            status: req.status,
            limit: Some(requested_limit.saturating_add(1)),
            offset: req.offset,
        };
        let mut rows = store.list_batches(&page_filter).map_err(map_action_err)?;
        let has_more = rows.len() > requested_limit;
        if has_more {
            rows.truncate(requested_limit);
        }

        let mut items = Vec::with_capacity(rows.len());
        for (batch, counts) in rows {
            let entries = if include_entries {
                Some(
                    store
                        .list_entries(&batch.batch_id, None)
                        .map_err(map_action_err)?,
                )
            } else {
                None
            };
            items.push(ImArchiveBatchDto::from_parts(batch, counts, entries));
        }

        Ok(ImArchiveBatchListDto {
            summary,
            total_count,
            filtered_count,
            has_more,
            recovered_interrupted_count: recovered.len() as u64,
            items,
        })
    }

    /// One-click exact in-place restoration (full batch or selected `rel_paths`) with SHA-256
    /// archive verification, `+64 MiB` source volume space check, zero-clobber conflict skipping,
    /// streaming progress, and cooperative cancellation (Spec 09 §7.2 & §10.1).
    pub fn restore_im_archive_batch(
        &self,
        req: &RestoreImArchiveBatchRequest,
    ) -> Result<RestoreImArchiveBatchReportDto, CommandError> {
        self.restore_im_archive_batch_with_progress(req, |_| {})
    }

    pub fn restore_im_archive_batch_with_progress<F>(
        &self,
        req: &RestoreImArchiveBatchRequest,
        on_progress: F,
    ) -> Result<RestoreImArchiveBatchReportDto, CommandError>
    where
        F: FnMut(OperationProgressEventDto),
    {
        let guard = PathGuard::from_user_context(self.user_context());
        let rm = WindowsRestartManager::new();
        let proc_probe = WindowsProcessNameProbe;
        let vol_probe = WindowsVolumeProbe::new();
        let fs_probe = WindowsImVolumeFsProbe::new();
        let deps = ImArchiveDeps {
            guard: &guard,
            lock_inspector: &rm,
            process_probe: &proc_probe,
            volume_probe: &vol_probe,
            fs_probe: &fs_probe,
            lock_options: LockCheckOptions::default(),
        };
        self.restore_im_archive_batch_with(req, &deps, None, on_progress)
    }

    pub(crate) fn restore_im_archive_batch_with<F>(
        &self,
        req: &RestoreImArchiveBatchRequest,
        deps: &ImArchiveDeps<'_>,
        now_ms: Option<i64>,
        mut on_progress: F,
    ) -> Result<RestoreImArchiveBatchReportDto, CommandError>
    where
        F: FnMut(OperationProgressEventDto),
    {
        let batch_id = req.batch_id.trim();
        if batch_id.is_empty() {
            return Err(CommandError::new(
                "invalid_request",
                "缺少归档批次标识 batch_id",
            ));
        }

        let _write_guard = self
            .action_write_lock()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "action_write_lock poisoned"))?;

        let (resolved_task_id, cancel, _task_guard) =
            self.register_active_task(req.task_id.as_deref(), "im-restore")?;

        let mut store =
            ImArchiveLedgerStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
        let active_ids = self.active_im_archive_batch_ids_snapshot();
        let _ = store.mark_stale_running_as_interrupted(&active_ids, now_ms);

        let _active_batch_guard = self.register_active_im_archive_batch(batch_id.to_string());
        let suppress_targets: Vec<String> = store
            .get_batch(batch_id)
            .ok()
            .flatten()
            .map(|(batch, _)| vec![batch.source_root])
            .unwrap_or_default();
        let _self_suppress = self.begin_self_mutation_suppression(
            crate::usn_advisor::SelfMutationKind::ImArchiveRestore,
            &suppress_targets,
        );

        let core_req = ImArchiveRestoreRequest {
            batch_id: batch_id.to_string(),
            rel_paths: req.rel_paths.clone(),
            remove_archive_copy_after_verify: req.remove_archive_copy_after_verify,
            commit_chunk_size: None,
            now_ms,
        };

        let mut throttler = ProgressThrottler::new();
        let target_label = format!("微信/QQ 冷媒体恢复 ({batch_id})");
        let report =
            restore_im_archive_batch_with(&core_req, &mut store, deps, Some(&cancel), |p| {
                let dto = OperationProgressEventDto {
                    task_id: resolved_task_id.clone(),
                    operation_kind: "im_cold_restore".to_string(),
                    target_label: target_label.clone(),
                    phase: p.phase,
                    phase_label: p.phase_label,
                    files_done: p.files_done,
                    files_total: p.files_total,
                    bytes_done: p.bytes_done,
                    bytes_total: p.bytes_total,
                    percent: p.percent,
                    cancellable: p.cancellable,
                    current_item: p.current_item,
                    elapsed_ms: throttler.elapsed_ms(),
                };
                throttler.emit_if_allowed(dto, &mut on_progress);
            })
            .map_err(map_action_err)?;

        Ok(RestoreImArchiveBatchReportDto::from(report))
    }
}

/// Executes a `PlannedStepPayload::ImColdMediaArchive` step inside
/// `DesktopState::execute_software_plan_with_v17_runtimes`.
pub(crate) fn execute_im_archive_plan_step_with<IM, F>(
    state: &DesktopState,
    step_id: &str,
    payload: &ImArchiveStepPayload,
    accepted_confirmation_keys: &[String],
    runtime: &IM,
    cancel: &CancelToken,
    emit_progress: &F,
) -> ImArchiveStepExecutionOutcome
where
    IM: ImArchiveStepRuntime,
    F: Fn(&str, &str, bool, Option<String>),
{
    let confirmed = accepted_confirmation_keys
        .iter()
        .any(|k| k.trim() == CONFIRM_IM_COLD_ARCHIVE);
    if !confirmed {
        return ImArchiveStepExecutionOutcome {
            receipt: StepReceipt {
                step_id: step_id.to_string(),
                status: StepStatus::Failed,
                summary: format!(
                    "执行微信/QQ 冷媒体跨盘归档需显式二次确认（{CONFIRM_IM_COLD_ARCHIVE}）"
                ),
                error_code: Some("im_archive_confirmation_required".to_string()),
                detail: Some(IM_ARCHIVE_TRANSPARENCY_NOTICE.to_string()),
            },
            mutated_path: None,
            dest_volume: None,
            immediate_reclaim_bytes: 0,
            cross_volume_moved_bytes: 0,
            delta_unmeasured: false,
            was_cancelled: false,
        };
    }

    let mut store = match ImArchiveLedgerStore::open_in_data_dir(state.data_dir()) {
        Ok(s) => s,
        Err(err) => {
            return ImArchiveStepExecutionOutcome {
                receipt: StepReceipt {
                    step_id: step_id.to_string(),
                    status: StepStatus::Failed,
                    summary: format!("无法打开微信/QQ 冷媒体归档台账数据库：{err}"),
                    error_code: Some(err.code().to_string()),
                    detail: Some(err.to_string()),
                },
                mutated_path: None,
                dest_volume: None,
                immediate_reclaim_bytes: 0,
                cross_volume_moved_bytes: 0,
                delta_unmeasured: false,
                was_cancelled: false,
            };
        }
    };

    let core_req = ImArchiveRequest {
        app_kind: payload.app_kind,
        source_root: PathBuf::from(&payload.source_root),
        account_label: Some(payload.account_label.clone()),
        target_base_dir: PathBuf::from(&payload.target_base_dir),
        min_age_days: payload.min_age_days,
        min_file_bytes: payload.min_file_bytes,
        categories: payload.categories.clone(),
        selected_rel_paths: Some(payload.selected_rel_paths.clone()),
        confirm_im_cold_archive: true,
        commit_chunk_size: None,
        now_ms: payload.now_ms,
    };

    let mut progress_cb = |p: ActionProgress| {
        emit_progress(&p.phase, &p.phase_label, p.cancellable, p.current_item);
    };

    match runtime.execute_im_archive(&core_req, &mut store, cancel, &mut progress_cb) {
        Ok(report) => {
            let moved_bytes = report.cross_volume_moved_bytes;
            let status = if report.cancelled {
                StepStatus::Cancelled
            } else if report.failed_files > 0 && report.archived_files == 0 {
                StepStatus::Failed
            } else if report.failed_files > 0 {
                StepStatus::Partial
            } else {
                StepStatus::Succeeded
            };

            let summary = if report.cancelled {
                format!(
                    "微信/QQ 冷媒体归档已安全取消：已校验并跨盘归档 {} 个文件（{} 字节，批次 {}），未处理文件保持原样",
                    report.archived_files, moved_bytes, report.batch.batch_id
                )
            } else if report.failed_files > 0 {
                format!(
                    "微信/QQ 冷媒体归档部分完成：成功跨盘归档 {} 个文件（{} 字节），失败 {} 个（批次 {}）",
                    report.archived_files,
                    moved_bytes,
                    report.failed_files,
                    report.batch.batch_id
                )
            } else {
                format!(
                    "已完成 {}（{}）冷媒体跨盘归档：{} 个文件（{} 字节）已移至 {}，支持一键精确原位恢复（批次 {}）",
                    im_app_kind_display_name(report.batch.app_kind),
                    report.batch.account_label,
                    report.archived_files,
                    moved_bytes,
                    report.batch.archive_root,
                    report.batch.batch_id
                )
            };

            let mut detail_parts = vec![
                format!("batch_id={}", report.batch.batch_id),
                format!("manifest={}", report.manifest_path.display()),
                format!("archived_files={}", report.archived_files),
                format!("failed_files={}", report.failed_files),
                format!("commit_chunks={}", report.commit_chunks_written),
                format!("cross_volume_moved_bytes={moved_bytes}"),
            ];
            if !report.warnings.is_empty() {
                detail_parts.push(report.warnings.join("；"));
            }

            ImArchiveStepExecutionOutcome {
                receipt: StepReceipt {
                    step_id: step_id.to_string(),
                    status,
                    summary,
                    error_code: if status == StepStatus::Failed {
                        Some("im_archive_failed".to_string())
                    } else if report.cancelled {
                        Some("operation_cancelled".to_string())
                    } else {
                        None
                    },
                    detail: Some(detail_parts.join("; ")),
                },
                mutated_path: if moved_bytes > 0 {
                    Some(payload.source_root.clone())
                } else {
                    None
                },
                dest_volume: if moved_bytes > 0 {
                    Some(payload.target_volume.clone())
                } else {
                    None
                },
                // Source volume physical bytes decreased by `moved_bytes` while `cross_volume_moved_bytes`
                // and `dest_volume_free_delta` honestly attribute the cross-drive transfer (Spec 09 §1.1).
                immediate_reclaim_bytes: moved_bytes,
                cross_volume_moved_bytes: moved_bytes,
                delta_unmeasured: false,
                was_cancelled: report.cancelled,
            }
        }
        Err(err) => {
            let was_cancelled = matches!(err, ActionError::Cancelled { .. });
            ImArchiveStepExecutionOutcome {
                receipt: StepReceipt {
                    step_id: step_id.to_string(),
                    status: if was_cancelled {
                        StepStatus::Cancelled
                    } else {
                        StepStatus::Failed
                    },
                    summary: format_action_error_for_ui(&err),
                    error_code: Some(err.code().to_string()),
                    detail: Some(err.to_string()),
                },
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs::{self, File};
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use core_actions::{
        read_im_archive_manifest, ImArchiveEntryStatus, ImArchiveLedgerStore, KnownFolderDeps,
        KnownFolderTargetPolicy, MockCloudFilterRuntime, MockImVolumeFsProbe,
        MockKnownFolderRuntime, MockLockInspector, MockProcessNameProbe, MockVolumeProbe,
        NewImArchiveBatch, PathGuard, QuarantineConfig, QuarantineManager, VolumeCandidate,
        CONFIRM_IM_COLD_ARCHIVE,
    };
    use core_protocol::{
        BackendKind, DataDirMode, DataDirResolution, HelperStatus,
        InstalledSoftwareInventoryPayload, IpcError, IpcErrorCode, PongInfo, PrivilegedBackend,
        ScanVolumeIpcOutput, ScanVolumeIpcRequest, UserContext, VolumeDriveInfo,
    };
    use core_rules::{probe_dynamic_paths_with_sources, EnvContext, ProbeSources};

    use super::*;
    use crate::actions::{ExecuteSoftwarePlanRequest, PlanOverallStatus, V17PlanRuntimes};
    use crate::config_relocate::WindowsConfigRelocateStepRuntime;
    use crate::docker_wsl::WindowsDockerWslStepRuntime;

    struct PanicOnCallBackend {
        calls: AtomicUsize,
    }

    impl PanicOnCallBackend {
        fn new() -> Self {
            Self {
                calls: AtomicUsize::new(0),
            }
        }

        fn call_count(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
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
                "IM cold media archive must NEVER call PrivilegedBackend",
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
                "IM cold media archive must NEVER call PrivilegedBackend",
            ))
        }

        fn collect_software_inventory(
            &self,
            _user_ctx: &UserContext,
        ) -> Result<InstalledSoftwareInventoryPayload, IpcError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(IpcError::new(
                IpcErrorCode::InternalError,
                "IM cold media archive must NEVER call PrivilegedBackend",
            ))
        }

        fn shutdown(&self) -> Result<(), IpcError> {
            Ok(())
        }
    }

    struct MockImArchiveStepRuntime<'a> {
        deps: &'a ImArchiveDeps<'a>,
    }

    impl ImArchiveStepRuntime for MockImArchiveStepRuntime<'_> {
        fn execute_im_archive(
            &self,
            req: &ImArchiveRequest,
            store: &mut ImArchiveLedgerStore,
            cancel: &CancelToken,
            on_progress: &mut dyn FnMut(ActionProgress),
        ) -> Result<ImArchiveExecutionReport, ActionError> {
            execute_im_archive_with(req, store, self.deps, Some(cancel), on_progress)
        }
    }

    fn unique_sandbox(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("dp_desktop_e54b_{tag}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn drive_of(path: &Path) -> String {
        let s = path.display().to_string();
        format!("{}:", s.chars().next().unwrap().to_ascii_uppercase())
    }

    fn build_state(sandbox: &Path, backend: Arc<dyn PrivilegedBackend>) -> DesktopState {
        let data_root = sandbox.join("data");
        fs::create_dir_all(&data_root).unwrap();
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
        fs::create_dir_all(&local).unwrap();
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

    fn write_dated_file(path: &Path, payload: &[u8], epoch_ms: i64) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let mut f = File::create(path).unwrap();
        f.write_all(payload).unwrap();
        f.sync_all().unwrap();
        let target_time = UNIX_EPOCH + Duration::from_millis(epoch_ms.max(0) as u64);
        f.set_modified(target_time).unwrap();
    }

    fn fixed_now_ms() -> i64 {
        // 2026-06-15T12:00:00Z
        1_781_524_800_000
    }

    fn old_2025_01_ms() -> i64 {
        // 2025-01-15T12:00:00Z (> 500 days old)
        1_736_942_400_000
    }

    fn old_2025_03_ms() -> i64 {
        // 2025-03-15T12:00:00Z (> 450 days old)
        1_742_040_000_000
    }

    fn recent_2026_06_ms() -> i64 {
        // 2026-06-10T12:00:00Z (5 days old)
        1_781_092_800_000
    }

    fn mock_volumes(source_vol: &str, dest_vol: &str) -> Vec<VolumeDriveInfo> {
        vec![
            VolumeDriveInfo {
                volume: source_vol.to_string(),
                label: Some("System".to_string()),
                filesystem: Some("NTFS".to_string()),
                drive_type: "fixed".to_string(),
                is_ntfs: true,
                is_system_drive: true,
                total_capacity: 500 * 1024 * 1024 * 1024,
                free_bytes: 80 * 1024 * 1024 * 1024,
                total_used: 420 * 1024 * 1024 * 1024,
            },
            VolumeDriveInfo {
                volume: dest_vol.to_string(),
                label: Some("Data".to_string()),
                filesystem: Some("NTFS".to_string()),
                drive_type: "fixed".to_string(),
                is_ntfs: true,
                is_system_drive: false,
                total_capacity: 1000 * 1024 * 1024 * 1024,
                free_bytes: 400 * 1024 * 1024 * 1024,
                total_used: 600 * 1024 * 1024 * 1024,
            },
        ]
    }

    #[test]
    fn e54b_discover_im_cold_media_reuses_path_probes_and_default_docs_zero_privileged_calls() {
        let sandbox = unique_sandbox("discover");
        let backend = Arc::new(PanicOnCallBackend::new());
        let state = build_state(&sandbox, backend.clone());

        let env = EnvContext::from_user_context(
            &state.user_context().user_profile,
            Some(&state.user_context().local_app_data),
            &state.user_context().user_env_overrides,
        );

        // 1. Custom WeChat 3.x path via real `3ebffe94.ini` probed by `core-rules/src/path_probes.rs`
        let custom_wx_parent = sandbox.join("CustomWeChat");
        let custom_wx_root = custom_wx_parent.join("WeChat Files");
        let wx3_acc = custom_wx_root.join("wxid_alice_123456");
        write_dated_file(
            &wx3_acc.join(r"FileStorage\Video\2025-01\clip.mp4"),
            &vec![b'V'; 4096],
            old_2025_01_ms(),
        );
        write_dated_file(
            &wx3_acc.join(r"FileStorage\File\2025-03\report.pdf"),
            &vec![b'F'; 2048],
            old_2025_03_ms(),
        );
        // Recent file must be skipped by cold-age threshold
        write_dated_file(
            &wx3_acc.join(r"FileStorage\Video\2026-06\fresh.mp4"),
            &vec![b'N'; 4096],
            recent_2026_06_ms(),
        );
        // Chat DB must NEVER be touched or listed
        write_dated_file(
            &wx3_acc.join(r"Msg\MicroMsg.db"),
            &vec![b'D'; 8192],
            old_2025_01_ms(),
        );
        let wx_ini = sandbox.join("3ebffe94.ini");
        fs::write(&wx_ini, custom_wx_parent.display().to_string()).unwrap();

        // 2. Default Documents WeChat 4.0 path (`%USERPROFILE%\Documents\xwechat_files`)
        let wx4_acc = PathBuf::from(&state.user_context().user_profile)
            .join(r"Documents\xwechat_files\wxid_v4_998877");
        write_dated_file(
            &wx4_acc.join(r"msg\video\2025-01\v4.mp4"),
            &vec![b'4'; 3072],
            old_2025_01_ms(),
        );
        write_dated_file(
            &wx4_acc.join(r"db_storage\message.db"),
            &vec![b'X'; 4096],
            old_2025_01_ms(),
        );

        // 3. Custom NTQQ path via real `UserDataInfo.ini` probed by `core-rules/src/path_probes.rs`
        let custom_qq_root = sandbox.join("CustomQQ").join("Tencent Files");
        let qq_acc = custom_qq_root.join("123456789");
        write_dated_file(
            &qq_acc.join(r"nt_qq\nt_data\Video\2025-01\qqvid.mp4"),
            &vec![b'Q'; 5120],
            old_2025_01_ms(),
        );
        write_dated_file(
            &qq_acc.join(r"nt_db\nt_msg.db"),
            &vec![b'M'; 4096],
            old_2025_01_ms(),
        );
        let qq_ini = sandbox.join("UserDataInfo.ini");
        fs::write(
            &qq_ini,
            format!(
                "[UserDataSet]\r\nUserDataSavePathType=2\r\nUserDataSavePath={}\r\n",
                custom_qq_root.display()
            ),
        )
        .unwrap();

        let hints = probe_dynamic_paths_with_sources(
            &env,
            &ProbeSources {
                steam_vdf_paths: Vec::new(),
                wechat_ini_path: Some(wx_ini),
                wechat_v3_registry_path: None,
                wechat_v4_registry_path: None,
                qq_ini_path: Some(qq_ini),
            },
        );
        assert!(
            hints
                .bindings
                .iter()
                .any(|b| b.rule_id == "im-wechat-files"),
            "path_probes must discover custom WeChat 3.x container"
        );
        assert!(
            hints.bindings.iter().any(|b| b.rule_id == "im-qq-data"),
            "path_probes must discover custom QQ container"
        );

        let src_vol = drive_of(&sandbox);
        let dst_vol = if src_vol == "D:" { "E:" } else { "D:" };
        let volumes = mock_volumes(&src_vol, dst_vol);
        let proc_probe = MockProcessNameProbe::with_running(vec![RunningProcessInfo {
            pid: 4242,
            exe_name: "WeChat.exe".to_string(),
        }]);

        let report = state
            .discover_im_cold_media_with(
                &DiscoverImColdMediaRequest {
                    min_age_days: Some(90),
                    min_file_bytes: Some(1024),
                    ..Default::default()
                },
                &env,
                &hints,
                &volumes,
                &proc_probe,
                Some(fixed_now_ms()),
            )
            .unwrap();

        assert_eq!(report.total_accounts, 3);
        assert_eq!(report.total_candidate_files, 4);
        assert_eq!(report.total_logical_bytes, 4096 + 2048 + 3072 + 5120);
        assert_eq!(report.selected_target_drive.as_deref(), Some(dst_vol));

        // Verify all 3 client families discovered and DB files excluded
        let wx3 = report
            .accounts
            .iter()
            .find(|a| a.app_kind == ImArchiveAppKind::WechatV3)
            .expect("WeChat 3.x account");
        assert_eq!(wx3.total_candidate_files, 2);
        assert_eq!(wx3.skipped_too_recent_count, 1);
        assert_eq!(wx3.month_buckets.len(), 2);
        assert!(!wx3.running_processes.is_empty());
        assert!(wx3
            .sample_files
            .iter()
            .all(|f| !f.rel_path.to_ascii_lowercase().contains(".db")));

        assert!(report
            .accounts
            .iter()
            .any(|a| a.app_kind == ImArchiveAppKind::WechatV4 && a.total_candidate_files == 1));
        assert!(report
            .accounts
            .iter()
            .any(|a| a.app_kind == ImArchiveAppKind::Ntqq && a.total_candidate_files == 1));
        assert_eq!(backend.call_count(), 0);

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e54b_im_cold_media_archive_plan_honest_cross_volume_receipt_and_restore_cycle() {
        let sandbox = unique_sandbox("plan-and-restore");
        let backend = Arc::new(PanicOnCallBackend::new());
        let state = build_state(&sandbox, backend.clone());

        let wx_acc = PathBuf::from(&state.user_context().user_profile)
            .join(r"Documents\WeChat Files\wxid_e54b_user");
        let vid_2025_01 = wx_acc.join(r"FileStorage\Video\2025-01\trip.mp4");
        let doc_2025_01 = wx_acc.join(r"FileStorage\File\2025-01\spec.pdf");
        let vid_2025_03 = wx_acc.join(r"FileStorage\Video\2025-03\march.mp4");
        let db_file = wx_acc.join(r"Msg\MicroMsg.db");

        let payload_vid = vec![0x5Au8; 8192];
        let payload_doc = vec![0x3Cu8; 4096];
        write_dated_file(&vid_2025_01, &payload_vid, old_2025_01_ms());
        write_dated_file(&doc_2025_01, &payload_doc, old_2025_01_ms());
        write_dated_file(&vid_2025_03, &vec![0x77u8; 4096], old_2025_03_ms());
        write_dated_file(&db_file, b"SQLite format 3\0chat-db", old_2025_01_ms());

        let target_base = sandbox.join("ArchiveDrive");
        fs::create_dir_all(&target_base).unwrap();

        let src_vol = drive_of(&wx_acc);
        let dst_vol = drive_of(&target_base);
        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();
        let proc_probe = MockProcessNameProbe::none();
        let vol_probe = MockVolumeProbe::new(vec![VolumeCandidate {
            drive: dst_vol.clone(),
            available_bytes: 200 * 1024 * 1024 * 1024,
            is_fixed: true,
            quarantine_root_override: None,
        }]);
        let fs_probe = MockImVolumeFsProbe::cross_drive_ntfs();
        let im_deps = ImArchiveDeps::new(&guard, &rm, &proc_probe, &vol_probe, &fs_probe);
        let volumes = mock_volumes(&src_vol, if src_vol == "D:" { "E:" } else { "D:" });

        // 1. Preview plan filtered strictly to month `2025-01` (should freeze 2 files, leave 2025-03 untouched)
        let mut options = BTreeMap::new();
        options.insert("app_kind".to_string(), serde_json::json!("wechat_v3"));
        options.insert(
            "source_root".to_string(),
            serde_json::json!(wx_acc.display().to_string()),
        );
        options.insert("min_age_days".to_string(), serde_json::json!(90));
        options.insert("min_file_bytes".to_string(), serde_json::json!(1024));
        options.insert(
            "categories".to_string(),
            serde_json::json!(["video", "file"]),
        );
        options.insert("months".to_string(), serde_json::json!(["2025-01"]));

        let plan = state
            .preview_im_cold_media_archive_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::ImColdMediaArchive,
                    volume: src_vol.clone(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: Some(target_base.display().to_string()),
                    options,
                },
                &im_deps,
                &volumes,
                Some(fixed_now_ms()),
            )
            .unwrap();

        assert_eq!(plan.recipe_kind, RecipeKind::ImColdMediaArchive);
        assert!(!plan.requires_elevation);
        assert_eq!(plan.confirmations.len(), 1);
        assert_eq!(plan.confirmations[0].key, CONFIRM_IM_COLD_ARCHIVE);
        assert_eq!(plan.steps[0].kind, PlanStepKind::ArchiveColdMedia);
        assert_eq!(
            plan.steps[0]
                .params_preview
                .get("file_count")
                .map(String::as_str),
            Some("2")
        );

        let q_mgr = QuarantineManager::new(&guard, &rm, &vol_probe, QuarantineConfig::default());
        let docker_rt = WindowsDockerWslStepRuntime;
        let cf_rt = MockCloudFilterRuntime::new();
        let kf_rt = MockKnownFolderRuntime::new();
        let kf_policy = KnownFolderTargetPolicy::default();
        let kf_deps = KnownFolderDeps {
            guard: &guard,
            runtime: &kf_rt,
            lock_inspector: &rm,
            vol_probe: &vol_probe,
            policy: &kf_policy,
        };
        let cfg_rt = WindowsConfigRelocateStepRuntime {
            user_ctx: state.user_context(),
            data_dir_root: state.data_dir().root.as_path(),
        };
        let im_rt = MockImArchiveStepRuntime { deps: &im_deps };
        let v17_rt = V17PlanRuntimes {
            docker_wsl_runtime: &docker_rt,
            cf_runtime: &cf_rt,
            kf_deps: &kf_deps,
            config_relocate_runtime: &cfg_rt,
            im_archive_runtime: &im_rt,
        };

        // 2. Execute without CONFIRM_IM_COLD_ARCHIVE -> MUST fail closed
        let missing_confirm = state
            .execute_software_plan_with_v17_runtimes(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan.plan_id.clone(),
                    selected_optional_step_ids: Vec::new(),
                    accepted_confirmation_keys: Vec::new(),
                    task_id: None,
                },
                &q_mgr,
                |_| {},
                &|_| Some(100_000_000_000),
                &|_| {},
                &v17_rt,
            )
            .unwrap_err();
        assert_eq!(missing_confirm.code, "confirmation_required");

        // 3. Execute with CONFIRM_IM_COLD_ARCHIVE and verify honest cross-volume receipt
        let free_probe_calls = AtomicUsize::new(0);
        let receipt = state
            .execute_software_plan_with_v17_runtimes(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan.plan_id.clone(),
                    selected_optional_step_ids: Vec::new(),
                    accepted_confirmation_keys: vec![CONFIRM_IM_COLD_ARCHIVE.to_string()],
                    task_id: None,
                },
                &q_mgr,
                |_| {},
                &|_vol| {
                    let n = free_probe_calls.fetch_add(1, Ordering::SeqCst);
                    // Simulate before vs after free space probes
                    if n < 2 {
                        Some(100_000_000_000)
                    } else {
                        Some(100_000_012_288)
                    }
                },
                &|_| {},
                &v17_rt,
            )
            .unwrap();

        assert_eq!(receipt.overall_status, PlanOverallStatus::Succeeded);
        assert!(receipt.space_delta.cross_volume_moved_bytes >= 8192 + 4096);
        assert_eq!(
            receipt.space_delta.target_physical_delta.bytes,
            Some(-(receipt.space_delta.cross_volume_moved_bytes as i64))
        );
        assert!(receipt
            .space_delta
            .target_physical_delta
            .note
            .as_deref()
            .unwrap_or("")
            .contains("非全机净释放"));
        assert!(receipt.space_delta.dest_volume_free_delta.is_some());
        assert_eq!(receipt.space_delta.same_volume_staged_bytes, 0);
        assert_eq!(receipt.space_delta.pending_async_bytes, 0);

        // Source 2025-01 files moved; 2025-03 untouched; chat DB untouched!
        assert!(!vid_2025_01.exists());
        assert!(!doc_2025_01.exists());
        assert!(vid_2025_03.exists());
        assert_eq!(fs::read(&db_file).unwrap(), b"SQLite format 3\0chat-db");

        // 4. Query `list_im_archive_batches` with `include_entries: Some(true)`
        let page = state
            .list_im_archive_batches(&ListImArchiveBatchesRequest {
                include_entries: Some(true),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page.total_count, 1);
        assert_eq!(page.items.len(), 1);
        let batch = &page.items[0];
        assert_eq!(batch.status, ImArchiveBatchStatus::Completed);
        assert_eq!(batch.archived_files, 2);
        assert_eq!(batch.restorable_files, 2);
        assert!(batch.can_restore);
        assert_eq!(batch.entries.as_ref().unwrap().len(), 2);

        // Standalone manifest.json must exist and parse cleanly
        let manifest = read_im_archive_manifest(Path::new(&batch.manifest_path)).unwrap();
        assert_eq!(manifest.batch_id, batch.batch_id);
        assert_eq!(manifest.entries.len(), 2);

        // 5. Simulate conflict on `spec.pdf` and restore single file `trip.mp4` first
        write_dated_file(&doc_2025_01, b"brand-new-received-pdf", recent_2026_06_ms());
        let restore_one = state
            .restore_im_archive_batch_with(
                &RestoreImArchiveBatchRequest {
                    batch_id: batch.batch_id.clone(),
                    rel_paths: Some(vec![r"FileStorage\Video\2025-01\trip.mp4".to_string()]),
                    remove_archive_copy_after_verify: false,
                    task_id: None,
                },
                &im_deps,
                Some(fixed_now_ms() + 1_000),
                |_| {},
            )
            .unwrap();
        assert_eq!(restore_one.restored_files, 1);
        assert_eq!(
            restore_one.batch.status,
            ImArchiveBatchStatus::PartialRestored
        );
        assert_eq!(fs::read(&vid_2025_01).unwrap(), payload_vid);

        // 6. Restore remaining batch -> conflict skipped without clobbering user's new file!
        let restore_conflict = state
            .restore_im_archive_batch_with(
                &RestoreImArchiveBatchRequest {
                    batch_id: batch.batch_id.clone(),
                    rel_paths: None,
                    remove_archive_copy_after_verify: false,
                    task_id: None,
                },
                &im_deps,
                Some(fixed_now_ms() + 2_000),
                |_| {},
            )
            .unwrap();
        assert_eq!(restore_conflict.restored_files, 0);
        assert_eq!(restore_conflict.skipped_conflict_files, 1);
        assert_eq!(fs::read(&doc_2025_01).unwrap(), b"brand-new-received-pdf");

        // 7. Remove conflicting file and retry -> full exact restoration completes
        fs::remove_file(&doc_2025_01).unwrap();
        let restore_final = state
            .restore_im_archive_batch_with(
                &RestoreImArchiveBatchRequest {
                    batch_id: batch.batch_id.clone(),
                    rel_paths: None,
                    remove_archive_copy_after_verify: true,
                    task_id: None,
                },
                &im_deps,
                Some(fixed_now_ms() + 3_000),
                |_| {},
            )
            .unwrap();
        assert_eq!(restore_final.restored_files, 1);
        assert_eq!(restore_final.batch.status, ImArchiveBatchStatus::Restored);
        assert!(!restore_final.batch.can_restore);
        assert_eq!(fs::read(&doc_2025_01).unwrap(), payload_doc);
        assert_eq!(backend.call_count(), 0);

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e54b_blocks_running_client_and_same_drive_target() {
        let sandbox = unique_sandbox("guards");
        let backend = Arc::new(PanicOnCallBackend::new());
        let state = build_state(&sandbox, backend.clone());

        let wx_acc = PathBuf::from(&state.user_context().user_profile)
            .join(r"Documents\WeChat Files\wxid_guard_user");
        let vid = wx_acc.join(r"FileStorage\Video\2025-01\locked.mp4");
        write_dated_file(&vid, &vec![0xAAu8; 4096], old_2025_01_ms());

        let target_base = sandbox.join("ArchiveDrive");
        fs::create_dir_all(&target_base).unwrap();
        let src_vol = drive_of(&wx_acc);
        let dst_vol = drive_of(&target_base);
        let volumes = mock_volumes(&src_vol, if src_vol == "D:" { "E:" } else { "D:" });

        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();
        let vol_probe = MockVolumeProbe::new(vec![VolumeCandidate {
            drive: dst_vol,
            available_bytes: 50 * 1024 * 1024 * 1024,
            is_fixed: true,
            quarantine_root_override: None,
        }]);

        // 1. Same-drive target must be rejected at preview time
        let same_drive_fs = MockImVolumeFsProbe::same_drive_ntfs();
        let no_procs = MockProcessNameProbe::none();
        let same_deps = ImArchiveDeps::new(&guard, &rm, &no_procs, &vol_probe, &same_drive_fs);

        let mut opts = BTreeMap::new();
        opts.insert("app_kind".to_string(), serde_json::json!("wechat_v3"));
        opts.insert(
            "source_root".to_string(),
            serde_json::json!(wx_acc.display().to_string()),
        );
        opts.insert("min_file_bytes".to_string(), serde_json::json!(1024));

        let same_err = state
            .preview_im_cold_media_archive_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::ImColdMediaArchive,
                    volume: src_vol.clone(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: Some(target_base.display().to_string()),
                    options: opts.clone(),
                },
                &same_deps,
                &volumes,
                Some(fixed_now_ms()),
            )
            .unwrap_err();
        assert_eq!(same_err.code, "im_archive_target_invalid");

        // 2. Running WeChat.exe surfaces in `interrupted_entities` on preview and blocks execution
        let cross_fs = MockImVolumeFsProbe::cross_drive_ntfs();
        let running_wx = MockProcessNameProbe::with_running(vec![RunningProcessInfo {
            pid: 9876,
            exe_name: "WeChat.exe".to_string(),
        }]);
        let lock_deps = ImArchiveDeps::new(&guard, &rm, &running_wx, &vol_probe, &cross_fs);

        let plan = state
            .preview_im_cold_media_archive_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::ImColdMediaArchive,
                    volume: src_vol,
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: Some(target_base.display().to_string()),
                    options: opts,
                },
                &lock_deps,
                &volumes,
                Some(fixed_now_ms()),
            )
            .unwrap();
        assert!(plan
            .interrupted_entities
            .iter()
            .any(|s| s.contains("WeChat.exe")));

        let q_mgr = QuarantineManager::new(&guard, &rm, &vol_probe, QuarantineConfig::default());
        let docker_rt = WindowsDockerWslStepRuntime;
        let cf_rt = MockCloudFilterRuntime::new();
        let kf_rt = MockKnownFolderRuntime::new();
        let kf_policy = KnownFolderTargetPolicy::default();
        let kf_deps = KnownFolderDeps {
            guard: &guard,
            runtime: &kf_rt,
            lock_inspector: &rm,
            vol_probe: &vol_probe,
            policy: &kf_policy,
        };
        let cfg_rt = WindowsConfigRelocateStepRuntime {
            user_ctx: state.user_context(),
            data_dir_root: state.data_dir().root.as_path(),
        };
        let im_rt = MockImArchiveStepRuntime { deps: &lock_deps };
        let v17_rt = V17PlanRuntimes {
            docker_wsl_runtime: &docker_rt,
            cf_runtime: &cf_rt,
            kf_deps: &kf_deps,
            config_relocate_runtime: &cfg_rt,
            im_archive_runtime: &im_rt,
        };

        let receipt = state
            .execute_software_plan_with_v17_runtimes(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan.plan_id,
                    selected_optional_step_ids: Vec::new(),
                    accepted_confirmation_keys: vec![CONFIRM_IM_COLD_ARCHIVE.to_string()],
                    task_id: None,
                },
                &q_mgr,
                |_| {},
                &|_| Some(100_000_000_000),
                &|_| {},
                &v17_rt,
            )
            .unwrap();

        assert_eq!(receipt.overall_status, PlanOverallStatus::Failed);
        assert_eq!(
            receipt.steps[0].error_code.as_deref(),
            Some("locked_by_processes")
        );
        assert_eq!(receipt.space_delta.cross_volume_moved_bytes, 0);
        assert!(vid.exists(), "locked client must leave source file intact");
        assert_eq!(backend.call_count(), 0);

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e54b_list_im_archive_batches_recovers_stale_running_and_paginates() {
        let sandbox = unique_sandbox("list-batches");
        let backend = Arc::new(PanicOnCallBackend::new());
        let state = build_state(&sandbox, backend.clone());

        {
            let mut store = ImArchiveLedgerStore::open_in_data_dir(state.data_dir()).unwrap();
            // Batch 1: stale `running` batch with 1 already-committed archived entry
            store
                .begin_batch(&NewImArchiveBatch {
                    batch_id: "imarc-stale-1".to_string(),
                    app_kind: ImArchiveAppKind::WechatV3,
                    account_label: "wxid_aa***11".to_string(),
                    source_root: r"C:\Users\Alice\Documents\WeChat Files\wxid_aa11".to_string(),
                    archive_root: r"D:\DiskPulseArchive\wechat_v3\deadbeef\imarc-stale-1"
                        .to_string(),
                    min_age_days: 90,
                    total_files: 2,
                    manifest_path:
                        r"D:\DiskPulseArchive\wechat_v3\deadbeef\imarc-stale-1\manifest.json"
                            .to_string(),
                    created_at_ms: Some(1_750_000_000_000),
                })
                .unwrap();
            store
                .commit_archive_sub_batch(
                    "imarc-stale-1",
                    &[ImArchiveEntryRecord {
                        batch_id: "imarc-stale-1".to_string(),
                        rel_path: r"FileStorage\Video\2025-01\a.mp4".to_string(),
                        media_category: ImArchiveMediaCategory::Video,
                        orig_full_path:
                            r"C:\Users\Alice\Documents\WeChat Files\wxid_aa11\FileStorage\Video\2025-01\a.mp4"
                                .to_string(),
                        archive_full_path:
                            r"D:\DiskPulseArchive\wechat_v3\deadbeef\imarc-stale-1\FileStorage\Video\2025-01\a.mp4"
                                .to_string(),
                        file_size: 4096,
                        physical_bytes: 4096,
                        mtime_ms: old_2025_01_ms(),
                        sha256: "a".repeat(64),
                        status: ImArchiveEntryStatus::Archived,
                        error_note: None,
                    }],
                    Some(1_750_000_001_000),
                )
                .unwrap();

            // Batch 2: completed NTQQ batch
            store
                .begin_batch(&NewImArchiveBatch {
                    batch_id: "imarc-done-2".to_string(),
                    app_kind: ImArchiveAppKind::Ntqq,
                    account_label: "123***89".to_string(),
                    source_root: r"C:\Users\Alice\Documents\Tencent Files\123456789".to_string(),
                    archive_root: r"D:\DiskPulseArchive\ntqq\cafebabe\imarc-done-2".to_string(),
                    min_age_days: 90,
                    total_files: 1,
                    manifest_path: r"D:\DiskPulseArchive\ntqq\cafebabe\imarc-done-2\manifest.json"
                        .to_string(),
                    created_at_ms: Some(1_750_000_100_000),
                })
                .unwrap();
            store
                .commit_archive_sub_batch(
                    "imarc-done-2",
                    &[ImArchiveEntryRecord {
                        batch_id: "imarc-done-2".to_string(),
                        rel_path: r"nt_qq\nt_data\Video\2025-01\b.mp4".to_string(),
                        media_category: ImArchiveMediaCategory::Video,
                        orig_full_path:
                            r"C:\Users\Alice\Documents\Tencent Files\123456789\nt_qq\nt_data\Video\2025-01\b.mp4"
                                .to_string(),
                        archive_full_path:
                            r"D:\DiskPulseArchive\ntqq\cafebabe\imarc-done-2\nt_qq\nt_data\Video\2025-01\b.mp4"
                                .to_string(),
                        file_size: 8192,
                        physical_bytes: 8192,
                        mtime_ms: old_2025_01_ms(),
                        sha256: "b".repeat(64),
                        status: ImArchiveEntryStatus::Archived,
                        error_note: None,
                    }],
                    Some(1_750_000_101_000),
                )
                .unwrap();
            store
                .finish_batch("imarc-done-2", false, Some(1_750_000_102_000))
                .unwrap();
        }

        // First query recovers stale `running -> interrupted` and paginates (`limit = 1`)
        let page1 = state
            .list_im_archive_batches(&ListImArchiveBatchesRequest {
                limit: Some(1),
                offset: Some(0),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page1.recovered_interrupted_count, 1);
        assert_eq!(page1.total_count, 2);
        assert_eq!(page1.filtered_count, 2);
        assert!(page1.has_more);
        assert_eq!(page1.items.len(), 1);
        assert_eq!(page1.items[0].batch_id, "imarc-done-2");
        assert_eq!(page1.summary.interrupted_batches, 1);
        assert_eq!(page1.summary.restorable_batches, 2);

        // Second page returns the recovered interrupted batch (still restorable!)
        let page2 = state
            .list_im_archive_batches(&ListImArchiveBatchesRequest {
                limit: Some(1),
                offset: Some(1),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page2.recovered_interrupted_count, 0);
        assert!(!page2.has_more);
        assert_eq!(page2.items.len(), 1);
        assert_eq!(page2.items[0].batch_id, "imarc-stale-1");
        assert_eq!(page2.items[0].status, ImArchiveBatchStatus::Interrupted);
        assert_eq!(page2.items[0].restorable_files, 1);
        assert!(page2.items[0].can_restore);

        // Filter by `app_kind = WechatV3`
        let filtered = state
            .list_im_archive_batches(&ListImArchiveBatchesRequest {
                app_kind: Some(ImArchiveAppKind::WechatV3),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(filtered.filtered_count, 1);
        assert_eq!(filtered.items[0].batch_id, "imarc-stale-1");
        assert_eq!(backend.call_count(), 0);

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e54b_precaptures_dest_volume_free_before_and_rejects_insufficient_target_space() {
        use std::sync::atomic::AtomicBool;

        let sandbox = unique_sandbox("xvol-precapture");
        let backend = Arc::new(PanicOnCallBackend::new());
        let state = build_state(&sandbox, backend.clone());

        let wx_acc = PathBuf::from(&state.user_context().user_profile)
            .join(r"Documents\WeChat Files\wxid_xvol_user");
        let vid = wx_acc.join(r"FileStorage\Video\2025-01\big.mp4");
        write_dated_file(&vid, &vec![0x11u8; 8192], old_2025_01_ms());

        let target_base = sandbox.join("ArchiveDrive");
        fs::create_dir_all(&target_base).unwrap();
        let src_vol = drive_of(&wx_acc);
        let dst_vol = drive_of(&target_base);
        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();
        let proc_probe = MockProcessNameProbe::none();
        let fs_probe = MockImVolumeFsProbe::cross_drive_ntfs();
        let volumes = mock_volumes(&src_vol, if src_vol == "D:" { "E:" } else { "D:" });

        // 1. Insufficient target space (< max(logical, physical) * 1.1) MUST fail closed on preview
        let tiny_vol_probe = MockVolumeProbe::new(vec![VolumeCandidate {
            drive: dst_vol.clone(),
            available_bytes: 1024,
            is_fixed: true,
            quarantine_root_override: None,
        }]);
        let tiny_deps = ImArchiveDeps::new(&guard, &rm, &proc_probe, &tiny_vol_probe, &fs_probe);
        let mut opts = BTreeMap::new();
        opts.insert("app_kind".to_string(), serde_json::json!("wechat_v3"));
        opts.insert(
            "source_root".to_string(),
            serde_json::json!(wx_acc.display().to_string()),
        );
        opts.insert("min_file_bytes".to_string(), serde_json::json!(1024));

        let space_err = state
            .preview_im_cold_media_archive_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::ImColdMediaArchive,
                    volume: src_vol.clone(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: Some(target_base.display().to_string()),
                    options: opts,
                },
                &tiny_deps,
                &volumes,
                Some(fixed_now_ms()),
            )
            .unwrap_err();
        assert_eq!(space_err.code, "insufficient_space");

        // 2. Verify true distinct-drive (`C:` -> `D:`) `dest_free_before` pre-capture in `execute_software_plan`
        let executed = Arc::new(AtomicBool::new(false));
        struct FakeCrossDriveImRuntime {
            executed: Arc<AtomicBool>,
        }
        impl ImArchiveStepRuntime for FakeCrossDriveImRuntime {
            fn execute_im_archive(
                &self,
                _req: &ImArchiveRequest,
                _store: &mut ImArchiveLedgerStore,
                _cancel: &CancelToken,
                _on_progress: &mut dyn FnMut(ActionProgress),
            ) -> Result<ImArchiveExecutionReport, ActionError> {
                self.executed.store(true, Ordering::SeqCst);
                let batch = ImArchiveBatchRecord {
                    batch_id: "imarc-xvol-1".to_string(),
                    app_kind: ImArchiveAppKind::WechatV3,
                    account_label: "wxid_xv***er".to_string(),
                    source_root: r"C:\Users\Alice\Documents\WeChat Files\wxid_xvol_user"
                        .to_string(),
                    archive_root: r"D:\DiskPulseArchive\wechat_v3\11223344\imarc-xvol-1"
                        .to_string(),
                    min_age_days: 90,
                    status: ImArchiveBatchStatus::Completed,
                    total_files: 1,
                    archived_files: 1,
                    restored_files: 0,
                    failed_files: 0,
                    archived_bytes: 8192,
                    manifest_path:
                        r"D:\DiskPulseArchive\wechat_v3\11223344\imarc-xvol-1\manifest.json"
                            .to_string(),
                    created_at_ms: 1_781_524_800_000,
                    updated_at_ms: 1_781_524_800_000,
                };
                Ok(ImArchiveExecutionReport {
                    batch,
                    counts: ImArchiveBatchEntryCounts {
                        archived: 1,
                        restorable_files: 1,
                        restorable_bytes: 8192,
                        ..Default::default()
                    },
                    manifest_path: PathBuf::from(
                        r"D:\DiskPulseArchive\wechat_v3\11223344\imarc-xvol-1\manifest.json",
                    ),
                    archived_files: 1,
                    failed_files: 0,
                    skipped_files: 0,
                    cross_volume_moved_bytes: 8192,
                    cross_volume_logical_bytes: 8192,
                    commit_chunks_written: 1,
                    cancelled: false,
                    warnings: Vec::new(),
                })
            }
        }

        let created_at_ms = current_epoch_ms_desktop();
        let target_identity = "im_archive:wechat_v3:11223344:D:".to_string();
        let mut payloads = BTreeMap::new();
        payloads.insert(
            STEP_IM_COLD_ARCHIVE.to_string(),
            PlannedStepPayload::ImColdMediaArchive(ImArchiveStepPayload {
                app_kind: ImArchiveAppKind::WechatV3,
                account_label: "wxid_xv***er".to_string(),
                account_hash8: "11223344".to_string(),
                source_root: r"C:\Users\Alice\Documents\WeChat Files\wxid_xvol_user".to_string(),
                source_volume: "C:".to_string(),
                target_base_dir: r"D:\".to_string(),
                target_volume: "D:".to_string(),
                planned_archive_parent: r"D:\DiskPulseArchive\wechat_v3\11223344".to_string(),
                min_age_days: 90,
                min_file_bytes: 1024,
                categories: vec![ImArchiveMediaCategory::Video],
                selected_rel_paths: vec![r"FileStorage\Video\2025-01\big.mp4".to_string()],
                expected_files: 1,
                expected_logical_bytes: 8192,
                expected_physical_bytes: 8192,
                now_ms: Some(fixed_now_ms()),
            }),
        );
        payloads.insert(
            PLAN_SETTLE_STEP_ID.to_string(),
            PlannedStepPayload::SettleAndAudit,
        );
        let mut xvol_plan = ActionPlan {
            plan_id: generate_plan_uuid_v4(),
            recipe_kind: RecipeKind::ImColdMediaArchive,
            volume: "C:".to_string(),
            scan_generation: 0,
            title: "微信 3.x 冷媒体跨盘归档".to_string(),
            created_at_ms,
            expires_at_ms: created_at_ms.saturating_add(DEFAULT_ACTION_PLAN_TTL_MS),
            requires_elevation: false,
            reversibility: PlanReversibility::Reversible,
            interrupted_entities: Vec::new(),
            warnings: Vec::new(),
            confirmations: vec![PlanConfirmation {
                key: CONFIRM_IM_COLD_ARCHIVE.to_string(),
                label: "确认归档".to_string(),
                required_by_step_ids: vec![STEP_IM_COLD_ARCHIVE.to_string()],
            }],
            estimated_reclaim: None,
            steps: vec![
                PlanStep {
                    step_id: STEP_IM_COLD_ARCHIVE.to_string(),
                    label: "跨盘归档冷媒体".to_string(),
                    kind: PlanStepKind::ArchiveColdMedia,
                    required: true,
                    default_enabled: true,
                    critical: true,
                    depends_on: Vec::new(),
                    reversible: true,
                    requires_elevation: false,
                    confirmation_key: Some(CONFIRM_IM_COLD_ARCHIVE.to_string()),
                    params_preview: BTreeMap::new(),
                },
                PlanStep {
                    step_id: PLAN_SETTLE_STEP_ID.to_string(),
                    label: "结算".to_string(),
                    kind: PlanStepKind::SettleAndAudit,
                    required: true,
                    default_enabled: true,
                    critical: false,
                    depends_on: Vec::new(),
                    reversible: true,
                    requires_elevation: false,
                    confirmation_key: None,
                    params_preview: BTreeMap::new(),
                },
            ],
            plan_fingerprint: String::new(),
        };
        xvol_plan.plan_fingerprint =
            compute_action_plan_fingerprint(&xvol_plan, &target_identity, None, None, &payloads);
        state
            .cache_action_plan(
                CachedActionPlan {
                    plan: xvol_plan.clone(),
                    state: PlanLifecycleState::Previewed,
                    target_identity,
                    payloads,
                    clean_mode: None,
                    quarantine_policy: None,
                },
                created_at_ms,
            )
            .unwrap();

        let ok_vol_probe = MockVolumeProbe::new(Vec::new());
        let q_mgr = QuarantineManager::new(&guard, &rm, &ok_vol_probe, QuarantineConfig::default());
        let cf_rt = MockCloudFilterRuntime::new();
        let kf_rt = MockKnownFolderRuntime::new();
        let kf_policy = KnownFolderTargetPolicy::default();
        let kf_deps = KnownFolderDeps {
            guard: &guard,
            runtime: &kf_rt,
            lock_inspector: &rm,
            vol_probe: &ok_vol_probe,
            policy: &kf_policy,
        };
        let cfg_rt = WindowsConfigRelocateStepRuntime {
            user_ctx: state.user_context(),
            data_dir_root: state.data_dir().root.as_path(),
        };
        let fake_im_rt = FakeCrossDriveImRuntime {
            executed: Arc::clone(&executed),
        };
        let v17_rt = V17PlanRuntimes {
            docker_wsl_runtime: &WindowsDockerWslStepRuntime,
            cf_runtime: &cf_rt,
            kf_deps: &kf_deps,
            config_relocate_runtime: &cfg_rt,
            im_archive_runtime: &fake_im_rt,
        };

        let query_free = |vol: &str| -> Option<u64> {
            let after = executed.load(Ordering::SeqCst);
            if vol.eq_ignore_ascii_case("C:") {
                Some(if after {
                    50_000_008_192
                } else {
                    50_000_000_000
                })
            } else if vol.eq_ignore_ascii_case("D:") {
                Some(if after {
                    499_999_991_808
                } else {
                    500_000_000_000
                })
            } else {
                None
            }
        };

        let receipt = state
            .execute_software_plan_with_v17_runtimes(
                &ExecuteSoftwarePlanRequest {
                    plan_id: xvol_plan.plan_id,
                    selected_optional_step_ids: Vec::new(),
                    accepted_confirmation_keys: vec![CONFIRM_IM_COLD_ARCHIVE.to_string()],
                    task_id: None,
                },
                &q_mgr,
                |_| {},
                &query_free,
                &|_| {},
                &v17_rt,
            )
            .unwrap();

        assert_eq!(receipt.overall_status, PlanOverallStatus::Succeeded);
        assert_eq!(receipt.space_delta.cross_volume_moved_bytes, 8192);
        assert_eq!(receipt.space_delta.target_physical_delta.bytes, Some(-8192));
        assert_eq!(
            receipt.space_delta.source_volume_free_delta.bytes,
            Some(8192)
        );
        assert_eq!(
            receipt
                .space_delta
                .dest_volume_free_delta
                .as_ref()
                .and_then(|d| d.bytes),
            Some(-8192),
            "dest_free_before must be pre-captured before ImColdMediaArchive step mutates disk"
        );
        assert_eq!(receipt.space_delta.same_volume_staged_bytes, 0);
        assert_eq!(receipt.space_delta.pending_async_bytes, 0);
        assert_eq!(backend.call_count(), 0);

        let _ = fs::remove_dir_all(&sandbox);
    }
}
